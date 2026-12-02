package ingest

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kubenetworks/kubecap/internal/capture"
	"github.com/kubenetworks/kubecap/internal/protocol"
	"github.com/kubenetworks/kubecap/internal/traffic"
)

const (
	defaultQueueSize     = 10000
	defaultBatchSize     = 5000
	defaultBatchInterval = 500 * time.Millisecond
)

type BatchWriter interface {
	WriteBatch(context.Context, []traffic.PacketRecord, []traffic.RawPacket, []traffic.ProtocolMessage) error
}

type Metrics interface {
	IngestReceived(count uint64)
	IngestWritten(count uint64)
	IngestDropped(reason string, count uint64)
	SetIngestQueueDepth(session string, depth int)
}

type Config struct {
	QueueSize, BatchSize int
	BatchInterval        time.Duration
	Metrics              Metrics
	// ReassemblyBudget is Server-owned. Production uses one 512 MiB ledger;
	// tests may inject a smaller budget without sharing flow identity maps.
	ReassemblyBudget *protocol.ReservationBudget
}

// Options controls one capture incarnation. Stats remains caller-owned; StoreRaw
// suppresses only raw packet writes, never decoded records or messages.
type Options struct {
	StoreRaw bool
	Stats    *SessionStatsHandle
	// CancelCapture stops the producer and closes input before coordinated
	// cancellation drains packets already buffered by the Agent stream.
	CancelCapture context.CancelFunc
	// OnQueueDrop runs after loss counters change so the controller can expose
	// Degraded immediately instead of waiting for a later Agent Stats event.
	OnQueueDrop func()
	// FinalFlushTimeout enables coordinated producer drain and a live final
	// ClickHouse write after parent cancellation. Zero retains legacy immediate
	// cancellation and explicit abandonment accounting.
	FinalFlushTimeout time.Duration
}

type Stats struct {
	Received, Persisted, Published                 uint64
	QueueDropped, Abandoned, WriteDropped, Dropped uint64
}

// SessionStats is an immutable identity plus a point-in-time counter snapshot
// for one capture incarnation. Dropped includes every form of packet loss.
type SessionStats struct {
	SessionID                                      string
	Generation                                     uint64
	Received, Persisted, Published                 uint64
	QueueDropped, Abandoned, WriteDropped, Dropped uint64
}

type packetCounters struct {
	received, persisted, published        atomic.Uint64
	queueDropped, abandoned, writeDropped atomic.Uint64
}

// SessionStatsHandle is caller-owned, so completed captures require no
// ingester registry or cleanup. A handle must not be copied after first use.
type SessionStatsHandle struct {
	sessionID  string
	generation uint64
	packetCounters
}

func NewSessionStats(sessionID string, generation uint64) *SessionStatsHandle {
	return &SessionStatsHandle{sessionID: sessionID, generation: generation}
}

func (h *SessionStatsHandle) Snapshot() SessionStats {
	if h == nil {
		return SessionStats{}
	}
	stats := h.snapshot()
	return SessionStats{
		SessionID: h.sessionID, Generation: h.generation,
		Received: stats.Received, Persisted: stats.Persisted, Published: stats.Published,
		QueueDropped: stats.QueueDropped, Abandoned: stats.Abandoned,
		WriteDropped: stats.WriteDropped, Dropped: stats.Dropped,
	}
}

func (c *packetCounters) snapshot() Stats {
	stats := Stats{
		Received: c.received.Load(), Persisted: c.persisted.Load(), Published: c.published.Load(),
		QueueDropped: c.queueDropped.Load(), Abandoned: c.abandoned.Load(), WriteDropped: c.writeDropped.Load(),
	}
	stats.Dropped = stats.QueueDropped + stats.Abandoned + stats.WriteDropped
	return stats
}

type Ingester struct {
	writer           BatchWriter
	hub              *Hub
	config           Config
	reassemblyBudget *protocol.ReservationBudget
	packetCounters
}

func NewIngester(writer BatchWriter, hub *Hub, config Config) *Ingester {
	if config.QueueSize <= 0 {
		config.QueueSize = defaultQueueSize
	}
	if config.BatchSize <= 0 {
		config.BatchSize = defaultBatchSize
	}
	if config.BatchInterval <= 0 {
		config.BatchInterval = defaultBatchInterval
	}
	budget := config.ReassemblyBudget
	if budget == nil {
		metrics, _ := config.Metrics.(protocol.ReservationMetrics)
		budget = protocol.NewReservationBudget(protocol.DefaultGlobalLimit, metrics)
	}
	return &Ingester{writer: writer, hub: hub, config: config, reassemblyBudget: budget}
}

func (i *Ingester) Stats() Stats {
	return i.snapshot()
}

func (i *Ingester) RunSession(ctx context.Context, meta traffic.SessionMetadata, input <-chan capture.Packet) error {
	return i.runSession(ctx, meta, input, nil, true, nil, nil, 0)
}

// RunSessionWithStats retains raw storage for compatibility while attributing
// counters to the caller-owned capture incarnation.
func (i *Ingester) RunSessionWithStats(ctx context.Context, meta traffic.SessionMetadata, input <-chan capture.Packet, stats *SessionStatsHandle) error {
	return i.runSession(ctx, meta, input, stats, true, nil, nil, 0)
}

// RunSessionWithOptions applies per-incarnation persistence options. Callers
// migrating from RunSession must explicitly set StoreRaw to retain raw bytes.
func (i *Ingester) RunSessionWithOptions(ctx context.Context, meta traffic.SessionMetadata, input <-chan capture.Packet, options Options) error {
	return i.runSession(ctx, meta, input, options.Stats, options.StoreRaw, options.CancelCapture, options.OnQueueDrop, options.FinalFlushTimeout)
}

func (i *Ingester) runSession(parent context.Context, meta traffic.SessionMetadata, input <-chan capture.Packet, stats *SessionStatsHandle, storeRaw bool, cancelCapture context.CancelFunc, onQueueDrop func(), finalFlushTimeout time.Duration) error {
	ctx, cancel := context.WithCancel(parent)
	if cancelCapture != nil {
		var stopOnce sync.Once
		stop := cancelCapture
		cancelCapture = func() { stopOnce.Do(stop) }
	}
	queue := make(chan capture.Packet, i.config.QueueSize)
	if i.config.Metrics != nil {
		i.config.Metrics.SetIngestQueueDepth(meta.SessionID, 0)
		defer i.config.Metrics.SetIngestQueueDepth(meta.SessionID, 0)
	}
	pumpDone := make(chan struct{})
	go func() {
		defer close(pumpDone)
		defer close(queue)
		for {
			select {
			case <-ctx.Done():
				if cancelCapture == nil {
					return
				}
				cancelCapture()
				if finalFlushTimeout > 0 {
					for packet := range input {
						i.received.Add(1)
						if i.config.Metrics != nil {
							i.config.Metrics.IngestReceived(1)
						}
						if stats != nil {
							stats.received.Add(1)
						}
						select {
						case queue <- packet:
						default:
							i.recordQueueDrop(stats)
							if onQueueDrop != nil {
								onQueueDrop()
							}
						}
					}
					return
				}
				cancelled := parent.Err() != nil
				for range input {
					i.recordInputLoss(stats, cancelled)
				}
				return
			case packet, ok := <-input:
				if !ok {
					return
				}
				i.received.Add(1)
				if i.config.Metrics != nil {
					i.config.Metrics.IngestReceived(1)
				}
				if stats != nil {
					stats.received.Add(1)
				}
				select {
				case queue <- packet:
				default:
					i.recordQueueDrop(stats)
					if onQueueDrop != nil {
						onQueueDrop()
					}
				}
				if i.config.Metrics != nil {
					i.config.Metrics.SetIngestQueueDepth(meta.SessionID, len(queue))
				}
			}
		}
	}()

	pending, err := i.consumeBatches(ctx, meta, queue, stats, storeRaw, cancelCapture, finalFlushTimeout)
	cancelled := parent.Err() != nil
	if cancelCapture != nil {
		cancelCapture()
	}
	cancel()
	<-pumpDone
	if err != nil {
		loss := uint64(pending + len(queue))
		if cancelled {
			i.abandoned.Add(loss)
			if i.config.Metrics != nil {
				i.config.Metrics.IngestDropped("abandoned", loss)
			}
			if stats != nil {
				stats.abandoned.Add(loss)
			}
		} else {
			i.writeDropped.Add(loss)
			if i.config.Metrics != nil {
				i.config.Metrics.IngestDropped("write", loss)
			}
			if stats != nil {
				stats.writeDropped.Add(loss)
			}
		}
	}
	return err
}

func (i *Ingester) recordInputLoss(stats *SessionStatsHandle, cancelled bool) {
	i.received.Add(1)
	if i.config.Metrics != nil {
		i.config.Metrics.IngestReceived(1)
	}
	if stats != nil {
		stats.received.Add(1)
	}
	reason := "write"
	if cancelled {
		reason = "abandoned"
		i.abandoned.Add(1)
		if stats != nil {
			stats.abandoned.Add(1)
		}
	} else {
		i.writeDropped.Add(1)
		if stats != nil {
			stats.writeDropped.Add(1)
		}
	}
	if i.config.Metrics != nil {
		i.config.Metrics.IngestDropped(reason, 1)
	}
}

func (i *Ingester) recordQueueDrop(stats *SessionStatsHandle) {
	i.queueDropped.Add(1)
	if i.config.Metrics != nil {
		i.config.Metrics.IngestDropped("queue", 1)
	}
	if stats != nil {
		stats.queueDropped.Add(1)
	}
}

func (i *Ingester) newSessionProcessor() sessionProcessor {
	return sessionProcessor{
		reassembler: protocol.NewReassemblerWithBudget(protocol.DefaultPerFlowLimit, i.reassemblyBudget),
		connections: newConnectionTracker(),
	}
}

func (i *Ingester) consumeBatches(ctx context.Context, meta traffic.SessionMetadata, queue <-chan capture.Packet, stats *SessionStatsHandle, storeRaw bool, cancelCapture context.CancelFunc, finalFlushTimeout time.Duration) (int, error) {
	processor := i.newSessionProcessor()
	defer processor.reassembler.Close()
	packets := make([]traffic.PacketRecord, 0, i.config.BatchSize)
	raw := make([]traffic.RawPacket, 0, i.config.BatchSize)
	var messages []traffic.ProtocolMessage
	timer := time.NewTimer(i.config.BatchInterval)
	defer func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
	}()

	draining := false
	var cancelFlush context.CancelFunc
	defer func() {
		if cancelFlush != nil {
			cancelFlush()
		}
	}()
	startDrain := func() {
		draining = true
		cancelCapture()
		ctx, cancelFlush = context.WithTimeout(context.WithoutCancel(ctx), finalFlushTimeout)
	}
	flush := func() error {
		if !draining && cancelCapture != nil && finalFlushTimeout > 0 && ctx.Err() != nil {
			startDrain()
		}
		if len(packets) == 0 {
			return nil
		}
		if err := i.writer.WriteBatch(ctx, packets, raw, messages); err != nil {
			return fmt.Errorf("write ingestion batch: %w", err)
		}
		count := uint64(len(packets))
		i.persisted.Add(count)
		if i.config.Metrics != nil {
			i.config.Metrics.IngestWritten(count)
		}
		if stats != nil {
			stats.persisted.Add(count)
		}
		if i.hub != nil {
			i.hub.PublishBatch(packets)
		}
		i.published.Add(count)
		if stats != nil {
			stats.published.Add(count)
		}
		packets = packets[:0]
		raw = raw[:0]
		messages = messages[:0]
		return nil
	}

	for {
		select {
		case <-ctx.Done():
			if draining || cancelCapture == nil || finalFlushTimeout <= 0 {
				return len(packets), ctx.Err()
			}
			startDrain()
		case packet, ok := <-queue:
			if !ok {
				if err := flush(); err != nil {
					return len(packets), err
				}
				return 0, nil
			}
			if i.config.Metrics != nil {
				i.config.Metrics.SetIngestQueueDepth(meta.SessionID, len(queue))
			}
			record := protocol.DecodePacket(packet, meta)
			applicationMessages := processor.parse(record)
			record.ApplicationPayload = nil
			packets = append(packets, record)
			if storeRaw {
				raw = append(raw, traffic.RawPacket{
					Key: record.Key, Timestamp: record.Timestamp, LinkType: record.LinkType,
					OriginalLength: record.OriginalLength, Data: packet.Data,
				})
			}
			for _, message := range applicationMessages {
				messages = append(messages, makeProtocolMessage(record, message))
			}
			if len(packets) >= i.config.BatchSize {
				if err := flush(); err != nil {
					return len(packets), err
				}
			}
		case <-timer.C:
			if err := flush(); err != nil {
				return len(packets), err
			}
			timer.Reset(i.config.BatchInterval)
		}
	}
}

type endpoint struct {
	ip   string
	port uint16
}

func lessEndpoint(a, b endpoint) bool {
	if a.ip != b.ip {
		return a.ip < b.ip
	}
	return a.port < b.port
}

type connectionKey struct {
	transport string
	low, high endpoint
}

type connectionState struct {
	id             uint64
	client, server endpoint
	fin            [2]bool
}

type connectionTracker struct {
	connections    map[connectionKey]*connectionState
	maxConnections int
}

func newConnectionTracker() *connectionTracker {
	return &connectionTracker{connections: make(map[connectionKey]*connectionState), maxConnections: protocol.DefaultConnectionLimit}
}

func (t *connectionTracker) connectionFor(record traffic.PacketRecord) (uint64, protocol.Direction, bool) {
	return t.connectionForWithPresence(record, nil)
}

func (t *connectionTracker) connectionForWithPresence(record traffic.PacketRecord, hasConnection func(uint64) bool) (uint64, protocol.Direction, bool) {
	if record.SrcPort == nil || record.DstPort == nil || record.SrcIP == "" || record.DstIP == "" ||
		(record.TransportProtocol != "TCP" && record.TransportProtocol != "UDP") {
		return 0, protocol.DirectionClientToServer, false
	}
	source := endpoint{ip: record.SrcIP, port: *record.SrcPort}
	destination := endpoint{ip: record.DstIP, port: *record.DstPort}
	key := connectionKey{transport: record.TransportProtocol, low: source, high: destination}
	if lessEndpoint(destination, source) {
		key.low, key.high = destination, source
	}
	id := stableConnectionID(key)
	state := t.connections[key]
	connectionActive := false
	if record.TransportProtocol == "TCP" && record.SYN && hasConnection != nil {
		connectionActive = hasConnection(id)
	}
	if record.TransportProtocol == "TCP" && record.SYN && state == nil && !connectionActive &&
		t.maxConnections > 0 && len(t.connections) < t.maxConnections {
		state = &connectionState{id: id, client: key.low, server: key.high}
		t.connections[key] = state
	}
	if state != nil && record.SYN && !connectionActive {
		ack := record.TCPFlags != nil && *record.TCPFlags&0x0010 != 0
		if ack {
			state.client, state.server = destination, source
		} else {
			state.client, state.server = source, destination
		}
	}

	direction := protocol.DirectionServerToClient
	if state != nil {
		if source == state.client {
			direction = protocol.DirectionClientToServer
		}
	} else if source == key.low {
		direction = protocol.DirectionClientToServer
	}
	if state != nil {
		switch {
		case record.RST:
			delete(t.connections, key)
		case record.FIN:
			state.fin[direction] = true
			if state.fin[0] && state.fin[1] {
				delete(t.connections, key)
			}
		}
	}
	return id, direction, true
}

func stableConnectionID(key connectionKey) uint64 {
	hash := fnv.New64a()
	_, _ = hash.Write([]byte(key.transport))
	_, _ = hash.Write([]byte{0})
	for _, endpoint := range []endpoint{key.low, key.high} {
		_, _ = hash.Write([]byte(endpoint.ip))
		_, _ = hash.Write([]byte{0})
		var port [2]byte
		binary.BigEndian.PutUint16(port[:], endpoint.port)
		_, _ = hash.Write(port[:])
	}
	return hash.Sum64()
}

type sessionProcessor struct {
	reassembler *protocol.Reassembler
	connections *connectionTracker
}

func (p *sessionProcessor) parse(record traffic.PacketRecord) []protocol.ApplicationMessage {
	connectionID, direction, ok := p.connections.connectionForWithPresence(record, p.reassembler.HasConnection)
	if !ok {
		return nil
	}
	switch record.TransportProtocol {
	case "TCP":
		return p.reassembler.AcceptSegment(protocol.Segment{
			ConnectionID: connectionID, Direction: direction, TCPSequence: record.TCPSequence,
			SYN: record.SYN, FIN: record.FIN, RST: record.RST,
			PacketSequence: record.Key.Sequence, PacketTimestamp: record.Timestamp, Data: record.ApplicationPayload,
		})
	case "UDP":
		if len(record.ApplicationPayload) > 0 {
			return p.reassembler.AcceptDNSDatagramAt(connectionID, direction, record.Key.Sequence, record.ApplicationPayload, record.Timestamp)
		}
	}
	return nil
}

type applicationDetails struct {
	FlowID                 uint64  `json:"flow_id"`
	MessageSequence        uint64  `json:"message_id"`
	RequestMessageSequence *uint64 `json:"request_message_id"`
	Method                 string  `json:"method"`
	Target                 string  `json:"target"`
	HTTPStatus             *uint16 `json:"status"`
	Questions              []struct {
		Name string `json:"name"`
		Type string `json:"type"`
	} `json:"questions"`
	DNSResponseCode string `json:"response_code"`
}

func makeProtocolMessage(record traffic.PacketRecord, message protocol.ApplicationMessage) traffic.ProtocolMessage {
	var details applicationDetails
	_ = json.Unmarshal(message.FullDetailsJSON, &details)
	timestamp := message.Timestamp
	if timestamp.IsZero() {
		timestamp = record.Timestamp
	}
	result := traffic.ProtocolMessage{
		Key: record.Key, Timestamp: timestamp, FlowID: details.FlowID, Latency: message.Latency,
		MessageSequence: details.MessageSequence, Protocol: message.Protocol, Direction: record.Direction,
		RequestMessageSequence: details.RequestMessageSequence, Method: details.Method, Target: details.Target,
		HTTPStatus: details.HTTPStatus, DNSResponseCode: details.DNSResponseCode,
		DetailsJSON: string(message.FullDetailsJSON), PacketSequences: append([]uint64(nil), message.PacketSequences...),
	}
	if len(details.Questions) > 0 {
		result.DNSQuery = details.Questions[0].Name
		result.DNSType = details.Questions[0].Type
	}
	return result
}
