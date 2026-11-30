package ingest

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/fnv"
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

type Config struct {
	QueueSize, BatchSize int
	BatchInterval        time.Duration
}

type Stats struct {
	Received, Persisted, Published, QueueDropped uint64
}

type Ingester struct {
	writer BatchWriter
	hub    *Hub
	config Config

	received, persisted, published, queueDropped atomic.Uint64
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
	return &Ingester{writer: writer, hub: hub, config: config}
}

func (i *Ingester) Stats() Stats {
	return Stats{
		Received:     i.received.Load(),
		Persisted:    i.persisted.Load(),
		Published:    i.published.Load(),
		QueueDropped: i.queueDropped.Load(),
	}
}

func (i *Ingester) RunSession(ctx context.Context, meta traffic.SessionMetadata, input <-chan capture.Packet) error {
	ctx, cancel := context.WithCancel(ctx)
	queue := make(chan capture.Packet, i.config.QueueSize)
	pumpDone := make(chan struct{})
	go func() {
		defer close(pumpDone)
		defer close(queue)
		for {
			select {
			case <-ctx.Done():
				return
			case packet, ok := <-input:
				if !ok {
					return
				}
				i.received.Add(1)
				select {
				case queue <- packet:
				default:
					i.recordQueueDrop()
				}
			}
		}
	}()

	err := i.consumeBatches(ctx, meta, queue)
	cancel()
	<-pumpDone
	return err
}

func (i *Ingester) recordQueueDrop() {
	i.queueDropped.Add(1)
}

func (i *Ingester) consumeBatches(ctx context.Context, meta traffic.SessionMetadata, queue <-chan capture.Packet) error {
	processor := sessionProcessor{
		reassembler: protocol.NewReassembler(protocol.DefaultPerFlowLimit, protocol.DefaultGlobalLimit),
		connections: newConnectionTracker(),
	}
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

	flush := func() error {
		if len(packets) == 0 {
			return nil
		}
		if err := i.writer.WriteBatch(ctx, packets, raw, messages); err != nil {
			return fmt.Errorf("write ingestion batch: %w", err)
		}
		count := uint64(len(packets))
		i.persisted.Add(count)
		if i.hub != nil {
			for _, packet := range packets {
				i.hub.Publish(packet)
			}
		}
		i.published.Add(count)
		packets = packets[:0]
		raw = raw[:0]
		messages = messages[:0]
		return nil
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case packet, ok := <-queue:
			if !ok {
				return flush()
			}
			record := protocol.DecodePacket(packet, meta)
			applicationMessages := processor.parse(record)
			record.ApplicationPayload = nil
			packets = append(packets, record)
			raw = append(raw, traffic.RawPacket{
				Key: record.Key, Timestamp: record.Timestamp, LinkType: record.LinkType, Data: packet.Data,
			})
			for _, message := range applicationMessages {
				messages = append(messages, makeProtocolMessage(record, message))
			}
			if len(packets) >= i.config.BatchSize {
				if err := flush(); err != nil {
					return err
				}
			}
		case <-timer.C:
			if err := flush(); err != nil {
				return err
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
	if record.TransportProtocol == "TCP" && record.SYN && state == nil &&
		t.maxConnections > 0 && len(t.connections) < t.maxConnections {
		state = &connectionState{id: id, client: key.low, server: key.high}
		t.connections[key] = state
	}
	if state != nil && record.SYN {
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
	connectionID, direction, ok := p.connections.connectionFor(record)
	if !ok {
		return nil
	}
	switch record.TransportProtocol {
	case "TCP":
		return p.reassembler.AcceptSegment(protocol.Segment{
			ConnectionID: connectionID, Direction: direction, TCPSequence: record.TCPSequence,
			SYN: record.SYN, FIN: record.FIN, RST: record.RST,
			PacketSequence: record.Key.Sequence, Data: record.ApplicationPayload,
		})
	case "UDP":
		if len(record.ApplicationPayload) > 0 {
			return p.reassembler.AcceptDNSDatagram(connectionID, direction, record.Key.Sequence, record.ApplicationPayload)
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
	result := traffic.ProtocolMessage{
		Key: record.Key, Timestamp: record.Timestamp, FlowID: details.FlowID,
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
