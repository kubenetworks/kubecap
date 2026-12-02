package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/kubenetworks/kubecap/internal/capture"
	"github.com/kubenetworks/kubecap/internal/protocol"
	"github.com/kubenetworks/kubecap/internal/traffic"
)

const timeMillisecond = time.Millisecond

type writtenBatch struct {
	packets  []traffic.PacketRecord
	raw      []traffic.RawPacket
	messages []traffic.ProtocolMessage
}

type recordingWriter struct {
	mu          sync.Mutex
	batches     []writtenBatch
	err         error
	beforeWrite func()
	started     chan struct{}
	release     chan struct{}
	startOnce   sync.Once
	written     chan struct{}
}

func (w *recordingWriter) WriteBatch(_ context.Context, packets []traffic.PacketRecord, raw []traffic.RawPacket, messages []traffic.ProtocolMessage) error {
	if w.beforeWrite != nil {
		w.beforeWrite()
	}
	if w.started != nil {
		w.startOnce.Do(func() { close(w.started) })
		<-w.release
	}
	batch := writtenBatch{
		packets:  append([]traffic.PacketRecord(nil), packets...),
		raw:      append([]traffic.RawPacket(nil), raw...),
		messages: append([]traffic.ProtocolMessage(nil), messages...),
	}
	w.mu.Lock()
	w.batches = append(w.batches, batch)
	w.mu.Unlock()
	if w.written != nil {
		select {
		case w.written <- struct{}{}:
		default:
		}
	}
	return w.err
}

func (w *recordingWriter) snapshot() []writtenBatch {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]writtenBatch(nil), w.batches...)
}

type recordingIngestMetrics struct {
	mu               sync.Mutex
	received         uint64
	written          uint64
	dropped          map[string]uint64
	depth            int
	maxDepth         int
	reassemblyMemory int64
	reassemblyLimits map[string]int
}

func (m *recordingIngestMetrics) IngestReceived(count uint64) {
	m.mu.Lock()
	m.received += count
	m.mu.Unlock()
}
func (m *recordingIngestMetrics) IngestWritten(count uint64) {
	m.mu.Lock()
	m.written += count
	m.mu.Unlock()
}
func (m *recordingIngestMetrics) IngestDropped(reason string, count uint64) {
	m.mu.Lock()
	if m.dropped == nil {
		m.dropped = map[string]uint64{}
	}
	m.dropped[reason] += count
	m.mu.Unlock()
}
func (m *recordingIngestMetrics) SetIngestQueueDepth(_ string, depth int) {
	m.mu.Lock()
	m.depth = depth
	if depth > m.maxDepth {
		m.maxDepth = depth
	}
	m.mu.Unlock()
}

func (m *recordingIngestMetrics) SetReassemblyMemory(bytes int64) {
	m.mu.Lock()
	m.reassemblyMemory = bytes
	m.mu.Unlock()
}
func (m *recordingIngestMetrics) ReassemblyLimit(resource string) {
	m.mu.Lock()
	if m.reassemblyLimits == nil {
		m.reassemblyLimits = make(map[string]int)
	}
	m.reassemblyLimits[resource]++
	m.mu.Unlock()
}

func TestIngesterReportsIndependentCountersAndActualQueueDepth(t *testing.T) {
	metrics := &recordingIngestMetrics{}
	writer := &recordingWriter{}
	i := NewIngester(writer, nil, Config{QueueSize: 2, BatchSize: 1, BatchInterval: timeMillisecond, Metrics: metrics})
	input := make(chan capture.Packet, 2)
	for sequence := uint64(1); sequence <= 2; sequence++ {
		input <- capture.Packet{SessionID: "s", Generation: 1, Sequence: sequence, LinkType: 1, Data: minimalEthernetFrame()}
	}
	close(input)
	if err := i.RunSession(context.Background(), traffic.SessionMetadata{SessionID: "s"}, input); err != nil {
		t.Fatal(err)
	}
	metrics.mu.Lock()
	defer metrics.mu.Unlock()
	if metrics.received != 2 || metrics.written != 2 || metrics.depth != 0 || metrics.maxDepth < 1 || metrics.maxDepth > 2 || len(metrics.dropped) != 0 {
		t.Fatalf("ingestion metrics received=%d written=%d depth=%d max=%d drops=%v", metrics.received, metrics.written, metrics.depth, metrics.maxDepth, metrics.dropped)
	}
}

func TestIngesterUsesSharedProductionReassemblyBudgetAndMetrics(t *testing.T) {
	metrics := &recordingIngestMetrics{}
	budget := protocol.NewReservationBudget(40, metrics)
	i := NewIngester(&recordingWriter{}, nil, Config{ReassemblyBudget: budget})
	first := i.newSessionProcessor()
	second := i.newSessionProcessor()
	first.reassembler.Accept(20, 100, bytes.Repeat([]byte{'a'}, 30), 1, false)
	second.reassembler.Accept(20, 100, bytes.Repeat([]byte{'b'}, 30), 2, false)
	if first.reassembler == second.reassembler || budget.Used() != 30 {
		t.Fatal("ingestion did not pair Session-local flows with the shared budget")
	}
	metrics.mu.Lock()
	memory := metrics.reassemblyMemory
	limit := metrics.reassemblyLimits["memory"]
	metrics.mu.Unlock()
	if memory != 30 || limit != 1 {
		t.Fatalf("ingestion reassembly metrics memory=%d limits=%d, want 30/1", memory, limit)
	}
	first.reassembler.Close()
	second.reassembler.Close()
	if budget.Used() != 0 {
		t.Fatalf("Session cleanup retained %d shared bytes", budget.Used())
	}
}

func TestPublishAfterWrite(t *testing.T) {
	h := NewHub(1)
	packets, cancel := h.Subscribe("s", 1)
	defer cancel()
	w := &recordingWriter{beforeWrite: func() {
		select {
		case event := <-packets:
			t.Fatalf("published before persistence returned: %#v", event)
		default:
		}
	}}
	i := NewIngester(w, h, Config{QueueSize: 1, BatchSize: 1, BatchInterval: timeMillisecond})
	input := make(chan capture.Packet, 1)
	input <- capture.Packet{SessionID: "s", Generation: 1, Sequence: 1, LinkType: 1, OriginalLength: 150, Data: minimalEthernetFrame()}
	close(input)

	if err := i.RunSession(context.Background(), traffic.SessionMetadata{SessionID: "s"}, input); err != nil {
		t.Fatal(err)
	}
	batches := w.snapshot()
	if len(batches) != 1 || len(batches[0].packets) != 1 || len(batches[0].raw) != 1 {
		t.Fatalf("written batches = %#v", batches)
	}
	if batches[0].raw[0].OriginalLength != 150 {
		t.Fatalf("raw packet original length=%d, want 150", batches[0].raw[0].OriginalLength)
	}
	if len(batches[0].packets[0].ApplicationPayload) != 0 {
		t.Fatal("transient application payload was retained for persistence")
	}
	event := receiveLiveEvent(t, packets)
	if event.Packet == nil || event.Packet.Key.Sequence != 1 {
		t.Fatalf("published event = %#v", event)
	}
	if len(event.Packet.ApplicationPayload) != 0 {
		t.Fatal("transient application payload was published")
	}
}

func TestRunSessionWithOptionsCanOmitRawPackets(t *testing.T) {
	w := &recordingWriter{}
	i := NewIngester(w, nil, Config{QueueSize: 1, BatchSize: 1, BatchInterval: time.Hour})
	input := make(chan capture.Packet, 1)
	input <- udpDNSCapturePacket(t, 1)
	close(input)
	if err := i.RunSessionWithOptions(context.Background(), traffic.SessionMetadata{SessionID: "s"}, input, Options{StoreRaw: false}); err != nil {
		t.Fatal(err)
	}
	batches := w.snapshot()
	if len(batches) != 1 || len(batches[0].packets) != 1 || len(batches[0].messages) != 1 {
		t.Fatalf("decoded records/messages were not retained: %#v", batches)
	}
	if len(batches[0].raw) != 0 {
		t.Fatalf("storeRaw=false wrote %d raw packets", len(batches[0].raw))
	}
}

func TestCallerOwnedSessionStatsAreAttributedByGeneration(t *testing.T) {
	w := &recordingWriter{}
	i := NewIngester(w, NewHub(2), Config{QueueSize: 2, BatchSize: 1, BatchInterval: time.Hour})
	first := NewSessionStats("s", 1)
	second := NewSessionStats("s", 2)

	firstInput := make(chan capture.Packet, 1)
	firstInput <- capture.Packet{SessionID: "s", Generation: 1, Sequence: 1, LinkType: 1, Data: minimalEthernetFrame()}
	close(firstInput)
	if err := i.RunSessionWithStats(context.Background(), traffic.SessionMetadata{SessionID: "s"}, firstInput, first); err != nil {
		t.Fatal(err)
	}
	secondInput := make(chan capture.Packet, 1)
	secondInput <- capture.Packet{SessionID: "s", Generation: 2, Sequence: 1, LinkType: 1, Data: minimalEthernetFrame()}
	close(secondInput)
	if err := i.RunSessionWithStats(context.Background(), traffic.SessionMetadata{SessionID: "s"}, secondInput, second); err != nil {
		t.Fatal(err)
	}

	wantFirst := SessionStats{SessionID: "s", Generation: 1, Received: 1, Persisted: 1, Published: 1}
	if got := first.Snapshot(); !reflect.DeepEqual(got, wantFirst) {
		t.Fatalf("first generation stats = %#v, want %#v", got, wantFirst)
	}
	wantSecond := SessionStats{SessionID: "s", Generation: 2, Received: 1, Persisted: 1, Published: 1}
	if got := second.Snapshot(); !reflect.DeepEqual(got, wantSecond) {
		t.Fatalf("second generation stats = %#v, want %#v", got, wantSecond)
	}
	if got := i.Stats(); got.Received != 2 || got.Persisted != 2 || got.Dropped != 0 {
		t.Fatalf("aggregate stats = %#v", got)
	}
}

func TestPersistenceFailureDoesNotPublish(t *testing.T) {
	writeError := errors.New("storage unavailable")
	w := &recordingWriter{err: writeError}
	h := NewHub(1)
	events, cancel := h.Subscribe("s", 1)
	defer cancel()
	i := NewIngester(w, h, Config{QueueSize: 1, BatchSize: 1, BatchInterval: time.Hour})
	input := make(chan capture.Packet, 1)
	input <- capture.Packet{SessionID: "s", Generation: 1, Sequence: 1, LinkType: 1, Data: minimalEthernetFrame()}
	close(input)

	if err := i.RunSession(context.Background(), traffic.SessionMetadata{SessionID: "s"}, input); !errors.Is(err, writeError) {
		t.Fatalf("RunSession error = %v, want %v", err, writeError)
	}
	select {
	case event := <-events:
		t.Fatalf("failed batch was published: %#v", event)
	default:
	}
	if stats := i.Stats(); stats.Persisted != 0 || stats.Published != 0 {
		t.Fatalf("failed write counters = %#v", stats)
	}
}

func TestInputCloseDrainsCompleteAndPartialBatches(t *testing.T) {
	w := &recordingWriter{}
	h := NewHub(1)
	events, cancel := h.Subscribe("s", 8)
	defer cancel()
	i := NewIngester(w, h, Config{QueueSize: 8, BatchSize: 2, BatchInterval: time.Hour})
	input := make(chan capture.Packet, 5)
	for sequence := uint64(1); sequence <= 5; sequence++ {
		input <- capture.Packet{SessionID: "s", Generation: 1, Sequence: sequence, LinkType: 1, Data: minimalEthernetFrame()}
	}
	close(input)

	if err := i.RunSession(context.Background(), traffic.SessionMetadata{SessionID: "s"}, input); err != nil {
		t.Fatal(err)
	}
	batches := w.snapshot()
	if len(batches) != 3 {
		t.Fatalf("batch count = %d, want 3", len(batches))
	}
	for index, want := range []int{2, 2, 1} {
		if got := len(batches[index].packets); got != want {
			t.Errorf("batch %d packets = %d, want %d", index, got, want)
		}
		if got := len(batches[index].raw); got != want {
			t.Errorf("batch %d raw packets = %d, want %d", index, got, want)
		}
	}
	sequence := uint64(1)
	for sequence <= 5 {
		event := receiveLiveEvent(t, events)
		packets := liveEventPackets(event)
		if len(packets) == 0 {
			t.Fatalf("event at sequence %d = %#v", sequence, event)
		}
		for _, packet := range packets {
			if packet.Key.Sequence != sequence {
				t.Fatalf("event at sequence %d = %#v", sequence, event)
			}
			sequence++
		}
	}
	stats := i.Stats()
	if stats.Received != 5 || stats.Persisted != 5 || stats.Published != 5 || stats.QueueDropped != 0 {
		t.Fatalf("stats = %#v", stats)
	}
}

func TestBatchIntervalFlushesWhileInputRemainsOpen(t *testing.T) {
	w := &recordingWriter{written: make(chan struct{}, 1)}
	h := NewHub(1)
	events, cancel := h.Subscribe("s", 1)
	defer cancel()
	i := NewIngester(w, h, Config{QueueSize: 2, BatchSize: 10, BatchInterval: 10 * timeMillisecond})
	input := make(chan capture.Packet, 1)
	input <- capture.Packet{SessionID: "s", Generation: 1, Sequence: 1, LinkType: 1, Data: minimalEthernetFrame()}
	done := make(chan error, 1)
	go func() { done <- i.RunSession(context.Background(), traffic.SessionMetadata{SessionID: "s"}, input) }()

	select {
	case <-w.written:
	case <-time.After(2 * time.Second):
		t.Fatal("partial batch was not flushed at the configured interval")
	}
	if event := receiveLiveEvent(t, events); event.Packet == nil {
		t.Fatalf("interval event = %#v", event)
	}
	close(input)
	if err := waitRunSession(t, done); err != nil {
		t.Fatal(err)
	}
}

func TestBoundedQueueDropsAndCountsOverflow(t *testing.T) {
	w := &recordingWriter{started: make(chan struct{}), release: make(chan struct{})}
	h := NewHub(1)
	events, cancel := h.Subscribe("s", 4)
	defer cancel()
	i := NewIngester(w, h, Config{QueueSize: 1, BatchSize: 1, BatchInterval: time.Hour})
	input := make(chan capture.Packet)
	degraded := make(chan struct{}, 2)
	done := make(chan error, 1)
	go func() {
		done <- i.RunSessionWithOptions(context.Background(), traffic.SessionMetadata{SessionID: "s"}, input, Options{StoreRaw: true, OnQueueDrop: func() { degraded <- struct{}{} }})
	}()

	input <- capture.Packet{SessionID: "s", Generation: 1, Sequence: 1, LinkType: 1, Data: minimalEthernetFrame()}
	select {
	case <-w.started:
	case <-time.After(2 * time.Second):
		t.Fatal("first batch did not reach blocking writer")
	}
	for sequence := uint64(2); sequence <= 4; sequence++ {
		input <- capture.Packet{SessionID: "s", Generation: 1, Sequence: sequence, LinkType: 1, Data: minimalEthernetFrame()}
	}
	close(input)
	waitForStats(t, i, Stats{Received: 4, QueueDropped: 2})
	if len(degraded) != 2 {
		t.Fatalf("queue drops produced %d degradation notifications, want 2", len(degraded))
	}
	close(w.release)
	if err := waitRunSession(t, done); err != nil {
		t.Fatal(err)
	}

	stats := i.Stats()
	if stats.Received != 4 || stats.QueueDropped != 2 || stats.Persisted != 2 || stats.Published != 2 {
		t.Fatalf("stats = %#v", stats)
	}
	for _, sequence := range []uint64{1, 2} {
		if event := receiveLiveEvent(t, events); event.Packet == nil || event.Packet.Key.Sequence != sequence {
			t.Fatalf("retained event = %#v, want sequence %d", event, sequence)
		}
	}
}

func TestContextCancellationReturnsWithOpenInput(t *testing.T) {
	i := NewIngester(&recordingWriter{}, NewHub(1), Config{QueueSize: 1, BatchSize: 1, BatchInterval: time.Hour})
	ctx, cancel := context.WithCancel(context.Background())
	input := make(chan capture.Packet)
	done := make(chan error, 1)
	go func() { done <- i.RunSession(ctx, traffic.SessionMetadata{SessionID: "s"}, input) }()
	cancel()
	if err := waitRunSession(t, done); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunSession error = %v, want context cancellation", err)
	}
}

func TestGracefulCancellationFlushesPendingBatchWithLiveContext(t *testing.T) {
	writer := &recordingWriter{}
	i := NewIngester(writer, NewHub(1), Config{QueueSize: 1, BatchSize: 10, BatchInterval: time.Hour})
	ctx, cancel := context.WithCancel(context.Background())
	input := make(chan capture.Packet, 1)
	input <- capture.Packet{SessionID: "s", Generation: 3, Sequence: 1, LinkType: 1, Data: minimalEthernetFrame()}
	stats := NewSessionStats("s", 3)
	var closeOnce sync.Once
	cancel()
	err := i.RunSessionWithOptions(ctx, traffic.SessionMetadata{SessionID: "s"}, input, Options{
		Stats: stats, StoreRaw: true, FinalFlushTimeout: time.Second,
		CancelCapture: func() { closeOnce.Do(func() { close(input) }) },
	})
	if err != nil {
		t.Fatalf("graceful cancellation error=%v, want final flush", err)
	}
	if batches := writer.snapshot(); len(batches) != 1 || len(batches[0].packets) != 1 {
		t.Fatalf("final batches=%#v, want one pending packet", batches)
	}
	want := SessionStats{SessionID: "s", Generation: 3, Received: 1, Persisted: 1, Published: 1}
	if got := stats.Snapshot(); !reflect.DeepEqual(got, want) {
		t.Fatalf("graceful final stats=%#v, want %#v", got, want)
	}
}

func TestCoordinatedCancellationAccountsBufferedAgentInput(t *testing.T) {
	i := NewIngester(&recordingWriter{}, NewHub(1), Config{QueueSize: 5, BatchSize: 2, BatchInterval: time.Hour})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	input := make(chan capture.Packet, 100)
	for sequence := uint64(1); sequence <= 100; sequence++ {
		input <- capture.Packet{SessionID: "s", Generation: 9, Sequence: sequence, LinkType: 1, Data: minimalEthernetFrame()}
	}
	stats := NewSessionStats("s", 9)
	var closeOnce sync.Once
	err := i.RunSessionWithOptions(ctx, traffic.SessionMetadata{SessionID: "s"}, input, Options{Stats: stats, StoreRaw: true, CancelCapture: func() {
		closeOnce.Do(func() { close(input) })
	}})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("RunSession error=%v, want cancellation", err)
	}
	want := SessionStats{SessionID: "s", Generation: 9, Received: 100, Abandoned: 100, Dropped: 100}
	if got := stats.Snapshot(); !reflect.DeepEqual(got, want) {
		t.Fatalf("coordinated cancellation stats=%#v, want %#v", got, want)
	}
}

type contextBlockingWriter struct {
	started chan struct{}
	once    sync.Once
}

func (w *contextBlockingWriter) WriteBatch(ctx context.Context, _ []traffic.PacketRecord, _ []traffic.RawPacket, _ []traffic.ProtocolMessage) error {
	w.once.Do(func() { close(w.started) })
	<-ctx.Done()
	return ctx.Err()
}

func TestCancellationAccountsCurrentBatchAndAcceptedQueue(t *testing.T) {
	w := &contextBlockingWriter{started: make(chan struct{})}
	// All six inputs fit regardless of pump/consumer scheduling; the writer
	// handshake still proves that the current batch is included in the loss.
	i := NewIngester(w, NewHub(1), Config{QueueSize: 6, BatchSize: 2, BatchInterval: time.Hour})
	sessionStats := NewSessionStats("s", 7)
	ctx, cancel := context.WithCancel(context.Background())
	input := make(chan capture.Packet, 6)
	for sequence := uint64(1); sequence <= 6; sequence++ {
		input <- capture.Packet{SessionID: "s", Generation: 7, Sequence: sequence, LinkType: 1, Data: minimalEthernetFrame()}
	}
	done := make(chan error, 1)
	go func() {
		done <- i.RunSessionWithStats(ctx, traffic.SessionMetadata{SessionID: "s"}, input, sessionStats)
	}()
	select {
	case <-w.started:
	case <-time.After(2 * time.Second):
		t.Fatal("current batch did not reach writer")
	}
	waitForStats(t, i, Stats{Received: 6})
	cancel()

	if err := waitRunSession(t, done); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunSession error = %v, want cancellation", err)
	}
	want := SessionStats{SessionID: "s", Generation: 7, Received: 6, Abandoned: 6, Dropped: 6}
	if got := sessionStats.Snapshot(); !reflect.DeepEqual(got, want) {
		t.Fatalf("session stats = %#v, want %#v", got, want)
	}
	aggregate := i.Stats()
	if aggregate.Received != 6 || aggregate.Abandoned != 6 || aggregate.WriteDropped != 0 || aggregate.QueueDropped != 0 || aggregate.Dropped != 6 || aggregate.Persisted != 0 {
		t.Fatalf("aggregate cancellation stats = %#v", aggregate)
	}
	if aggregate.Received != aggregate.Persisted+aggregate.Dropped {
		t.Fatalf("received does not reconcile with persisted+loss: %#v", aggregate)
	}
}

func TestWriterErrorAccountsCurrentBatchAndAcceptedQueue(t *testing.T) {
	writeError := errors.New("write failed")
	w := &recordingWriter{err: writeError, started: make(chan struct{}), release: make(chan struct{})}
	i := NewIngester(w, NewHub(1), Config{QueueSize: 6, BatchSize: 2, BatchInterval: time.Hour})
	sessionStats := NewSessionStats("s", 8)
	input := make(chan capture.Packet, 6)
	for sequence := uint64(1); sequence <= 6; sequence++ {
		input <- capture.Packet{SessionID: "s", Generation: 8, Sequence: sequence, LinkType: 1, Data: minimalEthernetFrame()}
	}
	done := make(chan error, 1)
	go func() {
		done <- i.RunSessionWithStats(context.Background(), traffic.SessionMetadata{SessionID: "s"}, input, sessionStats)
	}()
	select {
	case <-w.started:
	case <-time.After(2 * time.Second):
		t.Fatal("current batch did not reach writer")
	}
	waitForStats(t, i, Stats{Received: 6})
	close(w.release)

	if err := waitRunSession(t, done); !errors.Is(err, writeError) {
		t.Fatalf("RunSession error = %v, want write failure", err)
	}
	want := SessionStats{SessionID: "s", Generation: 8, Received: 6, WriteDropped: 6, Dropped: 6}
	if got := sessionStats.Snapshot(); !reflect.DeepEqual(got, want) {
		t.Fatalf("session stats = %#v, want %#v", got, want)
	}
	aggregate := i.Stats()
	if aggregate.Received != 6 || aggregate.WriteDropped != 6 || aggregate.Abandoned != 0 || aggregate.QueueDropped != 0 || aggregate.Dropped != 6 || aggregate.Persisted != 0 {
		t.Fatalf("aggregate write-error stats = %#v", aggregate)
	}
	if aggregate.Received != aggregate.Persisted+aggregate.Dropped {
		t.Fatalf("received does not reconcile with persisted+loss: %#v", aggregate)
	}
}

func TestWriterErrorStopsPumpWithOpenInput(t *testing.T) {
	writeError := errors.New("write failed")
	i := NewIngester(&recordingWriter{err: writeError}, NewHub(1), Config{QueueSize: 1, BatchSize: 1, BatchInterval: time.Hour})
	input := make(chan capture.Packet)
	done := make(chan error, 1)
	go func() { done <- i.RunSession(context.Background(), traffic.SessionMetadata{SessionID: "s"}, input) }()
	input <- capture.Packet{SessionID: "s", Generation: 1, Sequence: 1, LinkType: 1, Data: minimalEthernetFrame()}
	if err := waitRunSession(t, done); !errors.Is(err, writeError) {
		t.Fatalf("RunSession error = %v, want write failure", err)
	}
}

func TestConnectionTrackerUsesSYNThenStableCanonicalIdentity(t *testing.T) {
	tracker := newConnectionTracker()
	syn := testTransportRecord("10.0.0.2", "10.0.0.1", 50000, 80, "TCP")
	syn.SYN = true
	connectionID, direction, ok := tracker.connectionFor(syn)
	if !ok || direction != protocol.DirectionClientToServer {
		t.Fatalf("SYN direction = %v, ok=%v", direction, ok)
	}
	response := testTransportRecord("10.0.0.1", "10.0.0.2", 80, 50000, "TCP")
	responseID, responseDirection, ok := tracker.connectionFor(response)
	if !ok || responseID != connectionID || responseDirection != protocol.DirectionServerToClient {
		t.Fatalf("response identity=%d/%d direction=%v ok=%v", responseID, connectionID, responseDirection, ok)
	}

	midstream := newConnectionTracker()
	high := testTransportRecord("10.0.0.2", "10.0.0.1", 50001, 80, "TCP")
	_, highDirection, _ := midstream.connectionFor(high)
	low := testTransportRecord("10.0.0.1", "10.0.0.2", 80, 50001, "TCP")
	lowID, lowDirection, _ := midstream.connectionFor(low)
	highID, repeatedHighDirection, _ := midstream.connectionFor(high)
	if highID != lowID || highDirection != protocol.DirectionServerToClient || repeatedHighDirection != protocol.DirectionServerToClient || lowDirection != protocol.DirectionClientToServer {
		t.Fatalf("canonical identity/directions are unstable: high=%d/%v low=%d/%v repeat=%d/%v", highID, highDirection, lowID, lowDirection, highID, repeatedHighDirection)
	}

	udp := testTransportRecord("10.0.0.2", "10.0.0.1", 50000, 80, "UDP")
	udpID, _, ok := tracker.connectionFor(udp)
	if !ok || udpID == connectionID {
		t.Fatalf("transport was not included in connection identity: TCP=%d UDP=%d ok=%v", connectionID, udpID, ok)
	}
}

func TestConnectionTrackerDoesNotRetainStatelessOrUndetectedTraffic(t *testing.T) {
	tracker := newConnectionTracker()
	for port := uint16(10000); port < 10100; port++ {
		midstream := testTransportRecord("10.0.0.2", "10.0.0.1", port, 80, "TCP")
		tracker.connectionFor(midstream)
		udp := testTransportRecord("10.0.0.2", "10.0.0.1", port, 53, "UDP")
		tracker.connectionFor(udp)
	}
	if got := len(tracker.connections); got != 0 {
		t.Fatalf("stateless midstream/UDP traffic retained %d connection entries", got)
	}
}

func TestConnectionTrackerBoundsAndReleasesSYNState(t *testing.T) {
	tracker := newConnectionTracker()
	tracker.maxConnections = 1
	first := testTransportRecord("10.0.0.1", "10.0.0.2", 40000, 80, "TCP")
	first.SYN = true
	tracker.connectionFor(first)
	second := testTransportRecord("10.0.0.1", "10.0.0.2", 40001, 80, "TCP")
	second.SYN = true
	tracker.connectionFor(second)
	if got := len(tracker.connections); got != 1 {
		t.Fatalf("connection entries = %d, want configured maximum 1", got)
	}

	firstFIN := first
	firstFIN.SYN = false
	firstFIN.FIN = true
	tracker.connectionFor(firstFIN)
	if got := len(tracker.connections); got != 1 {
		t.Fatal("one-sided FIN removed connection before the peer closed")
	}
	secondFIN := testTransportRecord("10.0.0.2", "10.0.0.1", 80, 40000, "TCP")
	secondFIN.FIN = true
	tracker.connectionFor(secondFIN)
	if got := len(tracker.connections); got != 0 {
		t.Fatal("two-sided FIN retained connection orientation")
	}

	tracker.connectionFor(first)
	firstRST := first
	firstRST.SYN = false
	firstRST.RST = true
	tracker.connectionFor(firstRST)
	if got := len(tracker.connections); got != 0 {
		t.Fatal("RST retained connection orientation")
	}
}

func TestRunSessionParsesBidirectionalHTTPWithoutSYN(t *testing.T) {
	w := &recordingWriter{}
	i := NewIngester(w, NewHub(1), Config{QueueSize: 4, BatchSize: 1, BatchInterval: time.Hour})
	request := []byte("GET /orders?token=secret HTTP/1.1\r\nHost: shop.example\r\n\r\n")
	response := []byte("HTTP/1.1 204 No Content\r\n\r\n")
	input := make(chan capture.Packet, 2)
	requestTime := time.Unix(1000, 0).UTC()
	requestPacket := tcpCapturePacket(t, "s", 10, "10.0.0.2", "10.0.0.1", 50000, 80, 100, false, false, false, request, capture.DirectionEgress)
	requestPacket.Timestamp = requestTime
	responsePacket := tcpCapturePacket(t, "s", 11, "10.0.0.1", "10.0.0.2", 80, 50000, 900, false, false, false, response, capture.DirectionIngress)
	responsePacket.Timestamp = requestTime.Add(375 * time.Millisecond)
	input <- requestPacket
	input <- responsePacket
	close(input)

	if err := i.RunSession(context.Background(), traffic.SessionMetadata{SessionID: "s"}, input); err != nil {
		t.Fatal(err)
	}
	var messages []traffic.ProtocolMessage
	for _, batch := range w.snapshot() {
		if len(batch.packets) != 1 || len(batch.packets[0].ApplicationPayload) != 0 {
			t.Fatalf("packet persistence retained transient payload: %#v", batch.packets)
		}
		var details map[string]any
		if err := json.Unmarshal([]byte(batch.packets[0].DetailsJSON), &details); err != nil || len(details["layers"].([]any)) == 0 {
			t.Fatalf("captured frame did not persist real protocol details: %q", batch.packets[0].DetailsJSON)
		}
		messages = append(messages, batch.messages...)
	}
	if len(messages) != 2 {
		t.Fatalf("protocol messages = %#v", messages)
	}
	if messages[0].FlowID != messages[1].FlowID {
		t.Fatalf("bidirectional flow IDs differ: %d != %d", messages[0].FlowID, messages[1].FlowID)
	}
	if messages[0].Protocol != "HTTP/1.1" || messages[0].Method != "GET" || messages[0].Target != "/orders?token=secret" || messages[0].Direction != "egress" {
		t.Fatalf("request message = %#v", messages[0])
	}
	if messages[1].HTTPStatus == nil || *messages[1].HTTPStatus != 204 || messages[1].Direction != "ingress" {
		t.Fatalf("response message = %#v", messages[1])
	}
	if messages[1].RequestMessageSequence == nil || *messages[1].RequestMessageSequence != messages[0].MessageSequence {
		t.Fatalf("response correlation = %#v, request ID %d", messages[1].RequestMessageSequence, messages[0].MessageSequence)
	}
	if !messages[0].Timestamp.Equal(requestTime) || !messages[1].Timestamp.Equal(responsePacket.Timestamp) || messages[1].Latency != 375*time.Millisecond {
		t.Fatalf("message capture timestamps/latency = %s, %s/%s", messages[0].Timestamp, messages[1].Timestamp, messages[1].Latency)
	}
	if !reflect.DeepEqual(messages[0].PacketSequences, []uint64{10}) || !reflect.DeepEqual(messages[1].PacketSequences, []uint64{11}) {
		t.Fatalf("packet associations = %v and %v", messages[0].PacketSequences, messages[1].PacketSequences)
	}
}

func TestRunSessionLateSYNDoesNotReverseMidstreamDirection(t *testing.T) {
	w := &recordingWriter{}
	i := NewIngester(w, NewHub(1), Config{QueueSize: 4, BatchSize: 1, BatchInterval: time.Hour})
	firstRequest := []byte("GET /before-syn HTTP/1.1\r\nHost: shop.example\r\n\r\n")
	secondRequest := []byte("GET /after-syn HTTP/1.1\r\nHost: shop.example\r\n\r\n")
	input := make(chan capture.Packet, 3)
	// The high canonical endpoint speaks first, so its stable direction is
	// server-to-client. A late SYN must not move this existing reassembly flow.
	input <- tcpCapturePacket(t, "s", 30, "10.0.0.2", "10.0.0.1", 50000, 80, 1000, false, false, false, firstRequest, capture.DirectionEgress)
	input <- tcpCapturePacket(t, "s", 31, "10.0.0.2", "10.0.0.1", 50000, 80, 500, true, false, false, nil, capture.DirectionEgress)
	input <- tcpCapturePacket(t, "s", 32, "10.0.0.2", "10.0.0.1", 50000, 80, 1000+uint32(len(firstRequest)), false, false, false, secondRequest, capture.DirectionEgress)
	close(input)

	if err := i.RunSession(context.Background(), traffic.SessionMetadata{SessionID: "s"}, input); err != nil {
		t.Fatal(err)
	}
	var messages []traffic.ProtocolMessage
	for _, batch := range w.snapshot() {
		messages = append(messages, batch.messages...)
	}
	if len(messages) != 2 {
		t.Fatalf("messages after late SYN = %#v, want requests before and after SYN", messages)
	}
	if messages[0].Target != "/before-syn" || messages[1].Target != "/after-syn" {
		t.Fatalf("late SYN changed stream direction or sequence space: %#v", messages)
	}
	if messages[0].FlowID != messages[1].FlowID || messages[0].MessageSequence != 1 || messages[1].MessageSequence != 2 {
		t.Fatalf("late SYN split or rekeyed the flow: %#v", messages)
	}
	if !reflect.DeepEqual(messages[0].PacketSequences, []uint64{30}) || !reflect.DeepEqual(messages[1].PacketSequences, []uint64{32}) {
		t.Fatalf("late-SYN packet associations = %v and %v", messages[0].PacketSequences, messages[1].PacketSequences)
	}
}

func TestRunSessionParsesUDPDNSDatagram(t *testing.T) {
	w := &recordingWriter{}
	i := NewIngester(w, NewHub(1), Config{QueueSize: 1, BatchSize: 1, BatchInterval: time.Hour})
	input := make(chan capture.Packet, 1)
	input <- udpDNSCapturePacket(t, 20)
	close(input)
	if err := i.RunSession(context.Background(), traffic.SessionMetadata{SessionID: "s"}, input); err != nil {
		t.Fatal(err)
	}
	batches := w.snapshot()
	if len(batches) != 1 || len(batches[0].messages) != 1 {
		t.Fatalf("DNS batches = %#v", batches)
	}
	message := batches[0].messages[0]
	if message.Protocol != "DNS" || message.DNSQuery != "api.example.test" || message.DNSType != "A" || message.DNSResponseCode != "NOERROR" {
		t.Fatalf("DNS message = %#v", message)
	}
	if !reflect.DeepEqual(message.PacketSequences, []uint64{20}) {
		t.Fatalf("DNS packet associations = %v", message.PacketSequences)
	}
}

func TestIngesterConcurrentSessions(t *testing.T) {
	const sessions = 8
	const packetsPerSession = 20
	w := &recordingWriter{}
	h := NewHub(sessions)
	i := NewIngester(w, h, Config{QueueSize: packetsPerSession, BatchSize: 3, BatchInterval: timeMillisecond})
	var wait sync.WaitGroup
	for session := 0; session < sessions; session++ {
		sessionID := string(rune('a' + session))
		events, cancel := h.Subscribe(sessionID, packetsPerSession)
		input := make(chan capture.Packet, packetsPerSession)
		for sequence := 1; sequence <= packetsPerSession; sequence++ {
			input <- capture.Packet{SessionID: sessionID, Generation: 1, Sequence: uint64(sequence), LinkType: 1, Data: minimalEthernetFrame()}
		}
		close(input)
		wait.Add(1)
		go func() {
			defer wait.Done()
			if err := i.RunSession(context.Background(), traffic.SessionMetadata{SessionID: sessionID}, input); err != nil {
				t.Errorf("session %s: %v", sessionID, err)
			}
		}()
		wait.Add(1)
		go func() {
			defer wait.Done()
			defer cancel()
			sequence := 1
			for sequence <= packetsPerSession {
				event := receiveLiveEvent(t, events)
				packets := liveEventPackets(event)
				if len(packets) == 0 {
					t.Errorf("session %s event at %d = %#v", sessionID, sequence, event)
					return
				}
				for _, packet := range packets {
					if packet.Key.Sequence != uint64(sequence) {
						t.Errorf("session %s event at %d = %#v", sessionID, sequence, event)
						return
					}
					sequence++
				}
			}
		}()
	}
	wait.Wait()
	stats := i.Stats()
	if stats.Received != sessions*packetsPerSession || stats.Persisted != sessions*packetsPerSession || stats.Published != sessions*packetsPerSession || stats.QueueDropped != 0 {
		t.Fatalf("concurrent stats = %#v", stats)
	}
}

func liveEventPackets(event traffic.LiveEvent) []traffic.PacketRecord {
	if event.Gap != nil {
		return nil
	}
	if len(event.Batch) != 0 {
		return event.Batch
	}
	if event.Packet != nil {
		return []traffic.PacketRecord{*event.Packet}
	}
	return nil
}

func testTransportRecord(srcIP, dstIP string, srcPort, dstPort uint16, transport string) traffic.PacketRecord {
	return traffic.PacketRecord{SrcIP: srcIP, DstIP: dstIP, SrcPort: &srcPort, DstPort: &dstPort, TransportProtocol: transport}
}

func waitRunSession(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(2 * time.Second):
		t.Fatal("RunSession did not return")
		return nil
	}
}

func waitForStats(t *testing.T, ingester *Ingester, want Stats) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		got := ingester.Stats()
		if got.Received == want.Received && got.QueueDropped == want.QueueDropped {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("stats = %#v, want received=%d dropped=%d", got, want.Received, want.QueueDropped)
		}
		time.Sleep(timeMillisecond)
	}
}

func minimalEthernetFrame() []byte {
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IP{10, 0, 0, 1}, DstIP: net.IP{10, 0, 0, 2}}
	tcp := &layers.TCP{SrcPort: 12345, DstPort: 80, SYN: true, Window: 65535}
	if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
		panic(err)
	}
	eth := &layers.Ethernet{SrcMAC: []byte{0, 1, 2, 3, 4, 5}, DstMAC: []byte{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}
	data, err := serializeTestLayers(eth, ip, tcp)
	if err != nil {
		panic(err)
	}
	return data
}

func tcpCapturePacket(t *testing.T, sessionID string, sequence uint64, srcIP, dstIP string, srcPort, dstPort uint16, tcpSequence uint32, syn, ack, fin bool, payload []byte, direction capture.Direction) capture.Packet {
	t.Helper()
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.ParseIP(srcIP), DstIP: net.ParseIP(dstIP)}
	tcp := &layers.TCP{SrcPort: layers.TCPPort(srcPort), DstPort: layers.TCPPort(dstPort), Seq: tcpSequence, SYN: syn, ACK: ack, FIN: fin, Window: 65535}
	if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	eth := &layers.Ethernet{SrcMAC: []byte{0, 1, 2, 3, 4, 5}, DstMAC: []byte{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}
	values := []gopacket.SerializableLayer{eth, ip, tcp}
	if len(payload) > 0 {
		values = append(values, gopacket.Payload(payload))
	}
	data, err := serializeTestLayers(values...)
	if err != nil {
		t.Fatal(err)
	}
	return capture.Packet{SessionID: sessionID, Generation: 1, Sequence: sequence, Timestamp: time.Unix(100, int64(sequence)).UTC(), LinkType: 1, Direction: direction, OriginalLength: uint32(len(data)), Data: data}
}

func udpDNSCapturePacket(t *testing.T, sequence uint64) capture.Packet {
	t.Helper()
	query := &layers.DNS{ID: 0x1234, RD: true, Questions: []layers.DNSQuestion{{Name: []byte("api.example.test"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IP{10, 0, 0, 1}, DstIP: net.IP{8, 8, 8, 8}}
	udp := &layers.UDP{SrcPort: 53000, DstPort: 53}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	eth := &layers.Ethernet{SrcMAC: []byte{0, 1, 2, 3, 4, 5}, DstMAC: []byte{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}
	data, err := serializeTestLayers(eth, ip, udp, query)
	if err != nil {
		t.Fatal(err)
	}
	return capture.Packet{SessionID: "s", Generation: 1, Sequence: sequence, Timestamp: time.Unix(100, 0).UTC(), LinkType: 1, Direction: capture.DirectionEgress, OriginalLength: uint32(len(data)), Data: data}
}

func serializeTestLayers(values ...gopacket.SerializableLayer) ([]byte, error) {
	buffer := gopacket.NewSerializeBuffer()
	err := gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, values...)
	return append([]byte(nil), buffer.Bytes()...), err
}
