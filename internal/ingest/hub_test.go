package ingest

import (
	"sync"
	"testing"
	"time"

	"github.com/kubenetworks/kubecap/internal/traffic"
)

func TestHubRoutesBySessionAndUnsubscribeCloses(t *testing.T) {
	h := NewHub(2)
	events, cancel := h.Subscribe("session-a", 2)
	other, cancelOther := h.Subscribe("session-b", 2)
	defer cancelOther()

	h.Publish(testLivePacket("session-a", 1))
	event := receiveLiveEvent(t, events)
	if event.Packet == nil || event.Packet.Key.Sequence != 1 || event.Gap != nil {
		t.Fatalf("event = %#v", event)
	}
	select {
	case event := <-other:
		t.Fatalf("packet crossed session boundary: %#v", event)
	default:
	}

	cancel()
	cancel()
	if _, ok := <-events; ok {
		t.Fatal("unsubscribed channel remains open")
	}
	h.Publish(testLivePacket("session-a", 2))
}

func TestHubSlowSubscriberReceivesLatestGap(t *testing.T) {
	h := NewHub(1)
	events, cancel := h.Subscribe("s", 1)
	defer cancel()

	h.Publish(testLivePacket("s", 1))
	h.Publish(testLivePacket("s", 2))
	h.Publish(testLivePacket("s", 3))

	event := receiveLiveEvent(t, events)
	if event.Packet != nil || event.Gap == nil {
		t.Fatalf("slow subscriber event = %#v, want gap", event)
	}
	if event.Gap.SessionID != "s" || event.Gap.LastSequence != 3 {
		t.Fatalf("gap = %#v, want session s through sequence 3", event.Gap)
	}

	h.Publish(testLivePacket("s", 4))
	if event := receiveLiveEvent(t, events); event.Packet == nil || event.Packet.Key.Sequence != 4 {
		t.Fatalf("subscriber did not resume after gap: %#v", event)
	}
}

func TestHubGapBoundaryIdentifiesUndeliveredPacket(t *testing.T) {
	h := NewHub(1)
	events, cancel := h.Subscribe("s", 1)
	defer cancel()

	h.Publish(testLivePacket("s", 41))
	h.Publish(testLivePacket("s", 42))
	event := receiveLiveEvent(t, events)
	if event.Gap == nil || event.Gap.Generation != 1 || event.Gap.FirstSequence != 41 || event.Gap.ThroughSequence != 42 || event.Gap.LastSequence != 42 {
		t.Fatalf("gap = %#v, want generation 1 inclusive range 41 through 42", event.Gap)
	}
	// Consumers recover both the drained packet and the current packet, and
	// deduplicate either one if live delivery also provides the same full key.
}

func TestHubBoundsClientRegistrations(t *testing.T) {
	h := NewHub(1)
	_, cancelFirst := h.Subscribe("first", 1)
	rejected, cancelRejected := h.Subscribe("second", 1)
	defer cancelRejected()
	if _, ok := <-rejected; ok {
		t.Fatal("registration above maxClients was accepted")
	}

	cancelFirst()
	events, cancelThird := h.Subscribe("third", 1)
	defer cancelThird()
	h.Publish(testLivePacket("third", 1))
	if event := receiveLiveEvent(t, events); event.Packet == nil {
		t.Fatalf("slot was not released by unsubscribe: %#v", event)
	}
}

func TestHubQueueDepthTracksBacklogAcrossSubscribers(t *testing.T) {
	h := NewHub(2)
	first, cancelFirst := h.Subscribe("s", 2)
	defer cancelFirst()
	second, cancelSecond := h.Subscribe("s", 2)
	defer cancelSecond()

	h.Publish(testLivePacket("s", 1))
	if got := h.QueueDepth("s"); got != 2 {
		t.Fatalf("depth after enqueue=%d, want 2", got)
	}
	receiveLiveEvent(t, first)
	if got := h.QueueDepth("s"); got != 1 {
		t.Fatalf("depth after channel read=%d, want 1", got)
	}
	cancelFirst()
	if got := h.QueueDepth("s"); got != 1 {
		t.Fatalf("depth after first unsubscribe=%d, want 1", got)
	}
	receiveLiveEvent(t, second)
	cancelSecond()
	if got := h.QueueDepth("s"); got != 0 {
		t.Fatalf("final depth=%d, want 0", got)
	}
}

func TestHubQueueDepthCallbackInitializesAndPreservesOtherSubscribers(t *testing.T) {
	h := NewHub(2)
	first, cancelFirst := h.Subscribe("s", 2)
	second, cancelSecond := h.Subscribe("s", 2)
	_, _ = first, second
	defer cancelSecond()
	h.Publish(testLivePacket("s", 1))
	var depths []int
	h.SetQueueDepthCallback(func(session string, depth int) {
		if session == "s" {
			depths = append(depths, depth)
		}
	})
	if len(depths) != 1 || depths[0] != 2 {
		t.Fatalf("callback did not initialize aggregate queued depth: %v", depths)
	}
	cancelFirst()
	if got := depths[len(depths)-1]; got != 1 {
		t.Fatalf("unsubscribe hid remaining subscriber queue: %v", depths)
	}
	cancelSecond()
	if got := depths[len(depths)-1]; got != 0 {
		t.Fatalf("final unsubscribe depth=%d, want 0", got)
	}
}

func TestHubPublishBatchBoundsBurstsWithoutGap(t *testing.T) {
	h := NewHub(1)
	events, cancel := h.Subscribe("s", 2)
	defer cancel()
	packets := make([]traffic.PacketRecord, traffic.LiveBatchSize)
	for index := range packets {
		packets[index] = testLivePacket("s", uint64(index+1))
	}
	h.PublishBatch(packets)
	event := receiveLiveEvent(t, events)
	if event.Gap != nil || len(event.Batch) != traffic.LiveBatchSize || event.Batch[0].Key.Sequence != 1 || event.Batch[len(event.Batch)-1].Key.Sequence != traffic.LiveBatchSize {
		t.Fatalf("batched burst produced loss or wrong bounds: %#v", event)
	}
	if depth := h.QueueDepth("s"); depth != 0 {
		t.Fatalf("queue depth after read=%d", depth)
	}
}

func TestHubGapRetainsDrainedGapAndSeparatesGenerations(t *testing.T) {
	h := NewHub(1)
	events, cancel := h.Subscribe("s", 1)
	defer cancel()
	h.Publish(testLivePacket("s", 1))
	h.Publish(testLivePacket("s", 2))
	secondGeneration := testLivePacket("s", 1)
	secondGeneration.Key.Generation = 2
	h.Publish(secondGeneration)
	gap := receiveLiveEvent(t, events).Gap
	if gap == nil || len(gap.Ranges) != 2 {
		t.Fatalf("gap=%#v, want two generation ranges", gap)
	}
	if gap.Ranges[0].Generation != 1 || gap.Ranges[0].FromSequence != 1 || gap.Ranges[0].ThroughSequence != 2 || gap.Ranges[1].Generation != 2 || gap.Ranges[1].FromSequence != 1 || gap.Ranges[1].ThroughSequence != 1 {
		t.Fatalf("generation ranges=%#v", gap.Ranges)
	}
}

func TestHubPublishBatchRetainsFullQueueGapAndLaterPackets(t *testing.T) {
	h := NewHub(1)
	events, cancel := h.Subscribe("s", 2)
	defer cancel()
	packets := make([]traffic.PacketRecord, 3*traffic.LiveBatchSize+2)
	for index := range packets {
		packets[index] = testLivePacket("s", uint64(index+1))
	}
	h.PublishBatch(packets)
	gap := receiveLiveEvent(t, events)
	if gap.Gap == nil || gap.Gap.FirstSequence != 1 || gap.Gap.ThroughSequence != 3*traffic.LiveBatchSize || gap.Gap.LastSequence != 3*traffic.LiveBatchSize {
		t.Fatalf("full batch queue did not retain inclusive drained-batch gap: %#v", gap)
	}
	last := receiveLiveEvent(t, events)
	if len(last.Batch) != 2 || last.Batch[0].Key.Sequence != 3*traffic.LiveBatchSize+1 || last.Batch[1].Key.Sequence != 3*traffic.LiveBatchSize+2 {
		t.Fatalf("packets after gap=%#v", last)
	}
}

func TestHubConcurrentPublishSubscribeAndUnsubscribe(t *testing.T) {
	h := NewHub(32)
	var wait sync.WaitGroup
	for client := 0; client < 16; client++ {
		events, cancel := h.Subscribe("s", 1)
		wait.Add(1)
		go func() {
			defer wait.Done()
			for range events {
			}
		}()
		wait.Add(1)
		go func() {
			defer wait.Done()
			cancel()
		}()
	}
	for sequence := uint64(1); sequence <= 1000; sequence++ {
		h.Publish(testLivePacket("s", sequence))
	}
	wait.Wait()
}

func testLivePacket(sessionID string, sequence uint64) traffic.PacketRecord {
	return traffic.PacketRecord{Key: traffic.PacketKey{SessionID: sessionID, Generation: 1, Sequence: sequence}}
}

func receiveLiveEvent(t *testing.T, events <-chan traffic.LiveEvent) traffic.LiveEvent {
	t.Helper()
	select {
	case event, ok := <-events:
		if !ok {
			t.Fatal("event channel closed unexpectedly")
		}
		return event
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for live event")
		return traffic.LiveEvent{}
	}
}
