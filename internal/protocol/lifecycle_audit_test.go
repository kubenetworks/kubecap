package protocol

import (
	"strings"
	"testing"
	"time"
)

func TestDNSBatchOverflowStopsAndReleasesBeforeRSTAndIdle(t *testing.T) {
	buildBatch := func() []byte {
		var wire []byte
		for i := 0; i < 300; i++ {
			wire = append(wire, tcpDNSFrame(testDNSPacket(t, false, uint16(i+1)))...)
		}
		return wire
	}
	for _, cleanup := range []string{"RST", "idle"} {
		t.Run(cleanup, func(t *testing.T) {
			r := NewReassembler(1<<20, 1<<20)
			now := time.Unix(10000, 0)
			r.now = func() time.Time { return now }
			r.AcceptSegment(Segment{ConnectionID: 700, Direction: DirectionClientToServer, TCPSequence: 1, PacketSequence: 1, Data: buildBatch()})
			if r.flows[700] == nil || !r.flows[700].disabled || r.used != 0 {
				t.Fatalf("DNS batch overflow retained state: flow=%#v used=%d", r.flows[700], r.used)
			}
			if cleanup == "RST" {
				r.AcceptSegment(Segment{ConnectionID: 700, RST: true, PacketSequence: 2})
			} else {
				now = now.Add(2*time.Minute + time.Nanosecond)
				r.AcceptSegment(Segment{ConnectionID: 701, SYN: true, TCPSequence: 1, PacketSequence: 2})
			}
			if r.flows[700] != nil || r.used != 0 {
				t.Fatalf("%s cleanup after DNS overflow failed: flow=%#v used=%d", cleanup, r.flows[700], r.used)
			}
		})
	}
}

func TestDisabledConnectionDoesNotLiveForeverAndTracksBothFINs(t *testing.T) {
	r := NewReassembler(1, 1)
	now := time.Unix(11000, 0)
	r.now = func() time.Time { return now }
	r.AcceptSegment(Segment{ConnectionID: 702, Direction: DirectionClientToServer, TCPSequence: 10, PacketSequence: 1, Data: []byte("G")})
	flow := r.flows[702]
	if flow == nil || !flow.disabled {
		t.Fatal("flow did not disable")
	}
	deadline := flow.expiry.deadline
	now = now.Add(time.Minute)
	for i := 0; i < 10; i++ {
		r.AcceptSegment(Segment{ConnectionID: 702, Direction: DirectionClientToServer, TCPSequence: 11, PacketSequence: uint64(i + 2), Data: []byte("x")})
	}
	if !flow.expiry.deadline.Equal(deadline) {
		t.Fatal("disabled data refreshed idle expiry")
	}
	r.AcceptSegment(Segment{ConnectionID: 702, Direction: DirectionClientToServer, TCPSequence: 11, FIN: true, PacketSequence: 20, Data: []byte("x")})
	if r.flows[702] == nil || !flow.directions[DirectionClientToServer].closed {
		t.Fatal("disabled sender FIN was not recorded")
	}
	r.AcceptSegment(Segment{ConnectionID: 702, Direction: DirectionServerToClient, TCPSequence: 90, FIN: true, PacketSequence: 21})
	if r.flows[702] != nil || r.used != 0 || len(r.expiry) != 0 {
		t.Fatalf("disabled two-direction close did not remove: flow=%#v used=%d heap=%d", r.flows[702], r.used, len(r.expiry))
	}

	r.AcceptSegment(Segment{ConnectionID: 703, Direction: DirectionClientToServer, TCPSequence: 1, PacketSequence: 22, Data: []byte("G")})
	r.AcceptSegment(Segment{ConnectionID: 703, RST: true, PacketSequence: 23})
	if r.flows[703] != nil || r.used != 0 {
		t.Fatal("RST was not unconditional for disabled flow")
	}
}

func TestHTTPAbsoluteTargetRedactsUserinfoQueryAndFragment(t *testing.T) {
	r := NewReassembler(4096, 4096)
	request := []byte("GET http://user:password@example.com/private?token=secret#fragment HTTP/1.1\r\nHost: example.com\r\n\r\n")
	msgs := r.AcceptSegment(Segment{ConnectionID: 704, Direction: DirectionClientToServer, TCPSequence: 1, PacketSequence: 1, Data: request})
	if len(msgs) != 1 {
		t.Fatalf("request messages = %#v", msgs)
	}
	if msgs[0].Summary != "GET http://example.com/private" {
		t.Fatalf("unsafe absolute-target summary %q", msgs[0].Summary)
	}
	redacted := string(msgs[0].RedactedDetailsJSON)
	for _, secret := range []string{"user", "password", "token", "secret", "fragment"} {
		if strings.Contains(redacted, secret) {
			t.Fatalf("redacted request contains %q: %s", secret, redacted)
		}
	}
	if got := messageDetails(t, msgs[0].FullDetailsJSON)["target"]; got != "http://user:password@example.com/private?token=secret#fragment" {
		t.Fatalf("full target was not preserved: %#v", got)
	}
	response := []byte("HTTP/1.1 204 No Content\r\n\r\n")
	msgs = r.AcceptSegment(Segment{ConnectionID: 704, Direction: DirectionServerToClient, TCPSequence: 50, PacketSequence: 2, Data: response})
	if len(msgs) != 1 {
		t.Fatalf("response messages = %#v", msgs)
	}
	correlation := string(msgs[0].RedactedDetailsJSON)
	if strings.Contains(correlation, "password") || strings.Contains(correlation, "token") || !strings.Contains(correlation, "http://example.com/private") {
		t.Fatalf("unsafe response correlation: %s", correlation)
	}
}

func TestPendingEntriesChargeMetadataAndMergeAdjacentRanges(t *testing.T) {
	r := NewReassembler(4096, 4096)
	r.AcceptSegment(Segment{ConnectionID: 705, Direction: DirectionClientToServer, TCPSequence: 0, SYN: true, PacketSequence: 1})
	r.AcceptSegment(Segment{ConnectionID: 705, Direction: DirectionClientToServer, TCPSequence: 100, PacketSequence: 2, Data: []byte("A")})
	r.AcceptSegment(Segment{ConnectionID: 705, Direction: DirectionClientToServer, TCPSequence: 102, PacketSequence: 3, Data: []byte("B")})
	flow := r.flows[705]
	entryCost := pendingEntryBytes + 1 + packetProvenanceBytes
	if r.used != 2*entryCost || flow.buffered != 2*entryCost {
		t.Fatalf("disjoint pending charge = flow %d global %d, want %d", flow.buffered, r.used, 2*entryCost)
	}
	r.AcceptSegment(Segment{ConnectionID: 705, RST: true, PacketSequence: 4})
	if r.used != 0 {
		t.Fatalf("pending RST charge not released: %d", r.used)
	}

	r.AcceptSegment(Segment{ConnectionID: 706, Direction: DirectionClientToServer, TCPSequence: 0, SYN: true, PacketSequence: 1})
	r.AcceptSegment(Segment{ConnectionID: 706, Direction: DirectionClientToServer, TCPSequence: 100, PacketSequence: 2, Data: []byte("A")})
	r.AcceptSegment(Segment{ConnectionID: 706, Direction: DirectionClientToServer, TCPSequence: 101, PacketSequence: 3, Data: []byte("B")})
	flow = r.flows[706]
	if got := len(flow.directions[DirectionClientToServer].pending); got != 1 {
		t.Fatalf("adjacent pending ranges were not merged: %d", got)
	}
	mergedCost := pendingEntryBytes + 2 + 2*packetProvenanceBytes + detectionRangeBytes
	if r.used != mergedCost || flow.buffered != mergedCost {
		t.Fatalf("merged pending charge = flow %d global %d, want %d", flow.buffered, r.used, mergedCost)
	}
	r.AcceptSegment(Segment{ConnectionID: 706, RST: true, PacketSequence: 4})
	if r.used != 0 {
		t.Fatalf("merged pending charge not released: %d", r.used)
	}
}

func TestPendingMetadataBudgetDisablesAndReleases(t *testing.T) {
	cost := pendingEntryBytes + 1 + packetProvenanceBytes
	r := NewReassembler(2*cost, 2*cost)
	r.AcceptSegment(Segment{ConnectionID: 707, Direction: DirectionClientToServer, TCPSequence: 0, SYN: true, PacketSequence: 1})
	r.AcceptSegment(Segment{ConnectionID: 707, Direction: DirectionClientToServer, TCPSequence: 100, PacketSequence: 2, Data: []byte("A")})
	r.AcceptSegment(Segment{ConnectionID: 707, Direction: DirectionClientToServer, TCPSequence: 102, PacketSequence: 3, Data: []byte("B")})
	r.AcceptSegment(Segment{ConnectionID: 707, Direction: DirectionClientToServer, TCPSequence: 104, PacketSequence: 4, Data: []byte("C")})
	if r.flows[707] == nil || !r.flows[707].disabled || r.used != 0 {
		t.Fatalf("pending metadata exhaustion did not disable cleanly: %#v used=%d", r.flows[707], r.used)
	}
	r.AcceptSegment(Segment{ConnectionID: 707, RST: true, PacketSequence: 5})
	if r.used != 0 || r.flows[707] != nil {
		t.Fatalf("pending metadata RST cleanup failed: used=%d", r.used)
	}
}
