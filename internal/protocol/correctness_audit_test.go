package protocol

import (
	"encoding/binary"
	"fmt"
	"testing"
	"time"
)

func TestHTTPOutstandingExhaustionDisablesInsteadOfEvicting(t *testing.T) {
	r := NewReassembler(8192, 8192)
	r.maxHTTPRequests = 1
	first := []byte("HEAD /first HTTP/1.1\r\nHost: e\r\n\r\n")
	if msgs := r.AcceptSegment(Segment{ConnectionID: 600, Direction: DirectionClientToServer, TCPSequence: 100, PacketSequence: 1, Data: first}); len(msgs) != 1 {
		t.Fatalf("first request = %#v", msgs)
	}
	second := []byte("GET /second HTTP/1.1\r\nHost: e\r\n\r\n")
	r.AcceptSegment(Segment{ConnectionID: 600, Direction: DirectionClientToServer, TCPSequence: 100 + uint32(len(first)), PacketSequence: 2, Data: second})
	if r.flows[600] == nil || !r.flows[600].disabled {
		t.Fatal("outstanding-request exhaustion did not disable the connection")
	}
	response := []byte("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody")
	if msgs := r.AcceptSegment(Segment{ConnectionID: 600, Direction: DirectionServerToClient, TCPSequence: 900, PacketSequence: 3, Data: response}); len(msgs) != 0 {
		t.Fatalf("late response was guessed after eviction: %#v", msgs)
	}
	if r.used != 0 {
		t.Fatalf("disabled connection retained bytes: %d", r.used)
	}
}

func TestDNSOutstandingExhaustionDisablesInsteadOfEvicting(t *testing.T) {
	r := NewReassembler(8192, 8192)
	r.maxDNSQueries = 1
	r.AcceptDNSDatagram(601, DirectionClientToServer, 1, testDNSPacket(t, false, 1))
	r.AcceptDNSDatagram(601, DirectionClientToServer, 2, testDNSPacket(t, false, 2))
	if r.flows[601] == nil || !r.flows[601].disabled {
		t.Fatal("DNS outstanding-queue exhaustion did not disable the connection")
	}
	if msgs := r.AcceptDNSDatagram(601, DirectionServerToClient, 3, testDNSPacket(t, true, 1)); len(msgs) != 0 {
		t.Fatalf("delayed response correlated after eviction: %#v", msgs)
	}
	if r.used != 0 {
		t.Fatalf("disabled DNS connection retained bytes: %d", r.used)
	}
}

func TestDNSHeaderOnlyRefusedResponse(t *testing.T) {
	wire := make([]byte, 12)
	binary.BigEndian.PutUint16(wire[:2], 0x44)
	wire[2] = 0x80
	wire[3] = byte(layersDNSResponseCodeRefused)
	frame := tcpDNSFrame(wire)
	r := NewReassembler(4096, 4096)
	msgs := r.AcceptSegment(Segment{ConnectionID: 602, Direction: DirectionServerToClient, TCPSequence: 77, PacketSequence: 9, Data: frame})
	if len(msgs) != 1 || msgs[0].Summary != "DNS response REFUSED" {
		t.Fatalf("header-only DNS response = %#v", msgs)
	}
	assertPacketSequences(t, msgs[0], 9)
}

const layersDNSResponseCodeRefused = 5

func TestHTTPEarlyResponsesUseHeaderRegisteredRequest(t *testing.T) {
	r := NewReassembler(8192, 8192)
	requestHeader := []byte("POST /early HTTP/1.1\r\nHost: e\r\nContent-Length: 5\r\n\r\n")
	if msgs := r.AcceptSegment(Segment{ConnectionID: 603, Direction: DirectionClientToServer, TCPSequence: 1000, PacketSequence: 1, Data: append(requestHeader, 'a', 'b')}); len(msgs) != 0 {
		t.Fatalf("incomplete POST emitted request: %#v", msgs)
	}
	responses := []byte("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n")
	msgs := r.AcceptSegment(Segment{ConnectionID: 603, Direction: DirectionServerToClient, TCPSequence: 2000, PacketSequence: 2, Data: responses})
	if len(msgs) != 2 {
		t.Fatalf("early responses = %#v", msgs)
	}
	for i := range msgs {
		if got := messageDetails(t, msgs[i].RedactedDetailsJSON)["request_message_id"]; got != float64(1) {
			t.Fatalf("early response %d request ID = %#v", i, got)
		}
	}
	late := r.AcceptSegment(Segment{ConnectionID: 603, Direction: DirectionServerToClient, TCPSequence: 2000 + uint32(len(responses)), PacketSequence: 3, Data: []byte("HTTP/1.1 204 No Content\r\n\r\n")})
	if len(late) != 1 {
		t.Fatalf("late response = %#v", late)
	}
	if _, exists := messageDetails(t, late[0].RedactedDetailsJSON)["request_message_id"]; exists {
		t.Fatal("later response inherited retired POST request")
	}
	msgs = r.AcceptSegment(Segment{ConnectionID: 603, Direction: DirectionClientToServer, TCPSequence: 1000 + uint32(len(requestHeader)+2), PacketSequence: 4, Data: []byte("cde")})
	if len(msgs) != 1 || messageDetails(t, msgs[0].FullDetailsJSON)["message_id"] != float64(1) {
		t.Fatalf("completed early POST = %#v", msgs)
	}
}

func TestHTTPUpgradeAndCONNECTSwitchRemainingBytesToOpaque(t *testing.T) {
	for _, test := range []struct {
		name     string
		request  string
		response string
	}{
		{"CONNECT", "CONNECT example:443 HTTP/1.1\r\nHost: example\r\n\r\n", "HTTP/1.1 200 Connection Established\r\n\r\n"},
		{"101", "GET /socket HTTP/1.1\r\nHost: e\r\nUpgrade: websocket\r\n\r\n", "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := NewReassembler(8192, 8192)
			request := []byte(test.request)
			r.AcceptSegment(Segment{ConnectionID: 604, Direction: DirectionClientToServer, TCPSequence: 10, PacketSequence: 1, Data: request})
			wire := append([]byte(test.response), 0x16, 0x03, 0x03, 0, 20, 1, 2, 3)
			msgs := r.AcceptSegment(Segment{ConnectionID: 604, Direction: DirectionServerToClient, TCPSequence: 500, PacketSequence: 2, Data: wire})
			if len(msgs) != 1 {
				t.Fatalf("upgrade response = %#v", msgs)
			}
			if got := messageDetails(t, msgs[0].FullDetailsJSON)["body_bytes"]; got != float64(0) {
				t.Fatalf("tunnel bytes became HTTP body: %#v", got)
			}
			if !r.flows[604].upgraded || r.used != 0 {
				t.Fatalf("connection did not enter clean opaque mode: %#v used=%d", r.flows[604], r.used)
			}
			if msgs := r.AcceptSegment(Segment{ConnectionID: 604, Direction: DirectionServerToClient, TCPSequence: 500 + uint32(len(wire)), FIN: true, PacketSequence: 3, Data: []byte{9, 9, 9}}); len(msgs) != 0 {
				t.Fatalf("opaque bytes parsed: %#v", msgs)
			}
			r.AcceptSegment(Segment{ConnectionID: 604, Direction: DirectionClientToServer, TCPSequence: 10 + uint32(len(request)), FIN: true, PacketSequence: 4})
			if r.flows[604] != nil || r.used != 0 {
				t.Fatal("opaque connection did not close cleanly")
			}
		})
	}
}

func TestValidMessagesSurviveMalformedLaterMessageInSameSegment(t *testing.T) {
	t.Run("HTTP", func(t *testing.T) {
		r := NewReassembler(4096, 4096)
		wire := []byte("GET /valid HTTP/1.1\r\nHost: e\r\n\r\nBAD METHOD EXTRA TOKENS HTTP/1.1\r\n\r\n")
		msgs := r.AcceptSegment(Segment{ConnectionID: 605, Direction: DirectionClientToServer, TCPSequence: 1, PacketSequence: 8, Data: wire})
		if len(msgs) != 1 || msgs[0].Summary != "GET /valid" {
			t.Fatalf("valid HTTP prefix was discarded: %#v", msgs)
		}
		if !r.flows[605].disabled || r.used != 0 {
			t.Fatalf("malformed HTTP suffix did not cleanly disable: %#v used=%d", r.flows[605], r.used)
		}
	})
	t.Run("DNS", func(t *testing.T) {
		r := NewReassembler(4096, 4096)
		wire := append(tcpDNSFrame(testDNSPacket(t, false, 0)), 0, 1, 99)
		msgs := r.AcceptSegment(Segment{ConnectionID: 606, Direction: DirectionClientToServer, TCPSequence: 1, PacketSequence: 8, Data: wire})
		if len(msgs) != 1 {
			t.Fatalf("valid DNS prefix was discarded: %#v", msgs)
		}
		if !r.flows[606].disabled || r.used != 0 {
			t.Fatalf("malformed DNS suffix did not cleanly disable: %#v used=%d", r.flows[606], r.used)
		}
	})
}

func TestHTTPMixedLineEndingEmptyLines(t *testing.T) {
	for _, wire := range []string{
		"GET /mixed HTTP/1.1\r\nHost: e\r\n\n",
		"GET /mixed HTTP/1.1\nHost: e\n\r\n",
	} {
		r := NewReassembler(4096, 4096)
		msgs := r.AcceptSegment(Segment{ConnectionID: 607, Direction: DirectionClientToServer, TCPSequence: 1, PacketSequence: 1, Data: []byte(wire)})
		if len(msgs) != 1 || msgs[0].Summary != "GET /mixed" {
			t.Fatalf("mixed-line-ending request %q = %#v", wire, msgs)
		}
	}
}

func TestCorrelationChargesActualRetainedStrings(t *testing.T) {
	r := NewReassembler(8192, 8192)
	request := []byte("GET /a-target-that-is-longer-than-fixed-accounting HTTP/1.1\r\nHost: e\r\n\r\n")
	r.AcceptSegment(Segment{ConnectionID: 608, Direction: DirectionClientToServer, TCPSequence: 1, PacketSequence: 1, Data: request})
	flow := r.flows[608]
	if flow == nil || len(flow.httpRequests) != 1 {
		t.Fatalf("request context = %#v", flow)
	}
	ctx := flow.httpRequests[0]
	want := correlationEntryBytes + len(ctx.method) + len(ctx.target) + len(ctx.redactedTarget)
	if ctx.chargedBytes != want || flow.buffered != want || r.used != want {
		t.Fatalf("HTTP charge=%d flow=%d global=%d, want %d", ctx.chargedBytes, flow.buffered, r.used, want)
	}
	response := []byte("HTTP/1.1 204 No Content\r\n\r\n")
	r.AcceptSegment(Segment{ConnectionID: 608, Direction: DirectionServerToClient, TCPSequence: 1, PacketSequence: 2, Data: response})
	if r.used != 0 || flow.buffered != 0 {
		t.Fatalf("actual correlation charge not released: flow=%d global=%d", flow.buffered, r.used)
	}
}

func TestPacketProvenanceIsChargedAndReleased(t *testing.T) {
	r := NewReassembler(8192, 8192)
	for i := 0; i < 3; i++ {
		r.AcceptSegment(Segment{ConnectionID: 609, Direction: DirectionClientToServer, TCPSequence: uint32(1 + i), PacketSequence: uint64(10 + i), Data: []byte("GET"[i : i+1])})
	}
	flow := r.flows[609]
	minimum := 3 + 3*packetProvenanceBytes + 3*detectionRangeBytes
	if flow.buffered < minimum || r.used < minimum {
		t.Fatalf("packet metadata was not charged: flow=%d global=%d want at least %d", flow.buffered, r.used, minimum)
	}
	now := time.Now()
	r.now = func() time.Time { return now }
	r.touchConnectionLocked(flow, now)
	now = now.Add(2*time.Minute + time.Nanosecond)
	r.AcceptSegment(Segment{ConnectionID: 610, SYN: true, TCPSequence: 1, PacketSequence: 100})
	if r.flows[609] != nil || r.used != 0 {
		t.Fatalf("idle provenance was not released: flow=%#v used=%d", r.flows[609], r.used)
	}
}

func TestDNSCorrelationChargesQuestionAndReleasesOnce(t *testing.T) {
	r := NewReassembler(4096, 4096)
	r.AcceptDNSDatagram(614, DirectionClientToServer, 1, testDNSPacket(t, false, 0))
	queue := r.flows[614].dnsQueries[0x1234]
	if len(queue) != 1 {
		t.Fatalf("DNS queue = %#v", queue)
	}
	want := correlationEntryBytes + len(queue[0].question)
	if queue[0].chargedBytes != want || r.flows[614].buffered != want || r.used != want {
		t.Fatalf("DNS charge=%d flow=%d global=%d want=%d", queue[0].chargedBytes, r.flows[614].buffered, r.used, want)
	}
	r.AcceptDNSDatagram(614, DirectionServerToClient, 2, testDNSPacket(t, true, 0))
	if r.used != 0 || r.flows[614].buffered != 0 {
		t.Fatalf("DNS response did not release exact charge: flow=%d global=%d", r.flows[614].buffered, r.used)
	}
}

func TestPacketProvenanceCanExhaustBudgetWithoutPayloadGrowth(t *testing.T) {
	r := NewReassembler(1, 1)
	r.AcceptSegment(Segment{ConnectionID: 615, Direction: DirectionClientToServer, TCPSequence: 1, PacketSequence: 1, Data: []byte("G")})
	if r.flows[615] == nil || !r.flows[615].disabled || r.used != 0 {
		t.Fatalf("metadata-only exhaustion did not disable cleanly: %#v used=%d", r.flows[615], r.used)
	}
	r.AcceptSegment(Segment{ConnectionID: 615, RST: true, PacketSequence: 2})
	if r.used != 0 || r.flows[615] != nil {
		t.Fatalf("metadata-only RST cleanup failed: used=%d", r.used)
	}
}

func TestHTTPCallbacksClearedAfterFeed(t *testing.T) {
	r := NewReassembler(4096, 4096)
	wire := []byte("GET /callbacks HTTP/1.1\r\nHost: e\r\n\r\n")
	r.AcceptSegment(Segment{ConnectionID: 611, Direction: DirectionClientToServer, TCPSequence: 1, PacketSequence: 1, Data: wire})
	parser := r.flows[611].directions[DirectionClientToServer].http
	if parser.onEvent != nil || parser.onRequest != nil || parser.hint != nil {
		t.Fatal("HTTP parser retained feed callbacks after return")
	}
}

func TestManyDisjointPendingRangesBridgeExactly(t *testing.T) {
	r := NewReassembler(16384, 16384)
	r.AcceptSegment(Segment{ConnectionID: 612, Direction: DirectionClientToServer, TCPSequence: 0, SYN: true, PacketSequence: 1})
	wire := []byte("GET /many-ranges HTTP/1.1\r\nHost: example\r\nX-Long: 01234567890123456789012345678901234567890123456789012345678901234567890123456789\r\n\r\n")
	for start := 2; start < len(wire)-2; start += 4 {
		r.AcceptSegment(Segment{ConnectionID: 612, Direction: DirectionClientToServer, TCPSequence: uint32(1 + start), PacketSequence: uint64(100 + start), Data: wire[start : start+2]})
	}
	msgs := r.AcceptSegment(Segment{ConnectionID: 612, Direction: DirectionClientToServer, TCPSequence: 1, PacketSequence: 2, Data: wire})
	if len(msgs) != 1 || msgs[0].Summary != "GET /many-ranges" {
		t.Fatalf("bridged messages = %#v", msgs)
	}
	if got := messageDetails(t, msgs[0].FullDetailsJSON)["target"]; got != "/many-ranges" {
		t.Fatalf("target = %#v", got)
	}
	if len(msgs[0].PacketSequences) < 10 {
		t.Fatalf("packet provenance lost across ranges: %v", msgs[0].PacketSequences)
	}
}

func TestAuditResourceCleanupOnSecondCloseAndIdle(t *testing.T) {
	r := NewReassembler(4096, 4096)
	now := time.Unix(9000, 0)
	r.now = func() time.Time { return now }
	wire := []byte("POST /cleanup HTTP/1.1\r\nContent-Length: 4\r\n\r\nab")
	r.AcceptSegment(Segment{ConnectionID: 613, Direction: DirectionClientToServer, TCPSequence: 1, FIN: true, PacketSequence: 1, Data: wire})
	r.AcceptSegment(Segment{ConnectionID: 613, Direction: DirectionServerToClient, TCPSequence: 1, FIN: true, PacketSequence: 2})
	if r.flows[613] != nil || r.used != 0 || len(r.expiry) != 0 {
		t.Fatalf("second close did not release all state: flow=%#v used=%d heap=%d", r.flows[613], r.used, len(r.expiry))
	}
	for id := uint64(700); id < 705; id++ {
		r.AcceptSegment(Segment{ConnectionID: id, Direction: DirectionClientToServer, TCPSequence: 1, PacketSequence: id, Data: []byte(fmt.Sprintf("G%d", id))})
	}
	now = now.Add(2*time.Minute + time.Nanosecond)
	r.AcceptSegment(Segment{ConnectionID: 800, SYN: true, TCPSequence: 1, PacketSequence: 900})
	if r.used != 0 || len(r.expiry) != 1 {
		t.Fatalf("idle cleanup retained state: used=%d heap=%d", r.used, len(r.expiry))
	}
}
