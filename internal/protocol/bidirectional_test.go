package protocol

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/kubenetworks/kubecap/internal/traffic"
)

func TestAcceptSegmentSYNAndBidirectionalCorrelation(t *testing.T) {
	r := NewReassembler(4096, 16384)
	if msgs := r.AcceptSegment(Segment{ConnectionID: 100, Direction: DirectionClientToServer, TCPSequence: 1000, SYN: true, PacketSequence: 1}); len(msgs) != 0 {
		t.Fatalf("SYN messages = %#v", msgs)
	}
	request := []byte("GET /isn HTTP/1.1\r\nHost: example\r\n\r\n")
	msgs := r.AcceptSegment(Segment{ConnectionID: 100, Direction: DirectionClientToServer, TCPSequence: 1001, FIN: true, PacketSequence: 2, PacketTimestamp: time.Unix(100, 0), Data: request})
	if len(msgs) != 1 || msgs[0].Summary != "GET /isn" {
		t.Fatalf("request messages = %#v", msgs)
	}
	if r.flows[100] == nil {
		t.Fatal("request FIN removed connection before server response")
	}
	response := []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	msgs = r.AcceptSegment(Segment{ConnectionID: 100, Direction: DirectionServerToClient, TCPSequence: 9000, FIN: true, PacketSequence: 3, PacketTimestamp: time.Unix(100, 250*int64(time.Millisecond)), Data: response})
	if len(msgs) != 1 {
		t.Fatalf("response messages = %#v", msgs)
	}
	details := messageDetails(t, msgs[0].RedactedDetailsJSON)
	if details["request_message_id"] != float64(1) || details["message_id"] != float64(2) {
		t.Fatalf("bidirectional correlation = %#v", details)
	}
	assertPacketSequences(t, msgs[0], 3)
	if !msgs[0].Timestamp.Equal(time.Unix(100, 250*int64(time.Millisecond))) || msgs[0].Latency != 250*time.Millisecond {
		t.Fatalf("response capture timestamp/latency = %s/%s", msgs[0].Timestamp, msgs[0].Latency)
	}
	if r.flows[100] != nil || r.used != 0 || len(r.expiry) != 0 {
		t.Fatalf("closed connection was not centrally removed: flow=%#v used=%d heap=%d", r.flows[100], r.used, len(r.expiry))
	}
}

func TestAcceptSegmentDetectsHTTPRequestInEitherDirection(t *testing.T) {
	for _, requestDirection := range []Direction{DirectionClientToServer, DirectionServerToClient} {
		r := NewReassembler(4096, 4096)
		request := []byte("GET /canonical HTTP/1.1\r\nHost: example\r\n\r\n")
		messages := r.AcceptSegment(Segment{ConnectionID: 99, Direction: requestDirection, TCPSequence: 100, PacketSequence: 1, Data: request})
		if len(messages) != 1 || messages[0].Summary != "GET /canonical" {
			t.Fatalf("request direction %d messages = %#v", requestDirection, messages)
		}
		responseDirection := Direction(1 - requestDirection)
		response := []byte("HTTP/1.1 204 No Content\r\n\r\n")
		messages = r.AcceptSegment(Segment{ConnectionID: 99, Direction: responseDirection, TCPSequence: 900, PacketSequence: 2, Data: response})
		if len(messages) != 1 {
			t.Fatalf("response direction %d messages = %#v", responseDirection, messages)
		}
		if got := messageDetails(t, messages[0].RedactedDetailsJSON)["request_message_id"]; got != float64(1) {
			t.Fatalf("response direction %d correlation = %#v, want 1", responseDirection, got)
		}
	}
}

func TestAcceptSegmentMidstreamAndCustomHTTPTokenMethod(t *testing.T) {
	r := NewReassembler(4096, 4096)
	request := []byte("PROPFIND /midstream HTTP/1.1\r\nHost: example\r\nContent-Length: 3\r\n\r\nabc")
	for i, b := range request {
		msgs := r.AcceptSegment(Segment{ConnectionID: 101, Direction: DirectionClientToServer, TCPSequence: uint32(50000 + i), PacketSequence: uint64(i + 1), Data: []byte{b}})
		if i < len(request)-1 && len(msgs) != 0 {
			t.Fatalf("partial custom request emitted at %d: %#v", i, msgs)
		}
		if i == len(request)-1 {
			if len(msgs) != 1 || msgs[0].Summary != "PROPFIND /midstream" {
				t.Fatalf("custom method messages = %#v", msgs)
			}
			if got := messageDetails(t, msgs[0].FullDetailsJSON)["body"]; got != "abc" {
				t.Fatalf("body = %#v", got)
			}
			if len(msgs[0].PacketSequences) != len(request) {
				t.Fatalf("tiny-segment associations = %d, want %d", len(msgs[0].PacketSequences), len(request))
			}
		}
	}
}

func TestAcceptSegmentOutOfOrderFINProvenance(t *testing.T) {
	r := NewReassembler(4096, 4096)
	r.AcceptSegment(Segment{ConnectionID: 102, Direction: DirectionServerToClient, TCPSequence: 7000, SYN: true, PacketSequence: 1})
	wire := []byte("HTTP/1.0 200 OK\r\n\r\nbody-complete-at-fin")
	cut := 12
	if msgs := r.AcceptSegment(Segment{ConnectionID: 102, Direction: DirectionServerToClient, TCPSequence: uint32(7001 + cut), FIN: true, PacketSequence: 11, Data: wire[cut:]}); len(msgs) != 0 {
		t.Fatalf("out-of-order FIN messages = %#v", msgs)
	}
	msgs := r.AcceptSegment(Segment{ConnectionID: 102, Direction: DirectionServerToClient, TCPSequence: 7001, PacketSequence: 10, Data: wire[:cut]})
	if len(msgs) != 1 {
		t.Fatalf("messages = %#v", msgs)
	}
	assertPacketSequences(t, msgs[0], 10, 11)
	if got := messageDetails(t, msgs[0].FullDetailsJSON)["body"]; got != "body-complete-at-fin" {
		t.Fatalf("body = %#v", got)
	}
}

func TestAcceptSegmentIncompleteFINReleasesAllAccounting(t *testing.T) {
	r := NewReassembler(4096, 4096)
	wire := []byte("POST /incomplete HTTP/1.1\r\nContent-Length: 10\r\n\r\nab")
	msgs := r.AcceptSegment(Segment{ConnectionID: 103, Direction: DirectionClientToServer, TCPSequence: 44, FIN: true, PacketSequence: 1, Data: wire})
	if len(msgs) != 0 || r.used != 0 || r.flows[103].buffered != 0 {
		t.Fatalf("incomplete FIN retained state: msgs=%#v used=%d flow=%#v", msgs, r.used, r.flows[103])
	}
	if !r.flows[103].directions[DirectionClientToServer].closed {
		t.Fatal("FIN did not close sender direction")
	}
	if msgs := r.AcceptSegment(Segment{ConnectionID: 103, Direction: DirectionServerToClient, TCPSequence: 90, FIN: true, PacketSequence: 2}); len(msgs) != 0 {
		t.Fatalf("opposite FIN messages = %#v", msgs)
	}
	if r.flows[103] != nil || len(r.expiry) != 0 {
		t.Fatal("two closed directions were not removed")
	}
}

func TestAcceptSegmentBridgingOverlapDoesNotDuplicate(t *testing.T) {
	r := NewReassembler(4096, 4096)
	r.AcceptSegment(Segment{ConnectionID: 104, Direction: DirectionClientToServer, TCPSequence: 0, SYN: true, PacketSequence: 1})
	wire := []byte("GET /bridge HTTP/1.1\r\nHost: example\r\n\r\n")
	r.AcceptSegment(Segment{ConnectionID: 104, Direction: DirectionClientToServer, TCPSequence: 11, PacketSequence: 2, Data: wire[10:20]})
	r.AcceptSegment(Segment{ConnectionID: 104, Direction: DirectionClientToServer, TCPSequence: 1, PacketSequence: 3, Data: wire[:20]})
	msgs := r.AcceptSegment(Segment{ConnectionID: 104, Direction: DirectionClientToServer, TCPSequence: 21, PacketSequence: 4, Data: wire[20:]})
	if len(msgs) != 1 || msgs[0].Summary != "GET /bridge" {
		t.Fatalf("messages = %#v", msgs)
	}
	assertPacketSequences(t, msgs[0], 2, 3, 4)
	if got := messageDetails(t, msgs[0].FullDetailsJSON)["target"]; got != "/bridge" {
		t.Fatalf("target = %#v", got)
	}
}

func TestAcceptDNSDatagramCorrelationAndAssociations(t *testing.T) {
	query := testDNSPacket(t, false, 0)
	response := testDNSPacket(t, true, 0)
	r := NewReassembler(4096, 4096)
	if msgs := r.AcceptDNSDatagram(105, DirectionClientToServer, 20, query); len(msgs) != 1 {
		t.Fatalf("query messages = %#v", msgs)
	} else {
		assertPacketSequences(t, msgs[0], 20)
	}
	msgs := r.AcceptDNSDatagram(105, DirectionServerToClient, 21, response)
	if len(msgs) != 1 {
		t.Fatalf("response messages = %#v", msgs)
	}
	details := messageDetails(t, msgs[0].FullDetailsJSON)
	if details["message_id"] != float64(2) || details["request_message_id"] != float64(1) {
		t.Fatalf("UDP correlation = %#v", details)
	}
	assertPacketSequences(t, msgs[0], 21)
	if r.used != 0 {
		t.Fatalf("completed UDP correlation retained budget: %d", r.used)
	}
}

func TestAcceptDNSDatagramAtComputesCaptureLatency(t *testing.T) {
	query := testDNSPacket(t, false, 0)
	response := testDNSPacket(t, true, 0)
	r := NewReassembler(4096, 4096)
	requestTime := time.Unix(200, 0)
	r.AcceptDNSDatagramAt(105, DirectionClientToServer, 20, query, requestTime)
	messages := r.AcceptDNSDatagramAt(105, DirectionServerToClient, 21, response, requestTime.Add(40*time.Millisecond))
	if len(messages) != 1 || !messages[0].Timestamp.Equal(requestTime.Add(40*time.Millisecond)) || messages[0].Latency != 40*time.Millisecond {
		t.Fatalf("DNS response timestamp/latency = %#v", messages)
	}
}

func TestDNSDuplicateTransactionResponsesCorrelateFIFO(t *testing.T) {
	query := testDNSPacket(t, false, 0)
	response := testDNSPacket(t, true, 0)
	r := NewReassembler(4096, 4096)
	r.AcceptDNSDatagram(500, DirectionClientToServer, 1, query)
	r.AcceptDNSDatagram(500, DirectionClientToServer, 2, query)
	first := r.AcceptDNSDatagram(500, DirectionServerToClient, 3, response)
	second := r.AcceptDNSDatagram(500, DirectionServerToClient, 4, response)
	if len(first) != 1 || len(second) != 1 {
		t.Fatalf("responses = %#v, %#v", first, second)
	}
	if got := messageDetails(t, first[0].FullDetailsJSON)["request_message_id"]; got != float64(1) {
		t.Fatalf("first duplicate-ID response correlation = %#v, want 1", got)
	}
	if got := messageDetails(t, second[0].FullDetailsJSON)["request_message_id"]; got != float64(2) {
		t.Fatalf("second duplicate-ID response correlation = %#v, want 2", got)
	}
	if r.used != 0 {
		t.Fatalf("duplicate-ID responses released charges incorrectly: %d", r.used)
	}
	r.AcceptSegment(Segment{ConnectionID: 500, RST: true, PacketSequence: 5})
	if r.used != 0 || r.flows[500] != nil {
		t.Fatalf("RST after duplicate-ID responses leaked or double-released state: used=%d", r.used)
	}
}

func TestCorrelationQueuesAreBoundedAndBudgeted(t *testing.T) {
	r := NewReassembler(4096, 4*correlationEntryBytes)
	r.maxHTTPRequests = 2
	sequence := uint32(1000)
	for i := 0; i < 3; i++ {
		wire := []byte(fmt.Sprintf("GET /%d HTTP/1.1\r\nHost: e\r\n\r\n", i))
		msgs := r.AcceptSegment(Segment{ConnectionID: 106, Direction: DirectionClientToServer, TCPSequence: sequence, PacketSequence: uint64(i + 1), Data: wire})
		if i < 2 && len(msgs) != 1 || i == 2 && len(msgs) != 0 {
			t.Fatalf("request %d messages = %#v", i, msgs)
		}
		sequence += uint32(len(wire))
	}
	flow := r.flows[106]
	if flow == nil || !flow.disabled || len(flow.httpRequests) != 0 || flow.buffered != 0 || r.used != 0 {
		t.Fatalf("HTTP correlation is unbounded: %#v", flow)
	}

	dns := NewReassembler(4096, 3*correlationEntryBytes)
	dns.maxDNSQueries = 2
	for i := 0; i < 3; i++ {
		query := testDNSPacket(t, false, uint16(i+1))
		dns.AcceptDNSDatagram(107, DirectionClientToServer, uint64(i+1), query)
	}
	if dns.flows[107] == nil || !dns.flows[107].disabled || len(dns.flows[107].dnsQueries) != 0 {
		t.Fatalf("DNS ambiguity did not disable cleanly: %#v", dns.flows[107])
	}
	if got := len(dns.flows[107].dnsQueries); got > 2 {
		t.Fatalf("DNS transaction buckets = %d", got)
	}
	if dns.flows[107].buffered > 2*correlationEntryBytes || dns.used > 2*correlationEntryBytes {
		t.Fatalf("DNS correlation exceeded budget: flow=%d global=%d", dns.flows[107].buffered, dns.used)
	}
}

func TestGlobalConnectionBudgetRejectsZeroLengthAllocation(t *testing.T) {
	r := NewReassembler(4096, 4096)
	r.maxConnections = 2
	for id := uint64(1); id <= 100; id++ {
		r.AcceptSegment(Segment{ConnectionID: id, PacketSequence: id})
	}
	if len(r.flows) != 0 {
		t.Fatalf("pure ACK allocated connections: %d", len(r.flows))
	}
	r.AcceptSegment(Segment{ConnectionID: 1, SYN: true, TCPSequence: 10, PacketSequence: 101})
	r.AcceptSegment(Segment{ConnectionID: 2, SYN: true, TCPSequence: 20, PacketSequence: 102})
	r.AcceptSegment(Segment{ConnectionID: 3, SYN: true, TCPSequence: 30, PacketSequence: 103})
	if len(r.flows) != 2 || r.flows[3] != nil {
		t.Fatalf("connection budget not enforced: %#v", r.flows)
	}
	r.AcceptSegment(Segment{ConnectionID: 1, RST: true, PacketSequence: 104})
	r.AcceptSegment(Segment{ConnectionID: 3, SYN: true, TCPSequence: 30, PacketSequence: 105})
	if r.flows[1] != nil || r.flows[3] == nil || len(r.expiry) != 2 {
		t.Fatalf("RST did not release a budget slot: flows=%#v heap=%d", r.flows, len(r.expiry))
	}
}

func TestExpiryHeapUpdatesWithoutGrowingPerPacket(t *testing.T) {
	r := NewReassembler(4096, 4096)
	now := time.Unix(5000, 0)
	r.now = func() time.Time { return now }
	for i := 0; i < 100; i++ {
		r.AcceptSegment(Segment{ConnectionID: 108, SYN: i == 0, TCPSequence: 1, PacketSequence: uint64(i + 1)})
	}
	if len(r.expiry) != 1 {
		t.Fatalf("expiry entries grew per packet: %d", len(r.expiry))
	}
	now = now.Add(2*time.Minute + time.Nanosecond)
	r.AcceptSegment(Segment{ConnectionID: 109, SYN: true, TCPSequence: 1, PacketSequence: 200})
	if r.flows[108] != nil || len(r.expiry) != 1 {
		t.Fatalf("expiry heap did not remove idle connection: flows=%#v heap=%#v", r.flows, r.expiry)
	}
}

func TestProtocolDetectionLeavesUnknownTCPUnparsed(t *testing.T) {
	r := NewReassembler(4096, 4096)
	unknown := [][]byte{
		{0x16, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5},
		{0, 12, 0x12, 0x34, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	}
	for i, wire := range unknown {
		msgs := r.AcceptSegment(Segment{ConnectionID: uint64(200 + i), Direction: DirectionClientToServer, TCPSequence: 1, FIN: true, PacketSequence: 1, Data: wire})
		if len(msgs) != 0 || r.used != 0 {
			t.Fatalf("unknown input %d parsed or retained: msgs=%#v used=%d", i, msgs, r.used)
		}
	}
}

func TestApplicationDisableDoesNotAffectPacketDecoding(t *testing.T) {
	r := NewReassembler(4, 4)
	r.AcceptSegment(Segment{ConnectionID: 300, Direction: DirectionClientToServer, TCPSequence: 1, PacketSequence: 1, Data: bytes.Repeat([]byte{1}, 5)})
	if r.flows[300] == nil || !r.flows[300].disabled {
		t.Fatal("application flow was not disabled")
	}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: []byte{10, 0, 0, 1}, DstIP: []byte{10, 0, 0, 2}}
	tcp := &layers.TCP{SrcPort: 1234, DstPort: 80, SYN: true, Window: 1024}
	if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	eth := &layers.Ethernet{SrcMAC: []byte{0, 1, 2, 3, 4, 5}, DstMAC: []byte{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}
	data := serializeLayers(t, eth, ip, tcp)
	record := DecodePacket(testPacket(data, 1), traffic.SessionMetadata{})
	if record.TransportProtocol != "TCP" || record.DstPort == nil || *record.DstPort != 80 || record.ParseError != "" {
		t.Fatalf("packet decoding changed with application state: %#v", record)
	}
}

func TestDNSDatagramRejectsMalformedWithoutAllocatingState(t *testing.T) {
	r := NewReassembler(4096, 4096)
	malformed := make([]byte, 13)
	binary.BigEndian.PutUint16(malformed[4:6], 1)
	if msgs := r.AcceptDNSDatagram(400, DirectionClientToServer, 1, malformed); len(msgs) != 0 {
		t.Fatalf("messages = %#v", msgs)
	}
	if r.used != 0 || len(r.flows) > 1 {
		t.Fatalf("malformed datagram leaked resources: used=%d flows=%d", r.used, len(r.flows))
	}
}
