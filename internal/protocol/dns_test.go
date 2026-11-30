package protocol

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func TestDNSUDPQueryAndResponseAnswers(t *testing.T) {
	query := testDNSPacket(t, false, 0)
	msg, err := ParseDNS(query, false)
	if err != nil {
		t.Fatal(err)
	}
	if msg.Protocol != "DNS" || msg.Summary != "DNS query example.com A" {
		t.Fatalf("query = %#v", msg)
	}
	details := messageDetails(t, msg.RedactedDetailsJSON)
	if details["id"] != float64(0x1234) || details["response"] != false {
		t.Fatalf("query details = %#v", details)
	}

	responseWire := testDNSPacket(t, true, 0)
	response, err := ParseDNS(responseWire, false)
	if err != nil {
		t.Fatal(err)
	}
	if response.Summary != "DNS response example.com A NOERROR" {
		t.Fatalf("response summary = %q", response.Summary)
	}
	details = messageDetails(t, response.FullDetailsJSON)
	if details["response_code"] != "NOERROR" {
		t.Fatalf("response code = %#v", details["response_code"])
	}
	answers := details["answers"].([]any)
	if len(answers) != 2 {
		t.Fatalf("answers = %#v", answers)
	}
	first := answers[0].(map[string]any)
	if first["name"] != "example.com" || first["type"] != "A" || first["data"] != "192.0.2.10" || first["ttl"] != float64(60) {
		t.Fatalf("first answer = %#v", first)
	}
	second := answers[1].(map[string]any)
	if second["type"] != "AAAA" || second["data"] != "2001:db8::10" {
		t.Fatalf("second answer = %#v", second)
	}
}

func TestDNSTCPLengthPrefix(t *testing.T) {
	payload := testDNSPacket(t, false, 0)
	wire := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(wire, uint16(len(payload)))
	copy(wire[2:], payload)
	msg, err := ParseDNS(wire, true)
	if err != nil {
		t.Fatal(err)
	}
	if msg.Summary != "DNS query example.com A" {
		t.Fatalf("message = %#v", msg)
	}
	for _, malformed := range [][]byte{nil, {0}, {0, 20, 1, 2}, append(wire, 0)} {
		if _, err := ParseDNS(malformed, true); err == nil {
			t.Fatalf("expected TCP DNS framing error for %v", malformed)
		}
	}
}

func TestDNSOverReassembledTCPCorrelatesByFlowAndTransaction(t *testing.T) {
	query := testDNSPacket(t, false, 0)
	response := testDNSPacket(t, true, 0)
	wire := append(tcpDNSFrame(query), tcpDNSFrame(response)...)
	r := NewReassembler(1024, 1024)

	cut := 5
	if msgs := r.Accept(50, uint32(cut), wire[cut:], 60, false); len(msgs) != 0 {
		t.Fatalf("unexpected partial DNS messages: %#v", msgs)
	}
	msgs := r.Accept(50, 0, wire[:cut], 59, false)
	if len(msgs) != 2 {
		t.Fatalf("DNS messages = %#v", msgs)
	}
	queryDetails := messageDetails(t, msgs[0].FullDetailsJSON)
	responseDetails := messageDetails(t, msgs[1].FullDetailsJSON)
	if queryDetails["flow_id"] != float64(50) || queryDetails["message_id"] != float64(1) {
		t.Fatalf("query identity = %#v", queryDetails)
	}
	if responseDetails["flow_id"] != float64(50) || responseDetails["message_id"] != float64(2) || responseDetails["request_message_id"] != float64(1) {
		t.Fatalf("response correlation = %#v", responseDetails)
	}
	assertPacketSequences(t, msgs[0], 59, 60)
	assertPacketSequences(t, msgs[1], 60)

	other := NewReassembler(1024, 1024)
	otherMessages := other.Accept(51, 0, tcpDNSFrame(response), 1, false)
	if len(otherMessages) != 1 {
		t.Fatalf("other flow messages = %#v", otherMessages)
	}
	if _, exists := messageDetails(t, otherMessages[0].FullDetailsJSON)["request_message_id"]; exists {
		t.Fatal("DNS response correlated across different flow IDs")
	}
}

func TestDNSCorrelationSupportsZeroTransactionID(t *testing.T) {
	query := testDNSPacket(t, false, 0)
	response := testDNSPacket(t, true, 0)
	binary.BigEndian.PutUint16(query, 0)
	binary.BigEndian.PutUint16(response, 0)
	r := NewReassembler(1024, 1024)
	msgs := r.Accept(52, 0, append(tcpDNSFrame(query), tcpDNSFrame(response)...), 1, false)
	if len(msgs) != 2 {
		t.Fatalf("messages = %#v", msgs)
	}
	if got := messageDetails(t, msgs[1].FullDetailsJSON)["request_message_id"]; got != float64(1) {
		t.Fatalf("zero-ID response request_message_id = %#v", got)
	}
}

func TestDNSRejectsMalformedMessages(t *testing.T) {
	if _, err := ParseDNS([]byte{1, 2, 3}, false); err == nil {
		t.Fatal("expected short UDP DNS error")
	}
	truncated := testDNSPacket(t, false, 0)[:15]
	if _, err := ParseDNS(truncated, false); err == nil {
		t.Fatal("expected truncated DNS question error")
	}
	missingQuestionFields := make([]byte, 13)
	binary.BigEndian.PutUint16(missingQuestionFields[4:6], 1)
	if _, err := ParseDNS(missingQuestionFields, false); err == nil {
		t.Fatal("expected missing DNS question fields to return an error")
	}
}

func testDNSPacket(t *testing.T, response bool, idDelta uint16) []byte {
	t.Helper()
	dns := &layers.DNS{
		ID:     0x1234 + idDelta,
		QR:     response,
		RD:     true,
		RA:     response,
		OpCode: layers.DNSOpCodeQuery,
		Questions: []layers.DNSQuestion{{
			Name:  []byte("example.com"),
			Type:  layers.DNSTypeA,
			Class: layers.DNSClassIN,
		}},
	}
	if response {
		dns.ResponseCode = layers.DNSResponseCodeNoErr
		dns.Answers = []layers.DNSResourceRecord{
			{Name: []byte("example.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 60, IP: net.ParseIP("192.0.2.10")},
			{Name: []byte("example.com"), Type: layers.DNSTypeAAAA, Class: layers.DNSClassIN, TTL: 120, IP: net.ParseIP("2001:db8::10")},
		}
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true}, dns); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func tcpDNSFrame(payload []byte) []byte {
	wire := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(wire, uint16(len(payload)))
	copy(wire[2:], payload)
	return wire
}
