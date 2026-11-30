package protocol

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestHTTP1RedactsTargetInSummary(t *testing.T) {
	msg, err := ParseHTTP1([]byte("GET /login?token=secret HTTP/1.1\r\nHost: example\r\nAuthorization: Bearer secret\r\nCookie: session=secret\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if msg.Protocol != "HTTP/1.1" || msg.Summary != "GET /login" {
		t.Fatalf("unexpected message: %#v", msg)
	}
	if bytes.Equal(msg.RedactedDetailsJSON, msg.FullDetailsJSON) {
		t.Fatal("redacted and full details must differ")
	}
	redacted := string(msg.RedactedDetailsJSON)
	for _, secret := range []string{"token", "secret", "Authorization", "Cookie"} {
		if strings.Contains(redacted, secret) {
			t.Fatalf("redacted details contain %q: %s", secret, redacted)
		}
	}
	full := messageDetails(t, msg.FullDetailsJSON)
	if full["target"] != "/login?token=secret" {
		t.Fatalf("full target = %#v", full["target"])
	}
	headers := full["headers"].(map[string]any)
	if headers["Authorization"].([]any)[0] != "Bearer secret" {
		t.Fatalf("full headers lost Authorization: %#v", headers)
	}
}

func TestHTTP1ContentLengthWaitsForBody(t *testing.T) {
	r := NewReassembler(1024, 1024)
	request := []byte("POST /upload?key=secret HTTP/1.1\r\nHost: example\r\nContent-Length: 5\r\n\r\nhello")
	cut := len(request) - 2
	if msgs := r.Accept(7, 0, request[:cut], 10, false); len(msgs) != 0 {
		t.Fatalf("emitted incomplete Content-Length request: %#v", msgs)
	}
	msgs := r.Accept(7, uint32(cut), request[cut:], 11, false)
	if len(msgs) != 1 {
		t.Fatalf("messages = %#v", msgs)
	}
	full := messageDetails(t, msgs[0].FullDetailsJSON)
	if full["body"] != "hello" {
		t.Fatalf("body = %#v", full["body"])
	}
	redacted := messageDetails(t, msgs[0].RedactedDetailsJSON)
	if _, exists := redacted["body"]; exists {
		t.Fatal("redacted details exposed the HTTP body")
	}
	if redacted["body_bytes"] != float64(5) {
		t.Fatalf("redacted body length = %#v", redacted["body_bytes"])
	}
	assertPacketSequences(t, msgs[0], 10, 11)
}

func TestHTTP1ChunkedRequestAndTrailers(t *testing.T) {
	wire := []byte("POST /chunked HTTP/1.1\r\nHost: example\r\nTransfer-Encoding: chunked\r\n\r\n4;part=one\r\nWiki\r\n5\r\npedia\r\n0\r\nX-Checksum: done\r\n\r\n")
	r := NewReassembler(1024, 1024)
	cut := bytes.Index(wire, []byte("pedia")) + 2
	if msgs := r.Accept(9, 0, wire[:cut], 20, false); len(msgs) != 0 {
		t.Fatalf("emitted incomplete chunked request: %#v", msgs)
	}
	msgs := r.Accept(9, uint32(cut), wire[cut:], 21, false)
	if len(msgs) != 1 {
		t.Fatalf("messages = %#v", msgs)
	}
	details := messageDetails(t, msgs[0].FullDetailsJSON)
	if details["body"] != "Wikipedia" {
		t.Fatalf("chunked body = %#v", details["body"])
	}
	trailers := details["trailers"].(map[string]any)
	if trailers["X-Checksum"].([]any)[0] != "done" {
		t.Fatalf("trailers = %#v", trailers)
	}
}

func TestHTTP1ResponseCorrelatesPreviousUnansweredRequest(t *testing.T) {
	r := NewReassembler(4096, 4096)
	first := []byte("GET /first?private=one HTTP/1.1\r\nHost: example\r\n\r\n")
	second := []byte("HEAD /second HTTP/1.1\r\nHost: example\r\n\r\n")
	if msgs := r.Accept(12, 0, append(first, second...), 30, false); len(msgs) != 2 {
		t.Fatalf("requests = %#v", msgs)
	}
	responseOne := []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nSet-Cookie: secret=yes\r\n\r\nok")
	responseTwo := []byte("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
	wire := append(responseOne, responseTwo...)
	msgs := r.Accept(12, uint32(len(first)+len(second)), wire, 31, false)
	if len(msgs) != 2 {
		t.Fatalf("responses = %#v", msgs)
	}
	for i, want := range []struct {
		method string
		target string
		status float64
	}{{"GET", "/first", 200}, {"HEAD", "/second", 204}} {
		details := messageDetails(t, msgs[i].RedactedDetailsJSON)
		request := details["request"].(map[string]any)
		if request["method"] != want.method || request["target"] != want.target {
			t.Fatalf("response %d request = %#v", i, request)
		}
		if details["status"] != want.status || details["request_message_id"] != float64(i+1) {
			t.Fatalf("response %d details = %#v", i, details)
		}
		if strings.Contains(string(msgs[i].RedactedDetailsJSON), "private") ||
			strings.Contains(string(msgs[i].RedactedDetailsJSON), "Set-Cookie") {
			t.Fatalf("response %d leaked sensitive data: %s", i, msgs[i].RedactedDetailsJSON)
		}
		if msgs[i].Summary != "HTTP/1.1 "+strings.TrimSpace(strings.SplitN(string(wire), "\r\n", 2)[0][9:]) && i == 0 {
			t.Fatalf("unexpected response summary %q", msgs[i].Summary)
		}
	}
}

func TestHTTP1InterimResponseLeavesRequestAwaitingFinalResponse(t *testing.T) {
	r := NewReassembler(2048, 2048)
	request := []byte("POST /continue HTTP/1.1\r\nHost: e\r\nContent-Length: 0\r\n\r\n")
	if msgs := r.Accept(15, 0, request, 1, false); len(msgs) != 1 {
		t.Fatalf("request messages = %#v", msgs)
	}
	responses := []byte("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
	msgs := r.Accept(15, uint32(len(request)), responses, 2, false)
	if len(msgs) != 2 {
		t.Fatalf("response messages = %#v", msgs)
	}
	for i, msg := range msgs {
		details := messageDetails(t, msg.RedactedDetailsJSON)
		if details["request_message_id"] != float64(1) {
			t.Fatalf("response %d correlation = %#v", i, details)
		}
	}
}

func TestHTTP1CloseDelimitedResponseWaitsForFIN(t *testing.T) {
	r := NewReassembler(1024, 1024)
	wire := []byte("HTTP/1.0 200 OK\r\n\r\nclose body")
	if msgs := r.Accept(22, 0, wire, 40, false); len(msgs) != 0 {
		t.Fatalf("close-delimited response emitted before FIN: %#v", msgs)
	}
	msgs := r.Accept(22, uint32(len(wire)), nil, 41, true)
	if len(msgs) != 1 {
		t.Fatalf("FIN messages = %#v", msgs)
	}
	if got := messageDetails(t, msgs[0].FullDetailsJSON)["body"]; got != "close body" {
		t.Fatalf("body = %#v", got)
	}
	assertPacketSequences(t, msgs[0], 40, 41)
}

func TestParseHTTP1RejectsTruncatedBodies(t *testing.T) {
	for _, wire := range []string{
		"POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\nab",
		"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nab",
	} {
		if _, err := ParseHTTP1([]byte(wire)); err == nil {
			t.Fatalf("expected truncated body error for %q", wire)
		}
	}
}

func messageDetails(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var details map[string]any
	if err := json.Unmarshal(data, &details); err != nil {
		t.Fatalf("invalid details JSON %q: %v", data, err)
	}
	return details
}

func assertPacketSequences(t *testing.T, msg ApplicationMessage, want ...uint64) {
	t.Helper()
	if len(msg.PacketSequences) != len(want) {
		t.Fatalf("packet sequences = %v, want %v", msg.PacketSequences, want)
	}
	for i := range want {
		if msg.PacketSequences[i] != want[i] {
			t.Fatalf("packet sequences = %v, want %v", msg.PacketSequences, want)
		}
	}
}
