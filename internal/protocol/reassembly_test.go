package protocol

import (
	"bytes"
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestHTTP1OutOfOrder(t *testing.T) {
	r := NewReassembler(1024, 1024*1024)
	first := []byte("GET /healthz HTTP/1.1\r\nHost: example\r\n\r\n")
	if msgs := r.Accept(1, 10, first[10:], 9, false); len(msgs) != 0 {
		t.Fatalf("unexpected partial messages: %v", msgs)
	}
	msgs := r.Accept(1, 0, first[:10], 8, false)
	if len(msgs) != 1 || !bytes.Contains(msgs[0].RedactedDetailsJSON, []byte("healthz")) {
		t.Fatalf("messages=%#v", msgs)
	}
	assertPacketSequences(t, msgs[0], 8, 9)
	details := messageDetails(t, msgs[0].FullDetailsJSON)
	if details["flow_id"] != float64(1) || details["message_id"] != float64(1) {
		t.Fatalf("stable message identity = %#v", details)
	}
	if r.used != 0 {
		t.Fatalf("buffered bytes after parse = %d; flow=%#v stream=%q pending=%#v spans=%#v", r.used, r.flows[1], r.flows[1].stream, r.flows[1].pending, r.flows[1].streamPackets)
	}
}

func TestReassemblyRetransmissionDoesNotDuplicateBytesOrPackets(t *testing.T) {
	r := NewReassembler(1024, 1024)
	wire := []byte("GET /retransmitted HTTP/1.1\r\nHost: example\r\n\r\n")
	if msgs := r.Accept(2, 0, wire[:12], 1, false); len(msgs) != 0 {
		t.Fatalf("messages = %#v", msgs)
	}
	if msgs := r.Accept(2, 0, wire[:12], 1, false); len(msgs) != 0 {
		t.Fatalf("retransmission emitted a message: %#v", msgs)
	}
	if msgs := r.Accept(2, 8, wire[8:20], 2, false); len(msgs) != 0 {
		t.Fatalf("overlap emitted a message: %#v", msgs)
	}
	msgs := r.Accept(2, 12, wire[12:], 3, false)
	if len(msgs) != 1 {
		t.Fatalf("messages = %#v; flow=%#v stream=%q pending=%#v spans=%#v", msgs, r.flows[2], r.flows[2].stream, r.flows[2].pending, r.flows[2].streamPackets)
	}
	if got := messageDetails(t, msgs[0].FullDetailsJSON)["target"]; got != "/retransmitted" {
		t.Fatalf("reassembled target = %#v", got)
	}
	assertPacketSequences(t, msgs[0], 1, 2, 3)
}

func TestReassemblyOutOfOrderFIN(t *testing.T) {
	r := NewReassembler(1024, 1024)
	wire := []byte("GET /fin HTTP/1.1\r\nHost: example\r\n\r\n")
	if msgs := r.Accept(3, 7, wire[7:], 12, true); len(msgs) != 0 {
		t.Fatalf("messages = %#v", msgs)
	}
	msgs := r.Accept(3, 0, wire[:7], 11, false)
	if len(msgs) != 1 || msgs[0].Summary != "GET /fin" {
		t.Fatalf("FIN messages = %#v", msgs)
	}
	assertPacketSequences(t, msgs[0], 11, 12)
	if _, exists := r.flows[3]; exists {
		t.Fatal("FIN did not release completed flow")
	}
}

func TestReassemblyCopiesRetainedInput(t *testing.T) {
	r := NewReassembler(1024, 1024)
	wire := []byte("GET /copied HTTP/1.1\r\nHost: example\r\n\r\n")
	suffix := append([]byte(nil), wire[4:]...)
	if msgs := r.Accept(4, 4, suffix, 2, false); len(msgs) != 0 {
		t.Fatalf("messages = %#v", msgs)
	}
	for i := range suffix {
		suffix[i] = 'X'
	}
	msgs := r.Accept(4, 0, wire[:4], 1, false)
	if len(msgs) != 1 || msgs[0].Summary != "GET /copied" {
		t.Fatalf("messages = %#v", msgs)
	}
}

func TestReassemblyPerFlowCapDisablesOnlyThatFlow(t *testing.T) {
	r := NewReassembler(32, 1024)
	if msgs := r.Accept(10, 100, bytes.Repeat([]byte{'x'}, 33), 1, false); len(msgs) != 0 {
		t.Fatalf("messages = %#v", msgs)
	}
	if !r.flows[10].disabled || r.used != 0 || r.flows[10].buffered != 0 {
		t.Fatalf("offending flow was not disabled and drained: %#v used=%d", r.flows[10], r.used)
	}
	wire := []byte("GET /other HTTP/1.1\r\nHost: e\r\n\r\n")
	if len(wire) > 32 {
		t.Fatal("test request exceeds per-flow cap")
	}
	if msgs := r.Accept(10, 0, wire, 2, false); len(msgs) != 0 {
		t.Fatalf("disabled flow resumed parsing: %#v", msgs)
	}
	msgs := r.Accept(11, 0, wire, 3, false)
	if len(msgs) != 1 {
		t.Fatalf("unrelated flow was disabled: %#v", msgs)
	}
}

func TestReassemblyGlobalCapAccountsForUniqueBytesOnly(t *testing.T) {
	r := NewReassembler(128, 40)
	first := bytes.Repeat([]byte{'a'}, 30)
	r.Accept(20, 100, first, 1, false)
	r.Accept(20, 110, first[10:], 2, false)
	if r.used != 30 || r.flows[20].disabled {
		t.Fatalf("retransmission consumed global capacity: used=%d flow=%#v", r.used, r.flows[20])
	}
	r.Accept(21, 100, bytes.Repeat([]byte{'b'}, 11), 3, false)
	if !r.flows[21].disabled || r.used != 30 {
		t.Fatalf("global overflow did not disable only new flow: used=%d flow=%#v", r.used, r.flows[21])
	}
	r.Accept(21, 100, bytes.Repeat([]byte{'b'}, 100), 4, false)
	if r.used != 30 {
		t.Fatalf("disabled flow retained data: %d", r.used)
	}
}

type reassemblyMetricsRecorder struct {
	memory int64
	limits map[string]int
}

func (m *reassemblyMetricsRecorder) SetReassemblyMemory(bytes int64) { m.memory = bytes }
func (m *reassemblyMetricsRecorder) ReassemblyLimit(resource string) {
	if m.limits == nil {
		m.limits = make(map[string]int)
	}
	m.limits[resource]++
}

func TestSessionReassemblersShareAndReclaimOneReservationBudget(t *testing.T) {
	metrics := &reassemblyMetricsRecorder{}
	budget := NewReservationBudget(40, metrics)
	first := NewReassemblerWithBudget(128, budget)
	second := NewReassemblerWithBudget(128, budget)
	first.Accept(20, 100, bytes.Repeat([]byte{'a'}, 30), 1, false)
	second.Accept(20, 100, bytes.Repeat([]byte{'b'}, 30), 2, false)
	if first.flows[20] == nil || second.flows[20] == nil || first.flows[20] == second.flows[20] {
		t.Fatal("Session-qualified flow maps were shared or collided")
	}
	if first.used != 30 || second.used != 0 || !second.flows[20].disabled || budget.Used() != 30 {
		t.Fatalf("shared pressure first=%d second=%d budget=%d", first.used, second.used, budget.Used())
	}
	if metrics.memory != 30 || metrics.limits["memory"] == 0 {
		t.Fatalf("production pressure metrics memory=%d limits=%v", metrics.memory, metrics.limits)
	}
	first.Close()
	if budget.Used() != 0 || metrics.memory != 0 {
		t.Fatalf("Session close retained global reservations: budget=%d metric=%d", budget.Used(), metrics.memory)
	}
	second.Close()
	if budget.Used() != 0 {
		t.Fatalf("disabled Session close changed budget below zero: %d", budget.Used())
	}
}

func TestReassemblyExpiresIdleFlowsAndReleasesGlobalBytes(t *testing.T) {
	r := NewReassembler(128, 128)
	now := time.Unix(1000, 0)
	r.now = func() time.Time { return now }
	r.Accept(30, 100, []byte("pending bytes"), 1, false)
	if r.used != len("pending bytes") {
		t.Fatalf("used = %d", r.used)
	}
	now = now.Add(2*time.Minute + time.Nanosecond)
	wire := []byte("GET /after-expiry HTTP/1.1\r\nHost: e\r\n\r\n")
	msgs := r.Accept(31, 0, wire, 2, false)
	if len(msgs) != 1 {
		t.Fatalf("messages = %#v", msgs)
	}
	if _, exists := r.flows[30]; exists {
		t.Fatal("idle flow was not expired")
	}
	if r.used != 0 {
		t.Fatalf("idle flow bytes were not released: %d", r.used)
	}
}

func TestReassemblyPacketAssociationsAreStableAndShared(t *testing.T) {
	r := NewReassembler(2048, 2048)
	one := []byte("GET /one HTTP/1.1\r\nHost: e\r\n\r\n")
	two := []byte("GET /two HTTP/1.1\r\nHost: e\r\n\r\n")
	msgs := r.Accept(40, 0, append(one, two...), 99, false)
	if len(msgs) != 2 {
		t.Fatalf("messages = %#v", msgs)
	}
	assertPacketSequences(t, msgs[0], 99)
	assertPacketSequences(t, msgs[1], 99)
	for i, msg := range msgs {
		if messageDetails(t, msg.FullDetailsJSON)["message_id"] != float64(i+1) {
			t.Fatalf("message %d identity = %s", i, msg.FullDetailsJSON)
		}
	}
}

func TestReassemblyConcurrentFlows(t *testing.T) {
	r := NewReassembler(1024, 1024*1024)
	var wg sync.WaitGroup
	for flow := uint64(1); flow <= 32; flow++ {
		flow := flow
		wg.Add(1)
		go func() {
			defer wg.Done()
			wire := []byte(fmt.Sprintf("GET /flow-%d HTTP/1.1\r\nHost: e\r\n\r\n", flow))
			for i := 0; i < 20; i++ {
				r.Accept(flow, 0, wire, uint64(i+1), false)
			}
		}()
	}
	wg.Wait()
	if r.used != 0 {
		t.Fatalf("used after concurrent retransmissions = %d", r.used)
	}
}
