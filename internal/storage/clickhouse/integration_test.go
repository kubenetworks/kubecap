//go:build integration

package clickhouse

import (
	"context"
	"errors"
	"fmt"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/kubenetworks/kubecap/internal/traffic"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

func TestBatchRoundTripAndCoverage(t *testing.T) {
	ctx := context.Background()
	store := openTestStore(t)
	defer store.Close()
	key := traffic.PacketKey{SessionID: "3fa7f7a2-82c1-4b50-a2f1-c1266ec08e3a", Generation: 1, Sequence: 1}
	record := traffic.PacketRecord{Key: key, Metadata: traffic.SessionMetadata{SessionID: key.SessionID, Namespace: "shop"}, Timestamp: time.Now().UTC(), Summary: "TCP"}
	packetsBefore := testutil.ToFloat64(acceptedRecords.WithLabelValues("packets"))
	rawBefore := testutil.ToFloat64(acceptedRecords.WithLabelValues("packet_payloads"))
	if err := store.WriteBatch(ctx, []traffic.PacketRecord{record}, []traffic.RawPacket{{Key: key, Timestamp: record.Timestamp, LinkType: 1, Data: []byte{1, 2}}}, nil); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteBatch(ctx, []traffic.PacketRecord{record}, []traffic.RawPacket{{Key: key, Timestamp: record.Timestamp, LinkType: 1, Data: []byte{1, 2}}}, nil); err != nil {
		t.Fatal(err)
	}
	got, err := store.QueryPackets(ctx, PacketFilter{Namespace: "shop", Limit: 10})
	if err != nil || len(got) != 1 {
		t.Fatalf("got %d, %v", len(got), err)
	}
	exact, err := store.QueryPackets(ctx, PacketFilter{Namespace: "shop", SessionID: key.SessionID, Generation: &key.Generation, Sequence: &key.Sequence, Limit: 1})
	if err != nil || len(exact) != 1 || exact[0].Key != key {
		t.Fatalf("exact packet query = %#v, %v", exact, err)
	}
	raw, err := store.ReadRawPacket(ctx, key)
	if err != nil || len(raw.Data) != 2 {
		t.Fatalf("raw=%v err=%v", raw, err)
	}
	if delta := testutil.ToFloat64(acceptedRecords.WithLabelValues("packets")) - packetsBefore; delta != 2 {
		t.Fatalf("accepted packet metric delta = %v, want 2", delta)
	}
	if delta := testutil.ToFloat64(acceptedRecords.WithLabelValues("packet_payloads")) - rawBefore; delta != 2 {
		t.Fatalf("accepted raw metric delta = %v, want 2", delta)
	}
}

func TestProtocolMessageBatch(t *testing.T) {
	ctx := context.Background()
	store := openTestStore(t)
	defer store.Close()

	requestSequence := uint64(1)
	status := uint16(201)
	key := traffic.PacketKey{SessionID: "de8b4ed3-6d28-42b0-b3eb-cb7f59b82288", Generation: 3, Sequence: 8}
	at := time.Now().UTC()
	messages := []traffic.ProtocolMessage{
		{
			Key: key, Timestamp: at, FlowID: 77, MessageSequence: 1,
			Protocol: "HTTP/1.1", Direction: "egress", Method: "POST", Target: "/v1/orders",
			HTTPStatus: &status, Latency: 123456789 * time.Nanosecond,
			DetailsJSON: `{"headers":{}}`, PacketSequences: []uint64{8, 9},
		},
		{
			Key: key, Timestamp: at.Add(time.Millisecond), FlowID: 77, MessageSequence: 2,
			Protocol: "DNS", Direction: "ingress", RequestMessageSequence: &requestSequence,
			DNSQuery: "api.example.test", DNSType: "A", DNSResponseCode: "NOERROR",
			Latency: 42 * time.Millisecond, DetailsJSON: `{"answers":[]}`,
			PacketSequences: []uint64{10},
		},
	}
	packet := traffic.PacketRecord{Key: key, Metadata: traffic.SessionMetadata{SessionID: key.SessionID, Namespace: "shop"}, Timestamp: at}
	for attempt := 0; attempt < 2; attempt++ {
		if err := store.WriteBatch(ctx, []traffic.PacketRecord{packet}, nil, messages); err != nil {
			t.Fatal(err)
		}
	}

	rows, err := store.conn.Query(ctx, `SELECT messageTimestamp, sessionID, generation, sequence,
		flowID, messageSequence, protocol, direction, requestMessageSequence, method, target,
		httpStatus, dnsQuery, dnsType, dnsResponseCode, latencyNs, detailsJSON, packetSequences
		FROM protocol_messages FINAL ORDER BY flowID, messageSequence`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []traffic.ProtocolMessage
	for rows.Next() {
		var message traffic.ProtocolMessage
		var latencyNs uint64
		if err := rows.Scan(&message.Timestamp, &message.Key.SessionID, &message.Key.Generation,
			&message.Key.Sequence, &message.FlowID, &message.MessageSequence, &message.Protocol,
			&message.Direction, &message.RequestMessageSequence, &message.Method, &message.Target,
			&message.HTTPStatus, &message.DNSQuery, &message.DNSType, &message.DNSResponseCode,
			&latencyNs, &message.DetailsJSON, &message.PacketSequences); err != nil {
			t.Fatal(err)
		}
		message.Timestamp = message.Timestamp.UTC()
		message.Latency = time.Duration(latencyNs)
		got = append(got, message)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, messages) {
		t.Fatalf("messages mismatch:\n got: %#v\nwant: %#v", got, messages)
	}
	queried, err := store.QueryMessages(ctx, MessageFilter{Namespace: "shop", SessionID: key.SessionID, FlowID: &messages[0].FlowID})
	if err != nil || !reflect.DeepEqual(queried, messages) {
		t.Fatalf("QueryMessages = %#v, %v; want %#v", queried, err, messages)
	}
	wrongNamespace, err := store.QueryMessages(ctx, MessageFilter{Namespace: "other", SessionID: key.SessionID})
	if err != nil || len(wrongNamespace) != 0 {
		t.Fatalf("wrong-namespace messages = %#v, %v", wrongNamespace, err)
	}
}

func TestProtocolMessageCanonicalOrderBreaksEveryColumnTie(t *testing.T) {
	ctx := context.Background()
	store := openTestStore(t)
	defer store.Close()
	if err := store.conn.Exec(ctx, "SYSTEM STOP MERGES"); err != nil {
		t.Fatal(err)
	}

	sessionID := "6a1432c2-63f2-4f53-9db0-54ed29f59084"
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	packets := make([]traffic.PacketRecord, 0, 2)
	for sequence := uint64(1); sequence <= 2; sequence++ {
		packets = append(packets, traffic.PacketRecord{
			Key:      traffic.PacketKey{SessionID: sessionID, Generation: 4, Sequence: sequence},
			Metadata: traffic.SessionMetadata{SessionID: sessionID, Namespace: "shop"}, Timestamp: base,
		})
	}
	requestSequence := uint64(1)
	status := uint16(100)
	tests := []struct {
		name    string
		promote func(*traffic.ProtocolMessage)
	}{
		{name: "message timestamp", promote: func(m *traffic.ProtocolMessage) { m.Timestamp = m.Timestamp.Add(time.Second) }},
		{name: "packet sequence", promote: func(m *traffic.ProtocolMessage) { m.Key.Sequence = 2 }},
		{name: "protocol", promote: func(m *traffic.ProtocolMessage) { m.Protocol = "HTTP/2" }},
		{name: "direction", promote: func(m *traffic.ProtocolMessage) { m.Direction = "ingress" }},
		{name: "request sequence", promote: func(m *traffic.ProtocolMessage) { value := uint64(2); m.RequestMessageSequence = &value }},
		{name: "method", promote: func(m *traffic.ProtocolMessage) { m.Method = "POST" }},
		{name: "target", promote: func(m *traffic.ProtocolMessage) { m.Target = "/z" }},
		{name: "HTTP status", promote: func(m *traffic.ProtocolMessage) { value := uint16(200); m.HTTPStatus = &value }},
		{name: "DNS query", promote: func(m *traffic.ProtocolMessage) { m.DNSQuery = "z.example" }},
		{name: "DNS type", promote: func(m *traffic.ProtocolMessage) { m.DNSType = "AAAA" }},
		{name: "DNS response", promote: func(m *traffic.ProtocolMessage) { m.DNSResponseCode = "NXDOMAIN" }},
		{name: "latency", promote: func(m *traffic.ProtocolMessage) { m.Latency = 20 * time.Nanosecond }},
		{name: "details", promote: func(m *traffic.ProtocolMessage) { m.DetailsJSON = `{"value":"z"}` }},
		{name: "packet sequences", promote: func(m *traffic.ProtocolMessage) { m.PacketSequences = []uint64{9} }},
	}
	messages := make([]traffic.ProtocolMessage, 0, len(tests)*4)
	want := make(map[uint64]traffic.ProtocolMessage, len(tests)*2)
	for index, test := range tests {
		for reverse := 0; reverse < 2; reverse++ {
			flowID := uint64(100 + index*2 + reverse)
			low := traffic.ProtocolMessage{
				Key:       traffic.PacketKey{SessionID: sessionID, Generation: 4, Sequence: 1},
				Timestamp: base, FlowID: flowID, MessageSequence: 1, Protocol: "HTTP/1.1", Direction: "egress",
				RequestMessageSequence: &requestSequence, Method: "GET", Target: "/", HTTPStatus: &status,
				DNSQuery: "a.example", DNSType: "A", DNSResponseCode: "NOERROR", Latency: 10 * time.Nanosecond,
				DetailsJSON: `{"value":"a"}`, PacketSequences: []uint64{1},
			}
			high := low
			test.promote(&high)
			if reverse == 0 {
				messages = append(messages, low, high)
			} else {
				messages = append(messages, high, low)
			}
			want[flowID] = high
		}
	}
	if err := store.WriteBatch(ctx, packets, nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, message := range messages {
		if err := store.WriteBatch(ctx, nil, nil, []traffic.ProtocolMessage{message}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := store.QueryMessages(ctx, MessageFilter{Namespace: "shop", SessionID: sessionID, Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("canonical messages=%d, want %d: %#v", len(got), len(want), got)
	}
	for _, message := range got {
		if expected := want[message.FlowID]; !reflect.DeepEqual(message, expected) {
			t.Errorf("flow %d canonical winner:\n got: %#v\nwant: %#v", message.FlowID, message, expected)
		}
	}
}

func TestProtocolMessageFiltersSelectVersionsBeforeCanonicalRanking(t *testing.T) {
	ctx := context.Background()
	store := openTestStore(t)
	defer store.Close()
	if err := store.conn.Exec(ctx, "SYSTEM STOP MERGES"); err != nil {
		t.Fatal(err)
	}

	sessionID := "f515d67b-e29a-43b1-96eb-19cb0b6716ee"
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	packets := []traffic.PacketRecord{
		{Key: traffic.PacketKey{SessionID: sessionID, Generation: 8, Sequence: 1}, Metadata: traffic.SessionMetadata{SessionID: sessionID, Namespace: "shop"}, Timestamp: base.Add(10 * time.Second)},
		{Key: traffic.PacketKey{SessionID: sessionID, Generation: 8, Sequence: 2}, Metadata: traffic.SessionMetadata{SessionID: sessionID, Namespace: "other"}, Timestamp: base.Add(10 * time.Second)},
	}
	message := func(flowID, sequence uint64, at time.Time, protocol string) traffic.ProtocolMessage {
		return traffic.ProtocolMessage{
			Key:       traffic.PacketKey{SessionID: sessionID, Generation: 8, Sequence: sequence},
			Timestamp: at, FlowID: flowID, MessageSequence: 1, Protocol: protocol,
			Method: "GET", Target: "/", DetailsJSON: `{"version":true}`, PacketSequences: []uint64{},
		}
	}
	protocolMatch := message(201, 1, base.Add(10*time.Second), "DNS")
	protocolNewer := message(201, 1, base.Add(20*time.Second), "HTTP/1.1")
	timeMatch := message(202, 1, base.Add(10*time.Second), "HTTP/1.1")
	timeNewer := message(202, 1, base.Add(40*time.Second), "HTTP/1.1")
	namespaceMatch := message(203, 1, base.Add(10*time.Second), "HTTP/1.1")
	namespaceNewer := message(203, 2, base.Add(20*time.Second), "HTTP/1.1")
	if err := store.WriteBatch(ctx, packets, nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, message := range []traffic.ProtocolMessage{
		protocolNewer, protocolMatch, timeNewer, timeMatch, namespaceNewer, namespaceMatch,
	} {
		if err := store.WriteBatch(ctx, nil, nil, []traffic.ProtocolMessage{message}); err != nil {
			t.Fatal(err)
		}
	}

	protocolFlow := uint64(201)
	got, err := store.QueryMessages(ctx, MessageFilter{Namespace: "shop", SessionID: sessionID, FlowID: &protocolFlow, Protocol: "DNS"})
	if err != nil || !reflect.DeepEqual(got, []traffic.ProtocolMessage{protocolMatch}) {
		t.Errorf("protocol-selective canonical query=%#v err=%v, want %#v", got, err, protocolMatch)
	}
	timeFlow := uint64(202)
	got, err = store.QueryMessages(ctx, MessageFilter{Namespace: "shop", SessionID: sessionID, FlowID: &timeFlow, From: base, To: base.Add(30 * time.Second)})
	if err != nil || !reflect.DeepEqual(got, []traffic.ProtocolMessage{timeMatch}) {
		t.Errorf("time-selective canonical query=%#v err=%v, want %#v", got, err, timeMatch)
	}
	namespaceFlow := uint64(203)
	got, err = store.QueryMessages(ctx, MessageFilter{Namespace: "shop", SessionID: sessionID, FlowID: &namespaceFlow})
	if err != nil || !reflect.DeepEqual(got, []traffic.ProtocolMessage{namespaceMatch}) {
		t.Errorf("namespace-selective canonical query=%#v err=%v, want %#v", got, err, namespaceMatch)
	}
}

func TestPacketFiltersAndCursor(t *testing.T) {
	ctx := context.Background()
	store := openTestStore(t)
	defer store.Close()

	sessionID := "79c7c2bc-a20b-4f54-9b68-64c1bc13b5eb"
	generation := uint64(2)
	base := time.Now().UTC().Add(-time.Minute).Truncate(time.Second).Add(800 * time.Nanosecond)
	srcPort := uint16(12345)
	dstPort := uint16(443)
	tcpFlags := uint16(2)
	records := make([]traffic.PacketRecord, 0, 10)
	for sequence := uint64(1); sequence <= 4; sequence++ {
		record := traffic.PacketRecord{
			Key: traffic.PacketKey{SessionID: sessionID, Generation: generation, Sequence: sequence},
			Metadata: traffic.SessionMetadata{SessionID: sessionID, Namespace: "shop",
				WorkloadKind: "Deployment", WorkloadName: "api", PodName: "api-0",
				PodUID: "pod-uid", NodeName: "node-a"},
			Timestamp: base.Add(time.Duration(sequence-1) * time.Second), LinkType: 1,
			Direction: "egress", OriginalLength: 100, CapturedLength: 60, IPVersion: 4,
			SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: &srcPort, DstPort: &dstPort,
			TransportProtocol: "TCP", TCPFlags: &tcpFlags, Layers: []string{"Ethernet", "IPv4", "TCP"},
			Summary: "TCP", DetailsJSON: `{"redacted":true}`,
		}
		if sequence == 4 {
			record.SrcIP, record.DstIP = record.DstIP, record.SrcIP
			record.SrcPort, record.DstPort = record.DstPort, record.SrcPort
		}
		records = append(records, record)
	}
	other := records[0]
	other.Key.Generation = 3
	records = append(records, other)
	other = records[0]
	other.Key.Sequence = 5
	other.Metadata.Namespace = "other"
	records = append(records, other)
	other = records[0]
	other.Key.Sequence = 6
	other.TransportProtocol = "UDP"
	records = append(records, other)
	other = records[0]
	other.Key.Sequence = 7
	other.Metadata.PodName = "another-pod"
	records = append(records, other)
	other = records[0]
	other.Key.Sequence = 8
	other.Timestamp = base.Add(5 * time.Second)
	records = append(records, other)
	other = records[0]
	other.Key.Sequence = 9
	other.Timestamp = base.Add(4 * time.Second)
	records = append(records, other)

	if err := store.WriteBatch(ctx, records, nil, nil); err != nil {
		t.Fatal(err)
	}
	filter := PacketFilter{
		Namespace: "shop", SessionID: sessionID, Generation: &generation,
		WorkloadKind: "Deployment", WorkloadName: "api", PodName: "api-0",
		Protocol: "TCP", IP: "10.0.0.2", Port: &dstPort,
		From: base, To: base.Add(4 * time.Second), Limit: 2,
	}
	first, err := store.QueryPackets(ctx, filter)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 2 || first[0].Key.Sequence != 1 || first[1].Key.Sequence != 2 {
		t.Fatalf("first page = %#v", first)
	}
	if !reflect.DeepEqual(first[0], records[0]) {
		t.Fatalf("round trip mismatch:\n got: %#v\nwant: %#v", first[0], records[0])
	}
	filter.Cursor = &PacketCursor{EventTime: first[1].Timestamp, SessionID: first[1].Key.SessionID,
		Generation: first[1].Key.Generation, Sequence: first[1].Key.Sequence}
	second, err := store.QueryPackets(ctx, filter)
	if err != nil {
		t.Fatal(err)
	}
	if len(second) != 2 || second[0].Key.Sequence != 3 || second[1].Key.Sequence != 4 {
		t.Fatalf("second page = %#v", second)
	}

	directionalBase := filter
	directionalBase.Cursor = nil
	directionalBase.Limit = 100
	directional := []struct {
		name string
		edit func(*PacketFilter)
	}{
		{"source IP", func(f *PacketFilter) { f.SrcIP = "10.0.0.1" }},
		{"destination IP", func(f *PacketFilter) { f.DstIP = "10.0.0.2" }},
		{"source port", func(f *PacketFilter) { f.SrcPort = &srcPort }},
		{"destination port", func(f *PacketFilter) { f.DstPort = &dstPort }},
	}
	for _, test := range directional {
		t.Run(test.name, func(t *testing.T) {
			directionalFilter := directionalBase
			test.edit(&directionalFilter)
			got, err := store.QueryPackets(ctx, directionalFilter)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 3 {
				t.Fatalf("got %d packets, want 3: %#v", len(got), got)
			}
			for _, packet := range got {
				if packet.Key.Sequence == 4 || packet.Key.Sequence > 4 {
					t.Fatalf("unexpected directional packet: %#v", packet.Key)
				}
			}
		})
	}

	injected, err := store.QueryPackets(ctx, PacketFilter{Namespace: "shop' OR 1=1 --", Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if len(injected) != 0 {
		t.Fatalf("unsafe namespace returned packets: %#v", injected)
	}
}

func TestPacketSummaryFilterPrecedesCanonicalLimitAndCursor(t *testing.T) {
	ctx := context.Background()
	store := openTestStore(t)
	defer store.Close()

	sessionID := "9d5964ef-b9ca-4f4c-8cb4-c17e58319a17"
	generation := uint64(1)
	base := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	records := []traffic.PacketRecord{
		{Key: traffic.PacketKey{SessionID: sessionID, Generation: generation, Sequence: 1}, Metadata: traffic.SessionMetadata{SessionID: sessionID, Namespace: "shop"}, Timestamp: base, Summary: "unrelated first row"},
		{Key: traffic.PacketKey{SessionID: sessionID, Generation: generation, Sequence: 2}, Metadata: traffic.SessionMetadata{SessionID: sessionID, Namespace: "shop"}, Timestamp: base.Add(time.Second), Summary: "later row contains Needle"},
		{Key: traffic.PacketKey{SessionID: sessionID, Generation: generation, Sequence: 3}, Metadata: traffic.SessionMetadata{SessionID: sessionID, Namespace: "shop"}, Timestamp: base.Add(2 * time.Second), Summary: "another needle"},
	}
	if err := store.WriteBatch(ctx, records, nil, nil); err != nil {
		t.Fatal(err)
	}
	filter := PacketFilter{Namespace: "shop", SessionID: sessionID, Generation: &generation, Summary: "needle", Limit: 1}
	first, err := store.QueryPackets(ctx, filter)
	if err != nil || len(first) != 1 || first[0].Key.Sequence != 2 {
		t.Fatalf("summary-filtered first page=%#v err=%v", first, err)
	}
	filter.Cursor = &PacketCursor{EventTime: first[0].Timestamp, SessionID: sessionID, Generation: generation, Sequence: 2}
	second, err := store.QueryPackets(ctx, filter)
	if err != nil || len(second) != 1 || second[0].Key.Sequence != 3 {
		t.Fatalf("summary-filtered cursor page=%#v err=%v", second, err)
	}
}

func TestCanonicalDedupAcrossPartitionsAndPages(t *testing.T) {
	ctx := context.Background()
	store := openTestStore(t)
	defer store.Close()

	sessionID := "aa54f122-18f3-4e42-b275-e424b181da89"
	generation := uint64(5)
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	record := func(sequence uint64, at time.Time, summary string) traffic.PacketRecord {
		return traffic.PacketRecord{
			Key:       traffic.PacketKey{SessionID: sessionID, Generation: generation, Sequence: sequence},
			Metadata:  traffic.SessionMetadata{SessionID: sessionID, Namespace: "shop", PodName: "api-0"},
			Timestamp: at, LinkType: 1, OriginalLength: 10, CapturedLength: 10,
			TransportProtocol: "TCP", Summary: summary,
		}
	}
	old := record(1, base, "old partition")
	current := record(1, base.Add(24*time.Hour), "current partition")
	second := record(2, base.Add(time.Hour), "second")
	third := record(3, base.Add(25*time.Hour), "third")
	third.CapturedLength = 5
	packets := []traffic.PacketRecord{old, second, current, third}
	raw := []traffic.RawPacket{
		{Key: old.Key, Timestamp: old.Timestamp, LinkType: 1, Data: []byte{1}},
		{Key: second.Key, Timestamp: second.Timestamp, LinkType: 1, Data: []byte{2}},
		{Key: current.Key, Timestamp: current.Timestamp, LinkType: 1, Data: []byte{9}},
		{Key: third.Key, Timestamp: third.Timestamp, LinkType: 1, Data: []byte{3}},
	}
	if err := store.WriteBatch(ctx, packets, raw, nil); err != nil {
		t.Fatal(err)
	}

	filter := PacketFilter{Namespace: "shop", SessionID: sessionID, Generation: &generation,
		From: base.Add(-time.Second), To: base.Add(26 * time.Hour), Limit: 2}
	first, err := store.QueryPackets(ctx, filter)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 2 || first[0].Key.Sequence != 2 || first[1].Key.Sequence != 1 ||
		first[1].Summary != "current partition" {
		t.Fatalf("canonical first page = %#v", first)
	}
	filter.Cursor = &PacketCursor{EventTime: first[1].Timestamp, SessionID: first[1].Key.SessionID,
		Generation: first[1].Key.Generation, Sequence: first[1].Key.Sequence}
	secondPage, err := store.QueryPackets(ctx, filter)
	if err != nil {
		t.Fatal(err)
	}
	if len(secondPage) != 1 || secondPage[0].Key.Sequence != 3 {
		t.Fatalf("canonical second page = %#v", secondPage)
	}

	coverageFilter := filter
	coverageFilter.Cursor = nil
	coverageFilter.Limit = 0
	coverage, err := store.ExportCoverage(ctx, coverageFilter)
	if err != nil {
		t.Fatal(err)
	}
	if coverage.Total != 3 || coverage.Missing != 0 || !coverage.Truncated ||
		!reflect.DeepEqual(coverage.LinkTypes, []uint16{1}) ||
		!coverage.MinTime.Equal(second.Timestamp) || !coverage.MaxTime.Equal(third.Timestamp) {
		t.Fatalf("canonical coverage = %#v", coverage)
	}

	var streamed []traffic.RawPacket
	if err := store.StreamRaw(ctx, coverageFilter, func(packet traffic.RawPacket) error {
		streamed = append(streamed, packet)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(streamed) != 3 || !reflect.DeepEqual(streamed[0].Data, []byte{9}) ||
		!reflect.DeepEqual(streamed[1].Data, []byte{2}) || !reflect.DeepEqual(streamed[2].Data, []byte{3}) {
		t.Fatalf("canonical raw stream = %#v", streamed)
	}
	one, err := store.ReadRawPacket(ctx, current.Key)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(one.Data, []byte{9}) || one.OriginalLength != current.OriginalLength {
		t.Fatalf("canonical single raw packet = %#v", one)
	}
}

func TestExportCoverageAndRawStream(t *testing.T) {
	ctx := context.Background()
	store := openTestStore(t)
	defer store.Close()

	sessionID := "43a73dc0-5e2b-45e6-a81e-e44a70c47404"
	generation := uint64(7)
	base := time.Now().UTC().Add(-time.Minute).Truncate(time.Second).Add(900 * time.Nanosecond)
	metadata := func(gen, sequence uint64, at time.Time, original, captured uint32) traffic.PacketRecord {
		return traffic.PacketRecord{
			Key:       traffic.PacketKey{SessionID: sessionID, Generation: gen, Sequence: sequence},
			Metadata:  traffic.SessionMetadata{SessionID: sessionID, Namespace: "shop"},
			Timestamp: at, LinkType: 1, OriginalLength: original, CapturedLength: captured,
		}
	}
	packets := []traffic.PacketRecord{
		metadata(7, 1, base, 2, 2),
		metadata(7, 2, base.Add(time.Second), 100, 100),
		metadata(7, 3, base.Add(2*time.Second), 100, 60),
		metadata(8, 1, base.Add(3*time.Second), 4, 4),
	}
	raw := []traffic.RawPacket{
		{Key: packets[2].Key, Timestamp: base.Add(20 * time.Hour), LinkType: 1, Data: []byte{3, 2}},
		{Key: packets[0].Key, Timestamp: base.Add(10 * time.Hour), LinkType: 1, Data: []byte{0, 1, 0xff}},
		{Key: packets[3].Key, Timestamp: packets[3].Timestamp, LinkType: 113, Data: []byte{8, 8}},
	}
	extraRaw := traffic.RawPacket{
		Key:       traffic.PacketKey{SessionID: sessionID, Generation: 7, Sequence: 99},
		Timestamp: base.Add(30 * time.Minute), LinkType: 113, Data: []byte{77},
	}
	otherSession := traffic.RawPacket{
		Key:       traffic.PacketKey{SessionID: "4dc03730-6161-4816-b08a-91f5a3fae62a", Generation: 7, Sequence: 1},
		Timestamp: base, LinkType: 1, Data: []byte{99},
	}
	raw = append(raw, extraRaw, otherSession)
	for attempt := 0; attempt < 2; attempt++ {
		if err := store.WriteBatch(ctx, packets, raw, nil); err != nil {
			t.Fatal(err)
		}
	}

	filter := PacketFilter{Namespace: "shop", SessionID: sessionID, Generation: &generation,
		From: base, To: base.Add(4 * time.Second)}
	coverage, err := store.ExportCoverage(ctx, filter)
	if err != nil {
		t.Fatal(err)
	}
	if coverage.Total != 3 || coverage.Missing != 1 || !coverage.Truncated ||
		!reflect.DeepEqual(coverage.LinkTypes, []uint16{1}) ||
		!coverage.MinTime.Equal(base) || !coverage.MaxTime.Equal(base.Add(2*time.Second)) {
		t.Fatalf("generation coverage = %#v", coverage)
	}

	allGenerations := filter
	allGenerations.Generation = nil
	coverage, err = store.ExportCoverage(ctx, allGenerations)
	if err != nil {
		t.Fatal(err)
	}
	if coverage.Total != 4 || coverage.Missing != 1 || !coverage.Truncated ||
		!reflect.DeepEqual(coverage.LinkTypes, []uint16{1, 113}) ||
		!coverage.MinTime.Equal(base) || !coverage.MaxTime.Equal(base.Add(3*time.Second)) {
		t.Fatalf("all-generation coverage = %#v", coverage)
	}

	var snapshot []ExportRecord
	if err := store.StreamExport(ctx, filter, func(record ExportRecord) error {
		snapshot = append(snapshot, record)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(snapshot) != 3 || snapshot[0].Raw == nil || snapshot[1].Raw != nil || snapshot[2].Raw == nil {
		t.Fatalf("metadata-plus-optional-raw snapshot = %#v", snapshot)
	}
	if snapshot[0].Packet.LinkType != 1 || snapshot[1].Packet.LinkType != 1 || snapshot[2].Packet.LinkType != 1 ||
		!reflect.DeepEqual(snapshot[0].Raw.Data, []byte{0, 1, 0xff}) || !reflect.DeepEqual(snapshot[2].Raw.Data, []byte{3, 2}) {
		t.Fatalf("snapshot raw content = %#v", snapshot)
	}

	var streamed []traffic.RawPacket
	if err := store.StreamRaw(ctx, filter, func(packet traffic.RawPacket) error {
		streamed = append(streamed, packet)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(streamed) != 2 || streamed[0].Key.Sequence != 1 || streamed[1].Key.Sequence != 3 ||
		streamed[0].OriginalLength != 2 || streamed[1].OriginalLength != 100 ||
		!reflect.DeepEqual(streamed[0].Data, []byte{0, 1, 0xff}) || streamed[0].Timestamp.Location() != time.UTC {
		t.Fatalf("raw stream = %#v", streamed)
	}
	streamed = nil
	if err := store.StreamRaw(ctx, allGenerations, func(packet traffic.RawPacket) error {
		streamed = append(streamed, packet)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(streamed) != 3 || streamed[0].Key.Generation != 7 || streamed[0].Key.Sequence != 1 ||
		streamed[1].Key.Generation != 7 || streamed[1].Key.Sequence != 3 ||
		streamed[2].Key.Generation != 8 || streamed[2].Key.Sequence != 1 {
		t.Fatalf("all-generation raw stream = %#v", streamed)
	}

	wrongNamespace := filter
	wrongNamespace.Namespace = "other"
	streamed = nil
	if err := store.StreamRaw(ctx, wrongNamespace, func(packet traffic.RawPacket) error {
		streamed = append(streamed, packet)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(streamed) != 0 {
		t.Fatalf("wrong namespace read raw packets: %#v", streamed)
	}
	coverage, err = store.ExportCoverage(ctx, wrongNamespace)
	if err != nil {
		t.Fatal(err)
	}
	if coverage.Total != 0 || coverage.Missing != 0 || len(coverage.LinkTypes) != 0 {
		t.Fatalf("wrong namespace coverage = %#v", coverage)
	}

	stop := errors.New("stop stream")
	calls := 0
	if err := store.StreamRaw(ctx, filter, func(traffic.RawPacket) error {
		calls++
		return stop
	}); !errors.Is(err, stop) || calls != 1 {
		t.Fatalf("callback error = %v, calls = %d", err, calls)
	}
	if _, err := store.ReadRawPacket(ctx, packets[1].Key); !errors.Is(err, ErrRawPacketNotFound) {
		t.Fatalf("missing raw packet error=%v, want ErrRawPacketNotFound", err)
	}
	if _, err := store.ReadRawPacket(ctx, extraRaw.Key); !errors.Is(err, ErrRawPacketNotFound) {
		t.Fatalf("orphan raw packet error=%v, want ErrRawPacketNotFound", err)
	}
}

func TestMigrateTTLAndOrderKeys(t *testing.T) {
	ctx := context.Background()
	store := openTestStore(t)
	defer store.Close()

	assertMigration := func(metadataHours, rawHours int) {
		t.Helper()
		tables := []struct {
			name, orderKey, timestamp string
			ttlHours                  int
		}{
			{"packets", "sessionID, generation, sequence", "eventTime", metadataHours},
			{"packet_payloads", "sessionID, generation, sequence", "eventTime", rawHours},
			{"protocol_messages", "sessionID, generation, flowID, messageSequence", "messageTimestamp", metadataHours},
		}
		for _, table := range tables {
			var createQuery, orderKey string
			if err := store.conn.QueryRow(ctx, `SELECT create_table_query, sorting_key FROM system.tables
				WHERE database = currentDatabase() AND name = ?`, table.name).Scan(&createQuery, &orderKey); err != nil {
				t.Fatal(err)
			}
			normalized := strings.Join(strings.Fields(createQuery), " ")
			normalized = strings.ReplaceAll(normalized,
				fmt.Sprintf("toIntervalHour(%d)", table.ttlHours), fmt.Sprintf("INTERVAL %d HOUR", table.ttlHours))
			for _, fragment := range []string{
				"ENGINE = ReplacingMergeTree", "PARTITION BY eventDate",
				fmt.Sprintf("TTL %s + INTERVAL %d HOUR", table.timestamp, table.ttlHours),
			} {
				if !strings.Contains(normalized, fragment) {
					t.Errorf("%s schema %q does not contain %q", table.name, normalized, fragment)
				}
			}
			if orderKey != table.orderKey {
				t.Errorf("%s order key = %q, want %q", table.name, orderKey, table.orderKey)
			}
		}
	}
	assertMigration(168, 24)
	if err := store.Migrate(ctx, 72*time.Hour, 3*time.Hour); err != nil {
		t.Fatal(err)
	}
	assertMigration(72, 3)
}

func openTestStore(t *testing.T) *Store {
	t.Helper()
	ctx := context.Background()
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        "clickhouse/clickhouse-server:25.8",
			ExposedPorts: []string{"9000/tcp", "8123/tcp"},
			Env:          map[string]string{"CLICKHOUSE_SKIP_USER_SETUP": "1"},
			WaitingFor: wait.ForAll(
				wait.ForListeningPort("9000/tcp"),
				wait.ForHTTP("/ping").WithPort("8123/tcp"),
			).WithStartupTimeout(120 * time.Second),
		},
		Started: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = container.Terminate(ctx) })
	host, err := container.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	port, err := container.MappedPort(ctx, "9000")
	if err != nil {
		t.Fatal(err)
	}
	store, err := Open(Config{Address: net.JoinHostPort(host, port.Port()), Database: "default", Username: "default"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(ctx, 7*24*time.Hour, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	return store
}
