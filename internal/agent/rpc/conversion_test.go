package rpc

import (
	"reflect"
	"testing"
	"time"

	agentv1 "github.com/kubenetworks/kubecap/api/agent/v1"
	"github.com/kubenetworks/kubecap/internal/capture"
)

func TestRequestFromProtoCopiesEveryField(t *testing.T) {
	proto := validProtoRequest()
	proto.BpfFilter = "tcp port 443"
	proto.HostNetwork = true
	got, err := RequestFromProto(proto)
	if err != nil {
		t.Fatal(err)
	}
	want := capture.Request{
		SessionID:   "11111111-1111-1111-1111-111111111111",
		Generation:  7,
		PodUID:      "22222222-2222-2222-2222-222222222222",
		ContainerID: "containerd://abcdef",
		Mode:        capture.ModeAuto,
		Interface:   "any",
		Filter: capture.Filter{
			Protocols:        []string{"tcp"},
			SourceCIDRs:      []string{"192.0.2.0/24"},
			DestinationCIDRs: []string{"198.51.100.0/24"},
			SourcePorts:      []capture.PortRange{{First: 1024, Last: 2048}},
			DestinationPorts: []capture.PortRange{{First: 443, Last: 443}},
		},
		BPFFilter:            "tcp port 443",
		SnapLen:              2048,
		MaxPacketsPerSecond:  1000,
		MaxBytesPerSecond:    1048576,
		HostNetwork:          true,
		ConfigurationVersion: "config-v1",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("RequestFromProto() = %#v, want %#v", got, want)
	}

	proto.Filter.Protocols[0] = "udp"
	proto.Filter.SourceCidrs[0] = "203.0.113.0/24"
	proto.Filter.DestinationCidrs[0] = "203.0.113.0/24"
	if got.Filter.Protocols[0] != "tcp" || got.Filter.SourceCIDRs[0] != "192.0.2.0/24" || got.Filter.DestinationCIDRs[0] != "198.51.100.0/24" {
		t.Fatal("converted filter aliases the protobuf request")
	}
}

func TestRequestFromProtoRejectsMalformedInput(t *testing.T) {
	if _, err := RequestFromProto(nil); err == nil {
		t.Fatal("nil request was accepted")
	}

	tests := []struct {
		name  string
		ports []*agentv1.PortRange
	}{
		{name: "nil range", ports: []*agentv1.PortRange{nil}},
		{name: "zero first", ports: []*agentv1.PortRange{{First: 0, Last: 80}}},
		{name: "zero last", ports: []*agentv1.PortRange{{First: 80, Last: 0}}},
		{name: "first overflows uint16", ports: []*agentv1.PortRange{{First: 65536, Last: 65536}}},
		{name: "last overflows uint16", ports: []*agentv1.PortRange{{First: 80, Last: 65536}}},
		{name: "reversed", ports: []*agentv1.PortRange{{First: 81, Last: 80}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			req := validProtoRequest()
			req.Filter.SourcePorts = test.ports
			if _, err := RequestFromProto(req); err == nil {
				t.Fatal("invalid port range was accepted")
			}
		})
	}

	req := validProtoRequest()
	req.Generation = 0
	if _, err := RequestFromProto(req); err == nil {
		t.Fatal("request failing capture validation was accepted")
	}
}

func TestPacketToProtoCopiesEveryFieldAndBytes(t *testing.T) {
	packet := capture.Packet{
		SessionID:      "session",
		Generation:     9,
		Sequence:       11,
		Timestamp:      time.Unix(123, 456),
		LinkType:       113,
		Direction:      capture.DirectionEgress,
		OriginalLength: 1514,
		Data:           []byte{1, 2, 3},
	}
	got := PacketToProto(packet)
	want := &agentv1.PacketEvent{
		SessionId:      "session",
		Generation:     9,
		Sequence:       11,
		TimestampNs:    time.Unix(123, 456).UnixNano(),
		LinkType:       113,
		Direction:      string(capture.DirectionEgress),
		OriginalLength: 1514,
		CapturedBytes:  []byte{1, 2, 3},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("PacketToProto() = %v, want %v", got, want)
	}
	packet.Data[0] = 99
	if got.CapturedBytes[0] != 1 {
		t.Fatal("captured bytes alias the capture packet")
	}
}

func TestInfoToProtoCopiesEveryField(t *testing.T) {
	got := InfoToProto(capture.Info{
		Mode:           capture.ModeLibpcap,
		LinkType:       276,
		HostInterface:  "veth123",
		FallbackReason: "eBPF setup denied",
	})
	want := &agentv1.Info{
		Mode:           string(capture.ModeLibpcap),
		LinkType:       276,
		HostInterface:  "veth123",
		FallbackReason: "eBPF setup denied",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("InfoToProto() = %v, want %v", got, want)
	}
}

func TestStatsToProtoCopiesEveryField(t *testing.T) {
	got := StatsToProto(capture.Stats{
		Received:          1,
		Sent:              2,
		RateDropped:       3,
		RingBufferDropped: 4,
		QueueDropped:      5,
		PacketRateDropped: 6,
		ByteRateDropped:   7,
	})
	want := &agentv1.Stats{Received: 1, Sent: 2, RateDropped: 3, RingBufferDropped: 4, QueueDropped: 5, PacketRateDropped: 6, ByteRateDropped: 7}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("StatsToProto() = %v, want %v", got, want)
	}
}
