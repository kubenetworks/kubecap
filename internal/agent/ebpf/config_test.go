package ebpf

import (
	"testing"
	"unsafe"

	"github.com/google/uuid"
	"github.com/kubenetworks/kubecap/internal/capture"
)

const testSessionID = "7d4ee1b7-19f2-4f0c-b4ce-77ad90b4a11c"

func validRequest() capture.Request {
	return capture.Request{
		SessionID:           testSessionID,
		Generation:          7,
		ContainerID:         "containerd://container",
		SnapLen:             128,
		MaxPacketsPerSecond: 100,
		MaxBytesPerSecond:   4096,
		Filter: capture.Filter{
			Protocols:        []string{"tcp"},
			DestinationPorts: []capture.PortRange{{First: 443, Last: 443}},
		},
	}
}

func TestConfigFromRequest(t *testing.T) {
	req := validRequest()
	cfg, err := configFromRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Generation != 7 || cfg.SnapLen != 128 || cfg.PacketRate != 100 || cfg.ByteRate != 4096 ||
		cfg.ProtocolMask != protocolTCP || cfg.DestinationPortCount != 1 {
		t.Fatalf("unexpected config: %#v", cfg)
	}
	if cfg.PacketTokens != 100 || cfg.ByteTokens != 4096 || cfg.LastNs != 0 || cfg.PacketFraction != 0 || cfg.ByteFraction != 0 || cfg.PacketRateDropped != 0 || cfg.ByteRateDropped != 0 {
		t.Fatalf("token buckets not initialized to one-second limits with fractional/drop state: %#v", cfg)
	}
	if cfg.DestinationPorts[0].First != 443 || cfg.DestinationPorts[0].Last != 443 {
		t.Fatalf("ports must remain host integers: %#v", cfg.DestinationPorts[0])
	}
	id := uuid.MustParse(testSessionID)
	if cfg.SessionId != id {
		t.Fatalf("SessionId = %x, want %x", cfg.SessionId, id)
	}
	if got := unsafe.Sizeof(cfg); got != 816 {
		t.Fatalf("session config size = %d, want C-compatible 816 bytes", got)
	}
}

func TestConfigFromRequestCanonicalFilters(t *testing.T) {
	req := validRequest()
	req.Filter = capture.Filter{
		Protocols:        []string{"TCP", "udp", "icmp", "ICMP6"},
		SourceCIDRs:      []string{"192.0.2.129/24", "2001:db8:1::42/64"},
		DestinationCIDRs: []string{"198.51.100.7/32"},
		SourcePorts:      []capture.PortRange{{First: 1024, Last: 2048}},
		DestinationPorts: []capture.PortRange{{First: 53, Last: 53}},
	}
	cfg, err := configFromRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ProtocolMask != protocolTCP|protocolUDP|protocolICMP|protocolICMP6 {
		t.Fatalf("ProtocolMask = %#x", cfg.ProtocolMask)
	}
	if cfg.SourceCidrCount != 2 || cfg.DestinationCidrCount != 1 || cfg.SourcePortCount != 1 || cfg.DestinationPortCount != 1 {
		t.Fatalf("unexpected filter counts: %#v", cfg)
	}
	if got, want := cfg.SourceCidrs[0].Bits, uint8(24); got != want {
		t.Fatalf("IPv4 bits = %d, want %d", got, want)
	}
	if got, want := cfg.SourceCidrs[0].Addr, ([16]byte{192, 0, 2, 0}); got != want {
		t.Fatalf("IPv4 address = %x, want %x", got, want)
	}
	if got, want := cfg.SourceCidrs[1].Bits, uint8(64); got != want {
		t.Fatalf("IPv6 bits = %d, want %d", got, want)
	}
	if got, want := cfg.SourceCidrs[1].Addr, ([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 1}); got != want {
		t.Fatalf("IPv6 address = %x, want %x", got, want)
	}
	if got, want := cfg.DestinationCidrs[0].Addr, ([16]byte{198, 51, 100, 7}); got != want {
		t.Fatalf("destination address = %x, want %x", got, want)
	}
	if cfg.SourcePorts[0].First != 1024 || cfg.SourcePorts[0].Last != 2048 {
		t.Fatalf("source ports = %#v", cfg.SourcePorts[0])
	}
}

func TestConfigFromRequestRejectsInvalidInput(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*capture.Request)
	}{
		{name: "session UUID", mutate: func(r *capture.Request) { r.SessionID = "session" }},
		{name: "protocol", mutate: func(r *capture.Request) { r.Filter.Protocols = []string{"sctp"} }},
		{name: "CIDR", mutate: func(r *capture.Request) { r.Filter.SourceCIDRs = []string{"not-a-cidr"} }},
		{name: "port range", mutate: func(r *capture.Request) { r.Filter.SourcePorts = []capture.PortRange{{First: 90, Last: 80}} }},
		{name: "zero packet rate", mutate: func(r *capture.Request) { r.MaxPacketsPerSecond = 0 }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := validRequest()
			tt.mutate(&req)
			if _, err := configFromRequest(req); err == nil {
				t.Fatal("configFromRequest() error = nil, want validation error")
			}
		})
	}
}
