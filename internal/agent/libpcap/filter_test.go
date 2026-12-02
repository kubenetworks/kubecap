package libpcap

import (
	"testing"

	"github.com/kubenetworks/kubecap/internal/capture"
)

func TestFilterToBPF(t *testing.T) {
	f := capture.Filter{Protocols: []string{"tcp"}, DestinationPorts: []capture.PortRange{{First: 80, Last: 80}, {First: 8000, Last: 8001}}}
	got := FilterToBPF(f)
	want := "(tcp) and ((dst port 80) or (dst portrange 8000-8001))"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestCombineFiltersConjoinsRawAndStructuredExpressions(t *testing.T) {
	raw := "tcp dst port 443 and (host 192.0.2.1 or host 192.0.2.2)"
	structured := FilterToBPF(capture.Filter{Protocols: []string{"udp"}})
	want := "(" + raw + ") and ((udp))"
	if got := CombineFilters(raw, structured); got != want {
		t.Fatalf("CombineFilters()=%q, want %q", got, want)
	}
	if got := CombineFilters(raw, ""); got != raw {
		t.Fatalf("raw-only filter=%q", got)
	}
	if got := CombineFilters("", structured); got != structured {
		t.Fatalf("structured-only filter=%q", got)
	}
}

func TestFilterToBPFDeterministicGroupOrder(t *testing.T) {
	f := capture.Filter{
		Protocols:        []string{"TCP", "udp"},
		SourceCIDRs:      []string{"10.0.0.0/8", "2001:db8::/32"},
		DestinationCIDRs: []string{"192.168.0.0/16"},
		SourcePorts:      []capture.PortRange{{First: 1024, Last: 2048}},
		DestinationPorts: []capture.PortRange{{First: 53, Last: 53}},
	}
	want := "(tcp or udp) and ((src net 10.0.0.0/8) or (src net 2001:db8::/32)) and ((dst net 192.168.0.0/16)) and ((src portrange 1024-2048)) and ((dst port 53))"
	if got := FilterToBPF(f); got != want {
		t.Fatalf("FilterToBPF() = %q; want %q", got, want)
	}
	if got := FilterToBPF(capture.Filter{}); got != "" {
		t.Fatalf("FilterToBPF(empty) = %q; want empty", got)
	}
}
