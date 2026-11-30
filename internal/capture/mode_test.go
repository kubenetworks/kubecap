package capture

import "testing"

func TestValidateMode(t *testing.T) {
	for _, mode := range []Mode{ModeAuto, ModeEBPF, ModeLibpcap} {
		if err := ValidateMode(mode); err != nil {
			t.Errorf("ValidateMode(%q) error = %v", mode, err)
		}
	}
	for _, mode := range []Mode{"", "invalid"} {
		if err := ValidateMode(mode); err == nil {
			t.Errorf("ValidateMode(%q) accepted an invalid mode", mode)
		}
	}
}

func TestSelectMode(t *testing.T) {
	tests := []struct {
		name string
		req  Request
		caps Capabilities
		want Mode
	}{
		{"default eBPF", validRequest(), Capabilities{EBPF: true, Libpcap: true}, ModeEBPF},
		{"fallback", validRequest(), Capabilities{Libpcap: true}, ModeLibpcap},
		{"BPF filter fallback", withBPF(validRequest()), Capabilities{EBPF: true, Libpcap: true}, ModeLibpcap},
		{"full packet fallback", withSnapLen(validRequest(), 0), Capabilities{EBPF: true, Libpcap: true}, ModeLibpcap},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := SelectMode(tt.req, tt.caps)
			if err != nil || got != tt.want {
				t.Fatalf("SelectMode() = %q, %v; want %q", got, err, tt.want)
			}
		})
	}
}

func TestExplicitEBPFRejectsLibpcapOnlyOptions(t *testing.T) {
	req := withBPF(validRequest())
	req.Mode = ModeEBPF
	if _, err := SelectMode(req, Capabilities{EBPF: true, Libpcap: true}); err == nil {
		t.Fatal("expected validation error")
	}
}

func TestSelectModeRejectsInvalidModeWithLibpcapOnlyOptions(t *testing.T) {
	req := withBPF(validRequest())
	req.Mode = Mode("invalid")
	if _, err := SelectMode(req, Capabilities{EBPF: true, Libpcap: true}); err == nil {
		t.Fatal("expected invalid capture mode error")
	}
}

func TestHostNetworkIsUnsupported(t *testing.T) {
	req := validRequest()
	if _, err := SelectMode(req, Capabilities{EBPF: true, Libpcap: true, HostNetwork: true}); err == nil {
		t.Fatal("expected hostNetwork error")
	}
}

func validRequest() Request {
	return Request{SessionID: "7d4ee1b7-19f2-4f0c-b4ce-77ad90b4a11c", Generation: 1,
		ContainerID: "containerd://0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Mode:        ModeAuto, Interface: "any", SnapLen: 2048,
		MaxPacketsPerSecond: 1000, MaxBytesPerSecond: 1048576}
}
func withBPF(r Request) Request            { r.BPFFilter = "tcp port 80"; return r }
func withSnapLen(r Request, n int) Request { r.SnapLen = n; return r }
