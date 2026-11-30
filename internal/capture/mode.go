package capture

import (
	"fmt"
	"math"
	"net/netip"
	"strings"
)

func ValidateMode(mode Mode) error {
	switch mode {
	case ModeAuto, ModeEBPF, ModeLibpcap:
		return nil
	default:
		return fmt.Errorf("invalid capture mode %q", mode)
	}
}

func ValidateRequest(r Request) error {
	if r.SessionID == "" || r.Generation == 0 || r.ContainerID == "" {
		return fmt.Errorf("session, generation and container are required")
	}
	if r.MaxPacketsPerSecond == 0 || r.MaxBytesPerSecond == 0 {
		return fmt.Errorf("packet and byte limits must be positive")
	}
	if (r.SnapLen != 0 && r.SnapLen < 64) || int64(r.SnapLen) > math.MaxUint32 {
		return fmt.Errorf("snapLen must be 0 or between 64 and uint32 maximum")
	}
	lists := []int{len(r.Filter.Protocols), len(r.Filter.SourceCIDRs), len(r.Filter.DestinationCIDRs), len(r.Filter.SourcePorts), len(r.Filter.DestinationPorts)}
	for _, n := range lists {
		if n > 16 {
			return fmt.Errorf("filter lists are limited to 16 entries")
		}
	}
	for _, c := range append(append([]string{}, r.Filter.SourceCIDRs...), r.Filter.DestinationCIDRs...) {
		if _, err := netip.ParsePrefix(c); err != nil {
			return fmt.Errorf("invalid CIDR %q: %w", c, err)
		}
	}
	for _, p := range append(append([]PortRange{}, r.Filter.SourcePorts...), r.Filter.DestinationPorts...) {
		if p.First == 0 || p.First > p.Last {
			return fmt.Errorf("invalid port range %d-%d", p.First, p.Last)
		}
	}
	for _, p := range r.Filter.Protocols {
		switch strings.ToLower(p) {
		case "tcp", "udp", "icmp", "icmp6":
		default:
			return fmt.Errorf("unsupported protocol %q", p)
		}
	}
	return nil
}

func SelectMode(r Request, c Capabilities) (Mode, error) {
	if err := ValidateRequest(r); err != nil {
		return "", err
	}
	if r.HostNetwork || c.HostNetwork {
		return "", fmt.Errorf("hostNetwork Pods are unsupported")
	}
	if err := ValidateMode(r.Mode); err != nil {
		return "", err
	}
	libpcapOnly := r.BPFFilter != "" || r.SnapLen == 0 || r.SnapLen > 2048 || r.Interface != "any"
	if r.Mode == ModeEBPF && libpcapOnly {
		return "", fmt.Errorf("requested options require libpcap")
	}
	if r.Mode == ModeLibpcap || libpcapOnly {
		if !c.Libpcap {
			return "", fmt.Errorf("libpcap is unavailable")
		}
		return ModeLibpcap, nil
	}
	if r.Mode == ModeEBPF {
		if !c.EBPF {
			return "", fmt.Errorf("eBPF is unavailable")
		}
		return ModeEBPF, nil
	}
	if c.EBPF {
		return ModeEBPF, nil
	}
	if c.Libpcap {
		return ModeLibpcap, nil
	}
	return "", fmt.Errorf("no capture engine is available")
}
