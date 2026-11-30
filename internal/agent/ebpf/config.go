package ebpf

import (
	"fmt"
	"net/netip"
	"strings"
	"unsafe"

	"github.com/google/uuid"
	"github.com/kubenetworks/kubecap/internal/capture"
)

const (
	protocolTCP = 1 << iota
	protocolUDP
	protocolICMP
	protocolICMP6
)

const sessionConfigSize = 784

func configFromRequest(req capture.Request) (bpfSessionConfig, error) {
	var cfg bpfSessionConfig
	if unsafe.Sizeof(cfg) != sessionConfigSize {
		return cfg, fmt.Errorf("session config size is %d bytes, want %d", unsafe.Sizeof(cfg), sessionConfigSize)
	}
	if err := capture.ValidateRequest(req); err != nil {
		return cfg, err
	}
	id, err := uuid.Parse(req.SessionID)
	if err != nil {
		return cfg, fmt.Errorf("session ID must be a 16-byte UUID: %w", err)
	}
	cfg.SessionId = id
	cfg.Generation = req.Generation
	cfg.SnapLen = uint32(req.SnapLen)
	cfg.PacketRate = req.MaxPacketsPerSecond
	cfg.ByteRate = req.MaxBytesPerSecond
	cfg.PacketTokens = req.MaxPacketsPerSecond
	cfg.ByteTokens = req.MaxBytesPerSecond

	for _, protocol := range req.Filter.Protocols {
		switch strings.ToLower(protocol) {
		case "tcp":
			cfg.ProtocolMask |= protocolTCP
		case "udp":
			cfg.ProtocolMask |= protocolUDP
		case "icmp":
			cfg.ProtocolMask |= protocolICMP
		case "icmp6":
			cfg.ProtocolMask |= protocolICMP6
		default:
			return bpfSessionConfig{}, fmt.Errorf("unsupported protocol %q", protocol)
		}
	}

	cfg.SourceCidrCount = uint8(len(req.Filter.SourceCIDRs))
	for i, value := range req.Filter.SourceCIDRs {
		addr, bits, err := cidrFromString(value)
		if err != nil {
			return bpfSessionConfig{}, err
		}
		cfg.SourceCidrs[i].Bits = bits
		cfg.SourceCidrs[i].Addr = addr
	}
	cfg.DestinationCidrCount = uint8(len(req.Filter.DestinationCIDRs))
	for i, value := range req.Filter.DestinationCIDRs {
		addr, bits, err := cidrFromString(value)
		if err != nil {
			return bpfSessionConfig{}, err
		}
		cfg.DestinationCidrs[i].Bits = bits
		cfg.DestinationCidrs[i].Addr = addr
	}
	cfg.SourcePortCount = uint8(len(req.Filter.SourcePorts))
	for i, port := range req.Filter.SourcePorts {
		cfg.SourcePorts[i].First = port.First
		cfg.SourcePorts[i].Last = port.Last
	}
	cfg.DestinationPortCount = uint8(len(req.Filter.DestinationPorts))
	for i, port := range req.Filter.DestinationPorts {
		cfg.DestinationPorts[i].First = port.First
		cfg.DestinationPorts[i].Last = port.Last
	}
	return cfg, nil
}

func cidrFromString(value string) ([16]byte, uint8, error) {
	var result [16]byte
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		return result, 0, fmt.Errorf("invalid CIDR %q: %w", value, err)
	}
	prefix = prefix.Masked()
	if prefix.Addr().Is4() {
		addr := prefix.Addr().As4()
		copy(result[:], addr[:])
	} else {
		result = prefix.Addr().As16()
	}
	return result, uint8(prefix.Bits()), nil
}
