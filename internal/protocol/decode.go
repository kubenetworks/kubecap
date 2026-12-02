package protocol

import (
	"fmt"
	"net"
	"strconv"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/kubenetworks/kubecap/internal/capture"
	"github.com/kubenetworks/kubecap/internal/traffic"
)

const (
	linkTypeEthernet = uint16(layers.LinkTypeEthernet)
	linkTypeLinuxSLL = uint16(layers.LinkTypeLinuxSLL)
)

// DecodePacket normalizes a captured packet without discarding partial decode results.
func DecodePacket(p capture.Packet, metadata traffic.SessionMetadata) (record traffic.PacketRecord) {
	record = traffic.PacketRecord{
		Key: traffic.PacketKey{
			SessionID:  p.SessionID,
			Generation: p.Generation,
			Sequence:   p.Sequence,
		},
		Metadata:       metadata,
		Timestamp:      p.Timestamp,
		LinkType:       p.LinkType,
		Direction:      string(p.Direction),
		OriginalLength: p.OriginalLength,
		CapturedLength: uint32(len(p.Data)),
		Summary:        "Packet",
	}

	var decoded gopacket.Packet
	defer func() { record.DetailsJSON = encodePacketDetails(record, p.Data, decoded) }()

	var decoder gopacket.Decoder
	switch p.LinkType {
	case linkTypeEthernet:
		decoder = layers.LayerTypeEthernet
	case linkTypeLinuxSLL:
		decoder = layers.LayerTypeLinuxSLL
	default:
		record.ParseError = fmt.Sprintf("unsupported link type %d", p.LinkType)
		return record
	}

	decoded = gopacket.NewPacket(p.Data, decoder, gopacket.Default)
	for _, layer := range decoded.Layers() {
		record.Layers = append(record.Layers, layer.LayerType().String())
	}

	if ip, ok := decoded.Layer(layers.LayerTypeIPv4).(*layers.IPv4); ok {
		record.IPVersion = 4
		if len(ip.SrcIP) > 0 {
			record.SrcIP = ip.SrcIP.String()
		}
		if len(ip.DstIP) > 0 {
			record.DstIP = ip.DstIP.String()
		}
	}
	if ip, ok := decoded.Layer(layers.LayerTypeIPv6).(*layers.IPv6); ok {
		record.IPVersion = 6
		if len(ip.SrcIP) > 0 {
			record.SrcIP = ip.SrcIP.String()
		}
		if len(ip.DstIP) > 0 {
			record.DstIP = ip.DstIP.String()
		}
	}

	switch transport := decoded.TransportLayer().(type) {
	case *layers.TCP:
		record.TransportProtocol = "TCP"
		if len(transport.Contents) >= 20 {
			record.SrcPort = uint16Pointer(uint16(transport.SrcPort))
			record.DstPort = uint16Pointer(uint16(transport.DstPort))
			flags := normalizeTCPFlags(transport)
			record.TCPFlags = &flags
			record.TCPSequence = transport.Seq
			record.SYN = transport.SYN
			record.FIN = transport.FIN
			record.RST = transport.RST
			record.ApplicationPayload = transport.Payload
		}
	case *layers.UDP:
		record.TransportProtocol = "UDP"
		if len(transport.Contents) >= 8 {
			record.SrcPort = uint16Pointer(uint16(transport.SrcPort))
			record.DstPort = uint16Pointer(uint16(transport.DstPort))
			record.ApplicationPayload = transport.Payload
		}
	}
	if _, ok := decoded.Layer(layers.LayerTypeICMPv4).(*layers.ICMPv4); ok {
		record.TransportProtocol = "ICMP"
	}
	if _, ok := decoded.Layer(layers.LayerTypeICMPv6).(*layers.ICMPv6); ok {
		record.TransportProtocol = "ICMPv6"
	}

	if record.TransportProtocol != "" {
		record.Summary = record.TransportProtocol
	}
	if record.SrcIP != "" && record.DstIP != "" {
		record.Summary = fmt.Sprintf("%s %s -> %s", record.Summary,
			formatEndpoint(record.SrcIP, record.SrcPort),
			formatEndpoint(record.DstIP, record.DstPort))
	}
	if failure := decoded.ErrorLayer(); failure != nil {
		record.ParseError = failure.Error().Error()
	} else if decoded.Metadata().Truncated {
		record.ParseError = "packet truncated"
	}
	return record
}

func normalizeTCPFlags(tcp *layers.TCP) uint16 {
	var flags uint16
	for _, flag := range []struct {
		set  bool
		bits uint16
	}{
		{tcp.FIN, 0x0001},
		{tcp.SYN, 0x0002},
		{tcp.RST, 0x0004},
		{tcp.PSH, 0x0008},
		{tcp.ACK, 0x0010},
		{tcp.URG, 0x0020},
		{tcp.ECE, 0x0040},
		{tcp.CWR, 0x0080},
		{tcp.NS, 0x0100},
	} {
		if flag.set {
			flags |= flag.bits
		}
	}
	return flags
}

func formatEndpoint(ip string, port *uint16) string {
	if port == nil {
		return ip
	}
	return net.JoinHostPort(ip, strconv.FormatUint(uint64(*port), 10))
}

func uint16Pointer(value uint16) *uint16 {
	return &value
}
