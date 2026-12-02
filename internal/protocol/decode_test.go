package protocol

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/kubenetworks/kubecap/internal/capture"
	"github.com/kubenetworks/kubecap/internal/traffic"
)

func TestDecodePacket(t *testing.T) {
	eth := layers.Ethernet{SrcMAC: []byte{0, 1, 2, 3, 4, 5}, DstMAC: []byte{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}
	ip := layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: []byte{10, 0, 0, 1}, DstIP: []byte{10, 0, 0, 2}}
	tcp := layers.TCP{SrcPort: 12345, DstPort: 80, SYN: true, Window: 65535}
	if err := tcp.SetNetworkLayerForChecksum(&ip); err != nil {
		t.Fatal(err)
	}
	data := serializeLayers(t, &eth, &ip, &tcp)
	timestamp := time.Unix(1, 2).UTC()
	p := capture.Packet{
		SessionID: "s", Generation: 1, Sequence: 9, Timestamp: timestamp,
		LinkType: 1, Direction: capture.DirectionEgress,
		OriginalLength: uint32(len(data) + 20), Data: data,
	}
	metadata := traffic.SessionMetadata{
		Namespace: "shop", WorkloadKind: "StatefulSet", WorkloadName: "web",
		PodName: "web-0", PodUID: "pod-uid", NodeName: "node-a",
	}

	got := DecodePacket(p, metadata)

	if got.Key != (traffic.PacketKey{SessionID: "s", Generation: 1, Sequence: 9}) {
		t.Errorf("Key = %#v", got.Key)
	}
	if !reflect.DeepEqual(got.Metadata, metadata) {
		t.Errorf("Metadata = %#v, want %#v", got.Metadata, metadata)
	}
	if !got.Timestamp.Equal(timestamp) || got.LinkType != 1 || got.Direction != "egress" {
		t.Errorf("capture fields were not preserved: %#v", got)
	}
	if got.OriginalLength != uint32(len(data)+20) || got.CapturedLength != uint32(len(data)) {
		t.Errorf("lengths = %d/%d, want %d/%d", got.OriginalLength, got.CapturedLength, len(data)+20, len(data))
	}
	if got.IPVersion != 4 || got.SrcIP != "10.0.0.1" || got.DstIP != "10.0.0.2" {
		t.Errorf("network fields = version %d, %s -> %s", got.IPVersion, got.SrcIP, got.DstIP)
	}
	assertUint16Pointer(t, "SrcPort", got.SrcPort, 12345)
	assertUint16Pointer(t, "DstPort", got.DstPort, 80)
	assertUint16Pointer(t, "TCPFlags", got.TCPFlags, 0x0002)
	if got.TransportProtocol != "TCP" {
		t.Errorf("TransportProtocol = %q, want TCP", got.TransportProtocol)
	}
	assertStrings(t, "Layers", got.Layers, []string{"Ethernet", "IPv4", "TCP"})
	if got.Summary != "TCP 10.0.0.1:12345 -> 10.0.0.2:80" {
		t.Errorf("Summary = %q", got.Summary)
	}
	if got.ParseError != "" {
		t.Errorf("ParseError = %q, want empty", got.ParseError)
	}
	var details struct {
		Frame struct {
			Offset int `json:"offset"`
			Length int `json:"length"`
		} `json:"frame"`
		Layers []struct {
			Value  string `json:"value"`
			Offset int    `json:"offset"`
			Length int    `json:"length"`
		} `json:"layers"`
		Network struct {
			Source fieldOffset `json:"source"`
		} `json:"network"`
		Transport struct {
			SourcePort fieldOffset `json:"sourcePort"`
		} `json:"transport"`
	}
	if err := json.Unmarshal([]byte(got.DetailsJSON), &details); err != nil {
		t.Fatalf("real packet details are invalid JSON: %v", err)
	}
	if details.Frame.Offset != 0 || details.Frame.Length != len(data) {
		t.Fatalf("frame range = %#v, want 0/%d", details.Frame, len(data))
	}
	if len(details.Layers) != 3 {
		t.Fatalf("layer details = %#v", details.Layers)
	}
	for index, want := range []struct {
		name         string
		offset, size int
	}{{"Ethernet", 0, 14}, {"IPv4", 14, 20}, {"TCP", 34, 20}} {
		if details.Layers[index].Value != want.name || details.Layers[index].Offset != want.offset || details.Layers[index].Length != want.size {
			t.Errorf("layer %d = %#v, want %#v", index, details.Layers[index], want)
		}
	}
	if details.Network.Source.Value != "10.0.0.1" || details.Network.Source.Offset != 26 || details.Network.Source.Length != 4 {
		t.Errorf("IPv4 source range = %#v, want absolute 26/4", details.Network.Source)
	}
	if details.Transport.SourcePort.Value != float64(12345) || details.Transport.SourcePort.Offset != 34 || details.Transport.SourcePort.Length != 2 {
		t.Errorf("TCP source range = %#v, want absolute 34/2", details.Transport.SourcePort)
	}
}

func TestDecodePacketRetainsTransientTransportFields(t *testing.T) {
	eth := layers.Ethernet{SrcMAC: []byte{0, 1, 2, 3, 4, 5}, DstMAC: []byte{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}
	ip := layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: []byte{10, 0, 0, 1}, DstIP: []byte{10, 0, 0, 2}}
	tcp := layers.TCP{SrcPort: 12345, DstPort: 80, Seq: 0xf1234567, SYN: true, FIN: true, RST: true, Window: 65535}
	if err := tcp.SetNetworkLayerForChecksum(&ip); err != nil {
		t.Fatal(err)
	}
	payload := gopacket.Payload("GET /private?token=secret HTTP/1.1\r\n\r\n")
	got := DecodePacket(testPacket(serializeLayers(t, &eth, &ip, &tcp, payload), 1), traffic.SessionMetadata{})

	if got.TCPSequence != 0xf1234567 || !got.SYN || !got.FIN || !got.RST {
		t.Fatalf("TCP stream fields were not retained: %#v", got)
	}
	if !reflect.DeepEqual(got.ApplicationPayload, []byte(payload)) {
		t.Fatalf("ApplicationPayload = %q, want %q", got.ApplicationPayload, payload)
	}
}

func TestDecodePacketIPv6TCPAndAllFlags(t *testing.T) {
	eth := layers.Ethernet{SrcMAC: []byte{0, 1, 2, 3, 4, 5}, DstMAC: []byte{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv6}
	ip := layers.IPv6{
		Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolTCP,
		SrcIP: []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
		DstIP: []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2},
	}
	tcp := layers.TCP{
		SrcPort: 12345, DstPort: 443, Window: 65535,
		FIN: true, SYN: true, RST: true, PSH: true, ACK: true,
		URG: true, ECE: true, CWR: true, NS: true,
	}
	if err := tcp.SetNetworkLayerForChecksum(&ip); err != nil {
		t.Fatal(err)
	}
	got := DecodePacket(testPacket(serializeLayers(t, &eth, &ip, &tcp), 1), traffic.SessionMetadata{})

	if got.IPVersion != 6 || got.SrcIP != "2001:db8::1" || got.DstIP != "2001:db8::2" {
		t.Errorf("network fields = version %d, %s -> %s", got.IPVersion, got.SrcIP, got.DstIP)
	}
	assertUint16Pointer(t, "TCPFlags", got.TCPFlags, 0x01ff)
	if got.Summary != "TCP [2001:db8::1]:12345 -> [2001:db8::2]:443" {
		t.Errorf("Summary = %q", got.Summary)
	}
	assertStrings(t, "Layers", got.Layers, []string{"Ethernet", "IPv6", "TCP"})
	if got.ParseError != "" {
		t.Errorf("ParseError = %q, want empty", got.ParseError)
	}
}

func TestDecodePacketUDP(t *testing.T) {
	eth := layers.Ethernet{SrcMAC: []byte{0, 1, 2, 3, 4, 5}, DstMAC: []byte{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}
	ip := layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: []byte{192, 168, 1, 10}, DstIP: []byte{192, 168, 1, 20}}
	udp := layers.UDP{SrcPort: 12345, DstPort: 54321}
	if err := udp.SetNetworkLayerForChecksum(&ip); err != nil {
		t.Fatal(err)
	}
	data := serializeLayers(t, &eth, &ip, &udp, gopacket.Payload{0xde, 0xad, 0xbe, 0xef})
	got := DecodePacket(testPacket(data, 1), traffic.SessionMetadata{})

	if got.TransportProtocol != "UDP" || got.SrcIP != "192.168.1.10" || got.DstIP != "192.168.1.20" {
		t.Errorf("unexpected UDP record: %#v", got)
	}
	assertUint16Pointer(t, "SrcPort", got.SrcPort, 12345)
	assertUint16Pointer(t, "DstPort", got.DstPort, 54321)
	if got.TCPFlags != nil {
		t.Errorf("TCPFlags = %#v, want nil", got.TCPFlags)
	}
	assertStrings(t, "Layers", got.Layers, []string{"Ethernet", "IPv4", "UDP", "Payload"})
	if got.Summary != "UDP 192.168.1.10:12345 -> 192.168.1.20:54321" {
		t.Errorf("Summary = %q", got.Summary)
	}
	if got.ParseError != "" {
		t.Errorf("ParseError = %q, want empty", got.ParseError)
	}
}

func TestDecodePacketICMP(t *testing.T) {
	eth := layers.Ethernet{SrcMAC: []byte{0, 1, 2, 3, 4, 5}, DstMAC: []byte{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}
	ip := layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolICMPv4, SrcIP: []byte{10, 1, 0, 1}, DstIP: []byte{10, 1, 0, 2}}
	icmp := layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(layers.ICMPv4TypeEchoRequest, 0), Id: 0x1234, Seq: 7}
	got := DecodePacket(testPacket(serializeLayers(t, &eth, &ip, &icmp, gopacket.Payload("ping")), 1), traffic.SessionMetadata{})

	if got.TransportProtocol != "ICMP" || got.IPVersion != 4 || got.SrcIP != "10.1.0.1" || got.DstIP != "10.1.0.2" {
		t.Errorf("unexpected ICMP record: %#v", got)
	}
	if got.SrcPort != nil || got.DstPort != nil || got.TCPFlags != nil {
		t.Errorf("TCP/UDP fields must be nil for ICMP: %#v", got)
	}
	assertStrings(t, "Layers", got.Layers, []string{"Ethernet", "IPv4", "ICMPv4", "Payload"})
	if got.Summary != "ICMP 10.1.0.1 -> 10.1.0.2" {
		t.Errorf("Summary = %q", got.Summary)
	}
	if got.ParseError != "" {
		t.Errorf("ParseError = %q, want empty", got.ParseError)
	}
}

func TestDecodePacketICMPv6(t *testing.T) {
	eth := layers.Ethernet{SrcMAC: []byte{0, 1, 2, 3, 4, 5}, DstMAC: []byte{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv6}
	ip := layers.IPv6{
		Version: 6, HopLimit: 255, NextHeader: layers.IPProtocolICMPv6,
		SrcIP: []byte{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
		DstIP: []byte{0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
	}
	icmp := layers.ICMPv6{TypeCode: layers.CreateICMPv6TypeCode(layers.ICMPv6TypeEchoRequest, 0)}
	if err := icmp.SetNetworkLayerForChecksum(&ip); err != nil {
		t.Fatal(err)
	}
	got := DecodePacket(testPacket(serializeLayers(t, &eth, &ip, &icmp, gopacket.Payload("ping6")), 1), traffic.SessionMetadata{})

	if got.TransportProtocol != "ICMPv6" || got.IPVersion != 6 || got.SrcIP != "fe80::1" || got.DstIP != "ff02::1" {
		t.Errorf("unexpected ICMPv6 record: %#v", got)
	}
	if got.SrcPort != nil || got.DstPort != nil || got.TCPFlags != nil {
		t.Errorf("TCP/UDP fields must be nil for ICMPv6: %#v", got)
	}
	assertStrings(t, "Layers", got.Layers, []string{"Ethernet", "IPv6", "ICMPv6", "ICMPv6Echo"})
	if got.Summary != "ICMPv6 fe80::1 -> ff02::1" {
		t.Errorf("Summary = %q", got.Summary)
	}
	if got.ParseError != "" {
		t.Errorf("ParseError = %q, want empty", got.ParseError)
	}
}

func TestDecodePacketLinuxSLL(t *testing.T) {
	ip := layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: []byte{172, 18, 0, 2}, DstIP: []byte{172, 18, 0, 3}}
	udp := layers.UDP{SrcPort: 10000, DstPort: 10001}
	if err := udp.SetNetworkLayerForChecksum(&ip); err != nil {
		t.Fatal(err)
	}
	header := []byte{
		0x00, 0x00, // packet type: host
		0x00, 0x01, // address type: Ethernet
		0x00, 0x06, // address length
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x00, 0x00,
		0x08, 0x00, // IPv4
	}
	data := append(header, serializeLayers(t, &ip, &udp, gopacket.Payload{1, 2, 3})...)
	got := DecodePacket(testPacket(data, 113), traffic.SessionMetadata{})

	if got.LinkType != 113 || got.SrcIP != "172.18.0.2" || got.DstIP != "172.18.0.3" || got.TransportProtocol != "UDP" {
		t.Errorf("unexpected Linux SLL record: %#v", got)
	}
	assertUint16Pointer(t, "SrcPort", got.SrcPort, 10000)
	assertUint16Pointer(t, "DstPort", got.DstPort, 10001)
	assertStrings(t, "Layers", got.Layers, []string{"Linux SLL", "IPv4", "UDP", "Payload"})
	if got.ParseError != "" {
		t.Errorf("ParseError = %q, want empty", got.ParseError)
	}
}

func TestDecodePacketMalformedPreservesRecord(t *testing.T) {
	t.Run("short link header", func(t *testing.T) {
		data := []byte{0, 1, 2, 3, 4, 5, 6}
		got := DecodePacket(testPacket(data, 1), traffic.SessionMetadata{Namespace: "shop"})

		if got.Key != (traffic.PacketKey{SessionID: "s", Generation: 1, Sequence: 9}) || got.Metadata.Namespace != "shop" {
			t.Errorf("identity or metadata was dropped: %#v", got)
		}
		if got.OriginalLength != uint32(len(data)+20) || got.CapturedLength != uint32(len(data)) {
			t.Errorf("lengths = %d/%d", got.OriginalLength, got.CapturedLength)
		}
		if got.ParseError == "" {
			t.Fatal("ParseError is empty for malformed Ethernet input")
		}
		assertStrings(t, "Layers", got.Layers, []string{"DecodeFailure"})
	})

	t.Run("truncated TCP retains only valid fields", func(t *testing.T) {
		eth := layers.Ethernet{SrcMAC: []byte{0, 1, 2, 3, 4, 5}, DstMAC: []byte{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}
		ip := layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: []byte{10, 0, 0, 1}, DstIP: []byte{10, 0, 0, 2}}
		tcp := layers.TCP{SrcPort: 12345, DstPort: 80, SYN: true}
		if err := tcp.SetNetworkLayerForChecksum(&ip); err != nil {
			t.Fatal(err)
		}
		data := serializeLayers(t, &eth, &ip, &tcp)
		data = data[:14+20+19] // Ethernet, IPv4, and one byte short of a TCP header.
		got := DecodePacket(testPacket(data, 1), traffic.SessionMetadata{})

		if got.ParseError == "" {
			t.Fatal("ParseError is empty for truncated TCP input")
		}
		if got.SrcIP != "10.0.0.1" || got.DstIP != "10.0.0.2" || got.IPVersion != 4 {
			t.Errorf("valid network fields were not preserved: %#v", got)
		}
		if got.SrcPort != nil || got.DstPort != nil || got.TCPFlags != nil {
			t.Errorf("truncated TCP fabricated transport fields: %#v", got)
		}
		if got.Summary != "TCP 10.0.0.1 -> 10.0.0.2" || strings.Contains(got.Summary, ":0") {
			t.Errorf("Summary = %q, want endpoints without fabricated ports", got.Summary)
		}
	})
}

func TestDecodePacketTruncatedHeadersDoNotFabricateFields(t *testing.T) {
	t.Run("UDP", func(t *testing.T) {
		eth := layers.Ethernet{SrcMAC: []byte{0, 1, 2, 3, 4, 5}, DstMAC: []byte{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}
		ip := layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: []byte{192, 168, 1, 10}, DstIP: []byte{192, 168, 1, 20}}
		udp := layers.UDP{SrcPort: 12345, DstPort: 54321}
		if err := udp.SetNetworkLayerForChecksum(&ip); err != nil {
			t.Fatal(err)
		}
		data := serializeLayers(t, &eth, &ip, &udp)
		data = data[:14+20+7] // Ethernet, IPv4, and one byte short of a UDP header.
		got := DecodePacket(testPacket(data, 1), traffic.SessionMetadata{})

		if got.ParseError == "" {
			t.Fatal("ParseError is empty for truncated UDP input")
		}
		if got.IPVersion != 4 || got.SrcIP != "192.168.1.10" || got.DstIP != "192.168.1.20" || got.TransportProtocol != "UDP" {
			t.Errorf("valid network fields were not preserved: %#v", got)
		}
		if got.SrcPort != nil || got.DstPort != nil || got.TCPFlags != nil {
			t.Errorf("truncated UDP fabricated transport fields: %#v", got)
		}
		if got.Summary != "UDP 192.168.1.10 -> 192.168.1.20" || strings.Contains(got.Summary, ":0") {
			t.Errorf("Summary = %q, want endpoints without fabricated ports", got.Summary)
		}
	})

	t.Run("IPv4", func(t *testing.T) {
		eth := layers.Ethernet{SrcMAC: []byte{0, 1, 2, 3, 4, 5}, DstMAC: []byte{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}
		ip := layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: []byte{10, 0, 0, 1}, DstIP: []byte{10, 0, 0, 2}}
		tcp := layers.TCP{SrcPort: 12345, DstPort: 80, SYN: true}
		if err := tcp.SetNetworkLayerForChecksum(&ip); err != nil {
			t.Fatal(err)
		}
		data := serializeLayers(t, &eth, &ip, &tcp)
		data = data[:14+19] // Ethernet and one byte short of an IPv4 header.
		got := DecodePacket(testPacket(data, 1), traffic.SessionMetadata{})

		if got.ParseError == "" {
			t.Fatal("ParseError is empty for truncated IPv4 input")
		}
		if got.SrcIP != "" || got.DstIP != "" {
			t.Errorf("truncated IPv4 fabricated addresses: %q -> %q", got.SrcIP, got.DstIP)
		}
		if got.SrcPort != nil || got.DstPort != nil || got.TCPFlags != nil {
			t.Errorf("truncated IPv4 fabricated transport fields: %#v", got)
		}
		if got.Summary != "Packet" || strings.Contains(got.Summary, "<nil>") {
			t.Errorf("Summary = %q, want no unavailable endpoints", got.Summary)
		}
	})

	t.Run("IPv6", func(t *testing.T) {
		eth := layers.Ethernet{SrcMAC: []byte{0, 1, 2, 3, 4, 5}, DstMAC: []byte{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv6}
		ip := layers.IPv6{
			Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolTCP,
			SrcIP: []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
			DstIP: []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2},
		}
		tcp := layers.TCP{SrcPort: 12345, DstPort: 443, SYN: true}
		if err := tcp.SetNetworkLayerForChecksum(&ip); err != nil {
			t.Fatal(err)
		}
		data := serializeLayers(t, &eth, &ip, &tcp)
		data = data[:14+39] // Ethernet and one byte short of an IPv6 header.
		got := DecodePacket(testPacket(data, 1), traffic.SessionMetadata{})

		if got.ParseError == "" {
			t.Fatal("ParseError is empty for truncated IPv6 input")
		}
		if got.SrcIP != "" || got.DstIP != "" {
			t.Errorf("truncated IPv6 fabricated addresses: %q -> %q", got.SrcIP, got.DstIP)
		}
		if got.SrcPort != nil || got.DstPort != nil || got.TCPFlags != nil {
			t.Errorf("truncated IPv6 fabricated transport fields: %#v", got)
		}
		if got.Summary != "Packet" || strings.Contains(got.Summary, "<nil>") {
			t.Errorf("Summary = %q, want no unavailable endpoints", got.Summary)
		}
	})
}

func TestDecodePacketUnsupportedLinkTypePreservesRecord(t *testing.T) {
	got := DecodePacket(testPacket([]byte{1, 2, 3}, 999), traffic.SessionMetadata{Namespace: "shop"})
	if got.ParseError == "" || !strings.Contains(got.ParseError, "999") {
		t.Errorf("ParseError = %q, want unsupported link type 999", got.ParseError)
	}
	if got.Key.Sequence != 9 || got.Metadata.Namespace != "shop" || got.CapturedLength != 3 {
		t.Errorf("capture record was not preserved: %#v", got)
	}
}

func TestDecodePacketSummaryRedactsApplicationData(t *testing.T) {
	eth := layers.Ethernet{SrcMAC: []byte{0, 1, 2, 3, 4, 5}, DstMAC: []byte{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}
	ip := layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: []byte{10, 0, 0, 1}, DstIP: []byte{10, 0, 0, 2}}
	tcp := layers.TCP{SrcPort: 12345, DstPort: 80, ACK: true, PSH: true}
	if err := tcp.SetNetworkLayerForChecksum(&ip); err != nil {
		t.Fatal(err)
	}
	payload := gopacket.Payload("GET /login?token=target-secret HTTP/1.1\r\nHost: example\r\nAuthorization: Bearer header-secret\r\n\r\n")
	got := DecodePacket(testPacket(serializeLayers(t, &eth, &ip, &tcp, payload), 1), traffic.SessionMetadata{})

	for _, secret := range []string{"/login?token=target-secret", "target-secret", "Authorization", "Bearer header-secret", "header-secret"} {
		if strings.Contains(got.Summary, secret) {
			t.Errorf("Summary exposes application data %q: %q", secret, got.Summary)
		}
		if strings.Contains(got.DetailsJSON, secret) {
			t.Errorf("DetailsJSON exposes application data %q: %q", secret, got.DetailsJSON)
		}
	}
	if got.Summary != "TCP 10.0.0.1:12345 -> 10.0.0.2:80" {
		t.Errorf("Summary = %q", got.Summary)
	}
}

func serializeLayers(t *testing.T, values ...gopacket.SerializableLayer) []byte {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, values...); err != nil {
		t.Fatalf("serialize golden packet: %v", err)
	}
	return append([]byte(nil), buf.Bytes()...)
}

func testPacket(data []byte, linkType uint16) capture.Packet {
	return capture.Packet{
		SessionID: "s", Generation: 1, Sequence: 9, Timestamp: time.Unix(1, 2).UTC(),
		LinkType: linkType, Direction: capture.DirectionEgress,
		OriginalLength: uint32(len(data) + 20), Data: data,
	}
}

type fieldOffset struct {
	Value  any `json:"value"`
	Offset int `json:"offset"`
	Length int `json:"length"`
}

func assertUint16Pointer(t *testing.T, name string, got *uint16, want uint16) {
	t.Helper()
	if got == nil || *got != want {
		t.Errorf("%s = %v, want %d", name, got, want)
	}
}

func assertStrings(t *testing.T, name string, got, want []string) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s = %#v, want %#v", name, got, want)
	}
}
