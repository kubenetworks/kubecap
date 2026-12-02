package protocol

import (
	"bytes"
	"encoding/json"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/kubenetworks/kubecap/internal/traffic"
)

type detailField struct {
	Value  any `json:"value"`
	Offset int `json:"offset"`
	Length int `json:"length"`
}

// encodePacketDetails builds only non-sensitive capture metadata. Offsets are
// absolute in the captured frame consumed by the browser's hex view.
func encodePacketDetails(record traffic.PacketRecord, data []byte, decoded gopacket.Packet) string {
	frame := map[string]any{
		"value": "Captured frame", "offset": 0, "length": len(data),
		"capturedLength": record.CapturedLength, "originalLength": record.OriginalLength,
		"linkType": record.LinkType,
	}
	layerFields := make([]detailField, 0)
	offsets := make(map[gopacket.LayerType]int)
	if decoded != nil {
		layerFields = make([]detailField, 0, len(decoded.Layers()))
		cursor := 0
		for _, layer := range decoded.Layers() {
			contents := layer.LayerContents()
			offset := cursor
			if len(contents) > 0 && cursor <= len(data) {
				if index := bytes.Index(data[cursor:], contents); index >= 0 {
					offset = cursor + index
				} else if index := bytes.Index(data, contents); index >= 0 {
					offset = index
				}
			}
			layerFields = append(layerFields, detailField{Value: layer.LayerType().String(), Offset: offset, Length: len(contents)})
			offsets[layer.LayerType()] = offset
			if end := offset + len(contents); end > cursor {
				cursor = end
			}
		}
	}
	details := map[string]any{"frame": frame, "layers": layerFields}
	if record.IPVersion != 0 {
		network := map[string]any{"protocol": "IPv4"}
		offset, exists := offsets[layers.LayerTypeIPv4]
		if record.IPVersion == 6 {
			network["protocol"] = "IPv6"
			offset, exists = offsets[layers.LayerTypeIPv6]
		}
		if exists {
			addressLength, sourceOffset := 4, 12
			if record.IPVersion == 6 {
				addressLength, sourceOffset = 16, 8
			}
			if record.SrcIP != "" {
				network["source"] = detailField{Value: record.SrcIP, Offset: offset + sourceOffset, Length: addressLength}
			}
			if record.DstIP != "" {
				network["destination"] = detailField{Value: record.DstIP, Offset: offset + sourceOffset + addressLength, Length: addressLength}
			}
		}
		details["network"] = network
	}
	if record.TransportProtocol != "" {
		transport := map[string]any{"protocol": record.TransportProtocol}
		layerType := layers.LayerTypeTCP
		if record.TransportProtocol == "UDP" {
			layerType = layers.LayerTypeUDP
		}
		if offset, exists := offsets[layerType]; exists {
			if record.SrcPort != nil {
				transport["sourcePort"] = detailField{Value: *record.SrcPort, Offset: offset, Length: 2}
			}
			if record.DstPort != nil {
				transport["destinationPort"] = detailField{Value: *record.DstPort, Offset: offset + 2, Length: 2}
			}
			if record.TransportProtocol == "TCP" {
				transport["sequence"] = detailField{Value: record.TCPSequence, Offset: offset + 4, Length: 4}
				if record.TCPFlags != nil {
					transport["flags"] = detailField{Value: *record.TCPFlags, Offset: offset + 12, Length: 2}
				}
			}
		}
		details["transport"] = transport
	}
	encoded, err := json.Marshal(details)
	if err != nil {
		return "{}"
	}
	return string(encoded)
}
