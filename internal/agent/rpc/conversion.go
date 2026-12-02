package rpc

import (
	agentv1 "github.com/kubenetworks/kubecap/api/agent/v1"
	"github.com/kubenetworks/kubecap/internal/capture"
)

func PacketToProto(p capture.Packet) *agentv1.PacketEvent {
	return &agentv1.PacketEvent{
		SessionId:      p.SessionID,
		Generation:     p.Generation,
		Sequence:       p.Sequence,
		TimestampNs:    p.Timestamp.UnixNano(),
		LinkType:       uint32(p.LinkType),
		Direction:      string(p.Direction),
		OriginalLength: p.OriginalLength,
		CapturedBytes:  append([]byte(nil), p.Data...),
	}
}

func InfoToProto(info capture.Info) *agentv1.Info {
	return &agentv1.Info{
		Mode:           string(info.Mode),
		LinkType:       uint32(info.LinkType),
		HostInterface:  info.HostInterface,
		FallbackReason: info.FallbackReason,
	}
}

func StatsToProto(stats capture.Stats) *agentv1.Stats {
	return &agentv1.Stats{
		Received:          stats.Received,
		Sent:              stats.Sent,
		RateDropped:       stats.RateDropped,
		RingBufferDropped: stats.RingBufferDropped,
		QueueDropped:      stats.QueueDropped,
		PacketRateDropped: stats.PacketRateDropped,
		ByteRateDropped:   stats.ByteRateDropped,
	}
}
