package capture

import (
	"context"
	"time"
)

type Mode string

const (
	ModeAuto    Mode = "auto"
	ModeEBPF    Mode = "ebpf"
	ModeLibpcap Mode = "libpcap"
)

type Direction string

const (
	DirectionUnknown Direction = "unknown"
	DirectionIngress Direction = "ingress"
	DirectionEgress  Direction = "egress"
)

type PortRange struct{ First, Last uint16 }

type Filter struct {
	Protocols                     []string
	SourceCIDRs, DestinationCIDRs []string
	SourcePorts, DestinationPorts []PortRange
}

type Request struct {
	SessionID            string
	Generation           uint64
	PodUID, ContainerID  string
	Mode                 Mode
	Interface            string
	Filter               Filter
	BPFFilter            string
	SnapLen              int
	MaxPacketsPerSecond  uint64
	MaxBytesPerSecond    uint64
	HostNetwork          bool
	ConfigurationVersion string
	FallbackReason       string // set by Composite only; never accepted from RPC callers
}

type Packet struct {
	SessionID            string
	Generation, Sequence uint64
	Timestamp            time.Time
	LinkType             uint16
	Direction            Direction
	OriginalLength       uint32
	Data                 []byte
}

type Stats struct {
	Received, Sent, RateDropped, RingBufferDropped, QueueDropped uint64
	PacketRateDropped, ByteRateDropped                           uint64
}

type Info struct {
	Mode           Mode
	LinkType       uint16
	HostInterface  string
	FallbackReason string
}

type HostInfo struct {
	Version, Node, Kernel, Architecture string
	BTF, EBPF, Libpcap                  bool
}

type Capabilities struct{ EBPF, Libpcap, HostNetwork bool }

type CapabilityError struct{ Err error }

func (e *CapabilityError) Error() string { return e.Err.Error() }
func (e *CapabilityError) Unwrap() error { return e.Err }

type Event struct {
	Info   *Info
	Packet *Packet
	Stats  *Stats
}

type Engine interface {
	Run(context.Context, Request, chan<- Event) error
}
