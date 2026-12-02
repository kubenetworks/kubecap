package traffic

import "time"

type PacketKey struct {
	SessionID            string
	Generation, Sequence uint64
}

type SessionMetadata struct {
	SessionID, Namespace                                  string
	WorkloadKind, WorkloadName, PodName, PodUID, NodeName string
}

type PacketRecord struct {
	Key      PacketKey
	Metadata SessionMetadata

	Timestamp            time.Time
	LinkType             uint16
	Direction            string
	OriginalLength       uint32
	CapturedLength       uint32
	IPVersion            uint8
	SrcIP, DstIP         string
	SrcPort, DstPort     *uint16
	TransportProtocol    string
	TCPFlags             *uint16
	Layers               []string
	Summary, DetailsJSON string
	ParseError           string

	// Transient stream fields feed application parsing. ApplicationPayload is
	// deliberately not a storage column; RawPacket.Data remains authoritative.
	TCPSequence        uint32
	SYN, FIN, RST      bool
	ApplicationPayload []byte
}

type RawPacket struct {
	Key            PacketKey
	Timestamp      time.Time
	LinkType       uint16
	OriginalLength uint32
	Data           []byte
}

type GapRange struct {
	Generation                    uint64
	FromSequence, ThroughSequence uint64
}

type Gap struct {
	SessionID string
	// Generation and the inclusive sequence fields describe a single-generation
	// gap. Ranges preserves every generation when compaction spans a rollover.
	Generation                     uint64
	FirstSequence, ThroughSequence uint64
	Ranges                         []GapRange
	// LastSequence remains a compatibility alias for ThroughSequence.
	LastSequence uint64
}

const LiveBatchSize = 64

type LiveEvent struct {
	Packet *PacketRecord
	// Batch contains at most one bounded WebSocket chunk. Producers must not
	// mutate it after publication.
	Batch []PacketRecord
	Gap   *Gap
}

type ProtocolMessage struct {
	Key                    PacketKey
	Timestamp              time.Time
	FlowID                 uint64
	MessageSequence        uint64
	Protocol, Direction    string
	RequestMessageSequence *uint64
	Method, Target         string
	HTTPStatus             *uint16
	DNSQuery, DNSType      string
	DNSResponseCode        string
	Latency                time.Duration
	DetailsJSON            string
	PacketSequences        []uint64
}
