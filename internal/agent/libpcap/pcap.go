package libpcap

import (
	"io"

	"github.com/google/gopacket/pcapgo"
	"github.com/kubenetworks/kubecap/internal/capture"
)

func ReadPCAP(r io.Reader, session string, generation uint64, emit func(capture.Packet) error) error {
	reader, err := pcapgo.NewReader(r)
	if err != nil {
		return err
	}
	var sequence uint64
	for {
		data, captureInfo, err := reader.ReadPacketData()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		sequence++
		packet := capture.Packet{
			SessionID:      session,
			Generation:     generation,
			Sequence:       sequence,
			Timestamp:      captureInfo.Timestamp.UTC(),
			LinkType:       uint16(reader.LinkType()),
			Direction:      capture.DirectionUnknown,
			OriginalLength: uint32(captureInfo.Length),
			Data:           append([]byte(nil), data...),
		}
		if err := emit(packet); err != nil {
			return err
		}
	}
}
