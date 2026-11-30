package libpcap

import (
	"bytes"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/kubenetworks/kubecap/internal/capture"
)

func TestReadPCAP(t *testing.T) {
	var b bytes.Buffer
	w := pcapgo.NewWriterNanos(&b)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	payload := []byte{0, 1, 2, 3}
	ci := gopacketCaptureInfo(time.Unix(12, 34), len(payload))
	if err := w.WritePacket(ci, payload); err != nil {
		t.Fatal(err)
	}
	var got []capture.Packet
	err := ReadPCAP(&b, "s", 2, func(p capture.Packet) error { got = append(got, p); return nil })
	if err != nil || len(got) != 1 || got[0].Sequence != 1 || got[0].Generation != 2 || got[0].Timestamp.UnixNano() != time.Unix(12, 34).UnixNano() {
		t.Fatalf("packets=%#v err=%v", got, err)
	}
	packet := got[0]
	if packet.SessionID != "s" || packet.LinkType != uint16(layers.LinkTypeEthernet) || packet.Direction != capture.DirectionUnknown || packet.OriginalLength != uint32(len(payload)) || !reflect.DeepEqual(packet.Data, payload) {
		t.Fatalf("packet = %#v; want complete PCAP conversion", packet)
	}
	if packet.Timestamp.Location() != time.UTC {
		t.Fatalf("timestamp location = %v; want UTC", packet.Timestamp.Location())
	}
}

func TestReadPCAPSequencesPacketsAndCopiesData(t *testing.T) {
	var b bytes.Buffer
	w := pcapgo.NewWriterNanos(&b)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	for _, payload := range [][]byte{{1, 2}, {3, 4}} {
		if err := w.WritePacket(gopacketCaptureInfo(time.Unix(12, 34), len(payload)), payload); err != nil {
			t.Fatal(err)
		}
	}
	var got []capture.Packet
	if err := ReadPCAP(&b, "s", 1, func(p capture.Packet) error {
		got = append(got, p)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Sequence != 1 || got[1].Sequence != 2 {
		t.Fatalf("packet sequences = %#v; want 1, 2", got)
	}
	got[0].Data[0] = 99
	if got[1].Data[0] != 3 {
		t.Fatal("packet data aliases another packet's buffer")
	}
}

func TestReadPCAPReturnsEmitError(t *testing.T) {
	var b bytes.Buffer
	w := pcapgo.NewWriterNanos(&b)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	if err := w.WritePacket(gopacketCaptureInfo(time.Unix(12, 34), 1), []byte{1}); err != nil {
		t.Fatal(err)
	}
	wantErr := errors.New("emit failed")
	if err := ReadPCAP(&b, "s", 1, func(capture.Packet) error { return wantErr }); !errors.Is(err, wantErr) {
		t.Fatalf("ReadPCAP() error = %v; want %v", err, wantErr)
	}
}

func gopacketCaptureInfo(ts time.Time, n int) gopacket.CaptureInfo {
	return gopacket.CaptureInfo{Timestamp: ts, CaptureLength: n, Length: n}
}
