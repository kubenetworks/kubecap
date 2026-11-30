package ebpf

import (
	"testing"
	"time"
)

func TestClockConversion(t *testing.T) {
	wall := time.Date(2026, time.November, 30, 10, 0, 0, 500, time.FixedZone("test", 2*60*60))
	converter := NewClockConverter(1000, wall)

	if got := converter.WallTime(1500); got.UnixNano() != wall.UnixNano()+500 || got.Location() != time.UTC {
		t.Fatalf("WallTime(forward) = %v; want %v in UTC", got, wall.Add(500).UTC())
	}
	if got := converter.WallTime(750); got.UnixNano() != wall.UnixNano()-250 || got.Location() != time.UTC {
		t.Fatalf("WallTime(backward) = %v; want %v in UTC", got, wall.Add(-250).UTC())
	}
}
