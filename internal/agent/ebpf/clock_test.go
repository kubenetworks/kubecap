package ebpf

import (
	"testing"
	"time"
)

func TestClockConversion(t *testing.T) {
	wall := time.Date(2026, time.November, 30, 10, 0, 0, 500, time.FixedZone("test", 2*60*60))
	converter := NewClockConverter(1000, wall)

	if got, err := converter.WallTime(1500); err != nil || got.UnixNano() != wall.UnixNano()+500 || got.Location() != time.UTC {
		t.Fatalf("WallTime(forward) = %v, %v; want %v in UTC", got, err, wall.Add(500).UTC())
	}
	if got, err := converter.WallTime(750); err != nil || got.UnixNano() != wall.UnixNano()-250 || got.Location() != time.UTC {
		t.Fatalf("WallTime(backward) = %v, %v; want %v in UTC", got, err, wall.Add(-250).UTC())
	}
}

func TestClockConversionTracksRealtimeDivergence(t *testing.T) {
	startupWall := time.Date(2026, time.December, 1, 10, 0, 0, 0, time.UTC)
	currentMono := uint64(1_000_000_000)
	currentWall := startupWall
	converter := newClockConverter(func() (uint64, time.Time, error) {
		return currentMono, currentWall, nil
	})

	// Model a thirty-minute VM/NTP slew: realtime advances 90 ms less than
	// CLOCK_MONOTONIC. A packet captured 10 ms ago must remain in the past.
	currentMono += uint64((30 * time.Minute).Nanoseconds())
	currentWall = currentWall.Add(30*time.Minute - 90*time.Millisecond)
	capturedMono := currentMono - uint64((10 * time.Millisecond).Nanoseconds())
	got, err := converter.WallTime(capturedMono)
	if err != nil {
		t.Fatal(err)
	}
	want := currentWall.Add(-10 * time.Millisecond)
	if !got.Equal(want) {
		t.Fatalf("WallTime after realtime divergence = %v; want %v (stale startup conversion = %v)", got, want, startupWall.Add(time.Duration(capturedMono-1_000_000_000)))
	}
	if latency := currentWall.Sub(got); latency != 10*time.Millisecond {
		t.Fatalf("capture-to-receipt interval after clock change = %s; want 10ms", latency)
	}
}
