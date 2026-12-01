package ebpf

import "time"

type clockReader func() (uint64, time.Time, error)

// ClockConverter translates CLOCK_MONOTONIC nanoseconds to UTC wall time. A
// live converter reads both clocks for every translation so realtime steps and
// NTP slews cannot leave a startup offset stale. A fixed converter is retained
// for deterministic capture dispatch tests.
type ClockConverter struct {
	mono uint64
	wall time.Time
	read clockReader
}

func NewClockConverter(mono uint64, wall time.Time) ClockConverter {
	return ClockConverter{mono: mono, wall: wall}
}

func newClockConverter(read clockReader) ClockConverter {
	return ClockConverter{read: read}
}

func (c ClockConverter) WallTime(mono uint64) (time.Time, error) {
	if c.read != nil {
		currentMono, currentWall, err := c.read()
		if err != nil {
			return time.Time{}, err
		}
		return convertMonotonic(mono, currentMono, currentWall), nil
	}
	return convertMonotonic(mono, c.mono, c.wall), nil
}

func convertMonotonic(mono, currentMono uint64, currentWall time.Time) time.Time {
	if mono >= currentMono {
		return currentWall.Add(time.Duration(mono - currentMono)).UTC()
	}
	return currentWall.Add(-time.Duration(currentMono - mono)).UTC()
}
