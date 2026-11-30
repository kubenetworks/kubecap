package ebpf

import "time"

// ClockConverter translates CLOCK_MONOTONIC nanoseconds to UTC wall time.
type ClockConverter struct {
	mono uint64
	wall time.Time
}

func NewClockConverter(mono uint64, wall time.Time) ClockConverter {
	return ClockConverter{mono: mono, wall: wall}
}

func (c ClockConverter) WallTime(mono uint64) time.Time {
	if mono >= c.mono {
		return c.wall.Add(time.Duration(mono - c.mono)).UTC()
	}
	return c.wall.Add(-time.Duration(c.mono - mono)).UTC()
}
