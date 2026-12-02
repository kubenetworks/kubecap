package rpc

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

const (
	// Completed generations form a replay shield for delayed in-flight RPCs.
	// CaptureSession UUIDs are single-use: after this window an expired ID must
	// not be reused. Capacity pressure rejects new IDs instead of evicting an
	// unexpired shield and permitting an old generation to restart an engine.
	defaultGenerationHistoryRetention = 10 * time.Minute
	defaultGenerationHistoryCapacity  = 4096
)

var (
	errStaleGeneration       = errors.New("stale capture generation")
	errGenerationHistoryFull = errors.New("capture generation history is full")
)

// streamCoordinator arbitrates every capture engine and mode for a Session.
// Inactive generations are retained for a bounded replay-shield window. Newer
// controller generations may replace a completed generation during that window;
// equal/older RPCs are always rejected while the record is retained.
type streamCoordinator struct {
	mu       sync.Mutex
	sessions map[string]*sessionGeneration

	historyRetention time.Duration
	historyCapacity  int
	now              func() time.Time
}

type sessionGeneration struct {
	latest      uint64
	active      *activeGeneration
	pending     *activeGeneration
	completedAt time.Time
}

type activeGeneration struct {
	generation uint64
	cancel     context.CancelFunc
	done       chan struct{}
}

func (c *streamCoordinator) start(parent context.Context, sessionID string, generation uint64) (context.Context, func(), error) {
	var pending *activeGeneration
	pendingContext := parent
	for {
		if err := pendingContext.Err(); err != nil {
			if pending != nil {
				c.abandonPending(sessionID, pending)
			}
			return nil, nil, err
		}
		c.mu.Lock()
		if c.sessions == nil {
			c.sessions = make(map[string]*sessionGeneration)
		}
		now := c.clock()()
		c.reclaimCompletedLocked(now)
		if err := pendingContext.Err(); err != nil {
			c.mu.Unlock()
			if pending != nil {
				c.abandonPending(sessionID, pending)
			}
			return nil, nil, err
		}
		state := c.sessions[sessionID]
		if state == nil {
			if len(c.sessions) >= c.capacity() {
				c.mu.Unlock()
				return nil, nil, fmt.Errorf("%w; retry after completed Sessions reach their replay-shield expiry", errGenerationHistoryFull)
			}
			state = &sessionGeneration{}
			c.sessions[sessionID] = state
		}
		if pending == nil && generation <= state.latest || pending != nil && (generation != state.latest || state.pending != pending) {
			latest := state.latest
			c.mu.Unlock()
			if pending != nil {
				c.abandonPending(sessionID, pending)
			}
			return nil, nil, fmt.Errorf("%w: capture generation %d is stale; latest is %d", errStaleGeneration, generation, latest)
		}
		if pending == nil {
			state.latest = generation
			nextContext, cancel := context.WithCancel(parent)
			pendingContext = nextContext
			pending = &activeGeneration{generation: generation, cancel: cancel, done: make(chan struct{})}
			state.pending = pending
		}
		if state.active != nil {
			active := state.active
			active.cancel()
			c.mu.Unlock()
			select {
			case <-active.done:
				continue
			case <-pendingContext.Done():
				c.abandonPending(sessionID, pending)
				return nil, nil, pendingContext.Err()
			}
		}
		if err := pendingContext.Err(); err != nil {
			c.mu.Unlock()
			c.abandonPending(sessionID, pending)
			return nil, nil, err
		}
		// Activation and StopCapture linearize here: Stop either sees this pending
		// generation and cancels it before this point, or sees it active and waits
		// for the Capture handler to release the engine.
		active := pending
		state.active = active
		state.pending = nil
		state.completedAt = time.Time{}
		ctx := pendingContext
		pending = nil
		c.mu.Unlock()
		var once sync.Once
		release := func() {
			once.Do(func() {
				active.cancel()
				c.mu.Lock()
				if state.active == active {
					state.active = nil
					state.completedAt = c.clock()()
				}
				// Publish cleanup only after the Agent-wide state and tombstone
				// timestamp are coherent. Waiting successors still cannot start
				// until the entire Capture handler has released the engine.
				close(active.done)
				c.mu.Unlock()
			})
		}
		return ctx, release, nil
	}
}

func (c *streamCoordinator) abandonPending(sessionID string, pending *activeGeneration) {
	pending.cancel()
	c.mu.Lock()
	if state := c.sessions[sessionID]; state != nil && state.pending == pending {
		state.pending = nil
		if state.active == nil {
			state.completedAt = c.clock()()
		}
	}
	close(pending.done)
	c.mu.Unlock()
}

func (c *streamCoordinator) stop(ctx context.Context, sessionID string, generation uint64) error {
	c.mu.Lock()
	state := c.sessions[sessionID]
	if state == nil || generation > state.latest {
		c.mu.Unlock()
		return fmt.Errorf("capture generation %d is not active", generation)
	}
	if generation < state.latest {
		latest := state.latest
		c.mu.Unlock()
		return fmt.Errorf("%w: capture generation %d is stale; latest is %d", errStaleGeneration, generation, latest)
	}
	active := state.active
	pending := state.pending
	if pending != nil {
		pending.cancel()
	}
	if active != nil {
		active.cancel()
	}
	c.mu.Unlock()
	for _, completion := range []chan struct{}{pendingDone(pending), activeDone(active)} {
		if completion == nil {
			continue
		}
		select {
		case <-completion:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func pendingDone(pending *activeGeneration) chan struct{} {
	if pending == nil {
		return nil
	}
	return pending.done
}

func activeDone(active *activeGeneration) chan struct{} {
	if active == nil {
		return nil
	}
	return active.done
}

func (c *streamCoordinator) reclaimCompletedLocked(now time.Time) {
	retention := c.retention()
	for sessionID, state := range c.sessions {
		if state.active != nil || state.pending != nil || state.completedAt.IsZero() {
			continue
		}
		expiresAt := state.completedAt.Add(retention)
		// A wall-clock regression extends retention; it must never make a
		// recently completed Session look expired and permit a stale revival.
		if !now.Before(expiresAt) {
			delete(c.sessions, sessionID)
		}
	}
}

func (c *streamCoordinator) retention() time.Duration {
	if c.historyRetention > 0 {
		return c.historyRetention
	}
	return defaultGenerationHistoryRetention
}

func (c *streamCoordinator) capacity() int {
	if c.historyCapacity > 0 {
		return c.historyCapacity
	}
	return defaultGenerationHistoryCapacity
}

func (c *streamCoordinator) clock() func() time.Time {
	if c.now != nil {
		return c.now
	}
	return time.Now
}
