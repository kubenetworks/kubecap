package rpc

import (
	"context"
	"fmt"
	"sync"
)

// streamCoordinator arbitrates every capture engine and mode for a Session.
// The latest generation is retained after completion so delayed RPCs cannot
// resurrect an old capture.
type streamCoordinator struct {
	mu       sync.Mutex
	sessions map[string]*sessionGeneration
}

type sessionGeneration struct {
	latest uint64
	active *activeGeneration
}

type activeGeneration struct {
	generation uint64
	cancel     context.CancelFunc
	done       chan struct{}
}

func (c *streamCoordinator) start(parent context.Context, sessionID string, generation uint64) (context.Context, func(), error) {
	announced := false
	for {
		c.mu.Lock()
		if c.sessions == nil {
			c.sessions = make(map[string]*sessionGeneration)
		}
		state := c.sessions[sessionID]
		if state == nil {
			state = &sessionGeneration{}
			c.sessions[sessionID] = state
		}
		if !announced && generation <= state.latest || announced && generation != state.latest {
			latest := state.latest
			c.mu.Unlock()
			return nil, nil, fmt.Errorf("capture generation %d is stale; latest is %d", generation, latest)
		}
		state.latest = generation
		announced = true
		if state.active != nil {
			active := state.active
			active.cancel()
			c.mu.Unlock()
			select {
			case <-active.done:
				continue
			case <-parent.Done():
				return nil, nil, parent.Err()
			}
		}
		ctx, cancel := context.WithCancel(parent)
		active := &activeGeneration{generation: generation, cancel: cancel, done: make(chan struct{})}
		state.active = active
		c.mu.Unlock()
		var once sync.Once
		release := func() {
			once.Do(func() {
				cancel()
				close(active.done)
				c.mu.Lock()
				if state.active == active {
					state.active = nil
				}
				c.mu.Unlock()
			})
		}
		return ctx, release, nil
	}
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
		return fmt.Errorf("capture generation %d is stale; latest is %d", generation, latest)
	}
	active := state.active
	c.mu.Unlock()
	if active == nil {
		return nil
	}
	active.cancel()
	select {
	case <-active.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
