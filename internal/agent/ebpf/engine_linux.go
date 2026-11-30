//go:build linux

package ebpf

import (
	"context"
	"fmt"
	"sync"

	"github.com/kubenetworks/kubecap/internal/agent/target"
	"github.com/kubenetworks/kubecap/internal/capture"
)

type captureManager interface {
	RunCapture(context.Context, capture.Request, int, chan<- capture.Event) error
	Close() error
}

// Engine discovers the host-side container interface and runs eBPF capture.
type Engine struct {
	locator target.TargetLocator

	mu      sync.Mutex
	manager captureManager
}

func New(locator target.TargetLocator) capture.Engine {
	return &Engine{locator: locator}
}

func (e *Engine) Run(ctx context.Context, req capture.Request, out chan<- capture.Event) error {
	pid, err := e.locator.FindPID(req.ContainerID)
	if err != nil {
		return capabilityError(fmt.Errorf("find eBPF capture target: %w", err))
	}
	host, err := e.locator.HostInterface(ctx, pid)
	if err != nil {
		return capabilityError(fmt.Errorf("locate eBPF host interface: %w", err))
	}
	manager, err := e.getManager()
	if err != nil {
		return capabilityError(err)
	}
	return manager.RunCapture(ctx, req, host.PeerIfIndex, out)
}

func (e *Engine) getManager() (captureManager, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.manager != nil {
		return e.manager, nil
	}
	manager, err := NewManager()
	if err != nil {
		return nil, err
	}
	e.manager = manager
	return e.manager, nil
}

// Close releases the shared manager after all callers have been stopped.
func (e *Engine) Close() error {
	e.mu.Lock()
	manager := e.manager
	e.manager = nil
	e.mu.Unlock()
	if manager == nil {
		return nil
	}
	return manager.Close()
}

var _ capture.Engine = (*Engine)(nil)
