//go:build !linux

package ebpf

import (
	"context"
	"fmt"
	"runtime"

	"github.com/kubenetworks/kubecap/internal/capture"
)

// UnsupportedError reports that eBPF capture requires Linux.
type UnsupportedError struct {
	Platform string
}

func (e *UnsupportedError) Error() string {
	return fmt.Sprintf("eBPF capture is unsupported on %s", e.Platform)
}

type Manager struct{}

func NewManager() (*Manager, error) {
	return nil, unsupportedError()
}

func (m *Manager) RunCapture(context.Context, capture.Request, int, chan<- capture.Event) error {
	return unsupportedError()
}

func (m *Manager) Close() error { return nil }

func unsupportedError() error {
	return &capture.CapabilityError{Err: &UnsupportedError{Platform: runtime.GOOS}}
}
