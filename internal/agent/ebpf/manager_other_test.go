//go:build !linux

package ebpf

import (
	"context"
	"errors"
	"runtime"
	"testing"

	"github.com/kubenetworks/kubecap/internal/capture"
)

func TestManagerUnsupported(t *testing.T) {
	manager, err := NewManager()
	if manager != nil {
		t.Fatal("NewManager returned a manager on a non-Linux host")
	}
	var unsupported *UnsupportedError
	var capability *capture.CapabilityError
	if !errors.As(err, &unsupported) || !errors.As(err, &capability) {
		t.Fatalf("NewManager error = %v; want typed unsupported CapabilityError", err)
	}
	if unsupported.Platform != runtime.GOOS {
		t.Fatalf("unsupported platform = %q; want %q", unsupported.Platform, runtime.GOOS)
	}

	manager = &Manager{}
	err = manager.RunCapture(context.Background(), capture.Request{}, 1, make(chan capture.Event))
	if !errors.As(err, &unsupported) || !errors.As(err, &capability) {
		t.Fatalf("RunCapture error = %v; want typed unsupported CapabilityError", err)
	}
	if err := manager.Close(); err != nil {
		t.Fatalf("Close() = %v; want nil", err)
	}
}
