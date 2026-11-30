package agent

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/kubenetworks/kubecap/internal/capture"
)

type compositeEngineFunc func(context.Context, capture.Request, chan<- capture.Event) error

func (f compositeEngineFunc) Run(ctx context.Context, req capture.Request, out chan<- capture.Event) error {
	return f(ctx, req, out)
}

func compositeRequest() capture.Request {
	return capture.Request{
		SessionID:           "11111111-1111-1111-1111-111111111111",
		Generation:          1,
		ContainerID:         "containerd://abcdef",
		Mode:                capture.ModeAuto,
		Interface:           "any",
		SnapLen:             2048,
		MaxPacketsPerSecond: 1000,
		MaxBytesPerSecond:   1048576,
	}
}

func TestCompositeFallsBackAfterPreEventCapabilityError(t *testing.T) {
	capabilityErr := &capture.CapabilityError{Err: errors.New("BTF unavailable")}
	var libpcapRequest capture.Request
	composite := Composite{
		Capabilities: capture.Capabilities{EBPF: true, Libpcap: true},
		EBPF: compositeEngineFunc(func(context.Context, capture.Request, chan<- capture.Event) error {
			return capabilityErr
		}),
		Libpcap: compositeEngineFunc(func(_ context.Context, req capture.Request, out chan<- capture.Event) error {
			libpcapRequest = req
			out <- capture.Event{Info: &capture.Info{Mode: capture.ModeLibpcap, FallbackReason: req.FallbackReason}}
			return nil
		}),
	}
	out := make(chan capture.Event, 1)
	if err := composite.Run(context.Background(), compositeRequest(), out); err != nil {
		t.Fatal(err)
	}
	if libpcapRequest.FallbackReason != capabilityErr.Error() {
		t.Fatalf("fallback reason = %q, want %q", libpcapRequest.FallbackReason, capabilityErr.Error())
	}
	event := <-out
	if event.Info == nil || event.Info.FallbackReason != capabilityErr.Error() {
		t.Fatalf("fallback Info = %#v", event.Info)
	}
}

func TestCompositeDoesNotFallBackAfterEvent(t *testing.T) {
	capabilityErr := &capture.CapabilityError{Err: errors.New("late eBPF failure")}
	libpcapRuns := 0
	composite := Composite{
		Capabilities: capture.Capabilities{EBPF: true, Libpcap: true},
		EBPF: compositeEngineFunc(func(_ context.Context, _ capture.Request, out chan<- capture.Event) error {
			out <- capture.Event{Info: &capture.Info{Mode: capture.ModeEBPF}}
			return capabilityErr
		}),
		Libpcap: compositeEngineFunc(func(context.Context, capture.Request, chan<- capture.Event) error {
			libpcapRuns++
			return nil
		}),
	}
	out := make(chan capture.Event, 1)
	if err := composite.Run(context.Background(), compositeRequest(), out); !errors.Is(err, capabilityErr) {
		t.Fatalf("Run() error = %v, want original capability error", err)
	}
	if libpcapRuns != 0 {
		t.Fatal("libpcap ran after an eBPF event")
	}
	if event := <-out; event.Info == nil || event.Info.Mode != capture.ModeEBPF {
		t.Fatalf("eBPF event was not forwarded: %#v", event)
	}
}

func TestCompositeCancellationDuringForwardingDoesNotFallBack(t *testing.T) {
	capabilityErr := &capture.CapabilityError{Err: errors.New("late eBPF failure")}
	produced := make(chan struct{})
	libpcapRuns := 0
	composite := Composite{
		Capabilities: capture.Capabilities{EBPF: true, Libpcap: true},
		EBPF: compositeEngineFunc(func(_ context.Context, _ capture.Request, out chan<- capture.Event) error {
			out <- capture.Event{Info: &capture.Info{Mode: capture.ModeEBPF}}
			close(produced)
			return capabilityErr
		}),
		Libpcap: compositeEngineFunc(func(context.Context, capture.Request, chan<- capture.Event) error {
			libpcapRuns++
			return nil
		}),
	}
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- composite.Run(ctx, compositeRequest(), make(chan capture.Event)) }()
	<-produced
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, capabilityErr) {
			t.Fatalf("Run() error = %v, want original capability error", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Composite did not finish after cancellation")
	}
	if libpcapRuns != 0 {
		t.Fatal("libpcap ran after event production was interrupted by cancellation")
	}
}

func TestCompositeCancellationBeforeEventsDoesNotFallBack(t *testing.T) {
	capabilityErr := &capture.CapabilityError{Err: errors.New("setup interrupted")}
	started := make(chan struct{})
	libpcapRuns := 0
	composite := Composite{
		Capabilities: capture.Capabilities{EBPF: true, Libpcap: true},
		EBPF: compositeEngineFunc(func(ctx context.Context, _ capture.Request, _ chan<- capture.Event) error {
			close(started)
			<-ctx.Done()
			return capabilityErr
		}),
		Libpcap: compositeEngineFunc(func(context.Context, capture.Request, chan<- capture.Event) error {
			libpcapRuns++
			return nil
		}),
	}
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- composite.Run(ctx, compositeRequest(), make(chan capture.Event)) }()
	<-started
	cancel()
	if err := <-result; !errors.Is(err, capabilityErr) {
		t.Fatalf("Run() error = %v, want original capability error", err)
	}
	if libpcapRuns != 0 {
		t.Fatal("libpcap ran with an already-canceled context")
	}
}

func TestCompositeOnlyFallsBackForAutoPreEventCapabilityErrors(t *testing.T) {
	capabilityErr := &capture.CapabilityError{Err: errors.New("setup failed")}
	tests := []struct {
		name string
		mode capture.Mode
		err  error
		caps capture.Capabilities
		runs int
	}{
		{name: "explicit eBPF", mode: capture.ModeEBPF, err: capabilityErr, caps: capture.Capabilities{EBPF: true, Libpcap: true}},
		{name: "ordinary auto error", mode: capture.ModeAuto, err: errors.New("runtime failed"), caps: capture.Capabilities{EBPF: true, Libpcap: true}},
		{name: "libpcap unavailable", mode: capture.ModeAuto, err: capabilityErr, caps: capture.Capabilities{EBPF: true}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			libpcapRuns := 0
			composite := Composite{
				Capabilities: test.caps,
				EBPF: compositeEngineFunc(func(context.Context, capture.Request, chan<- capture.Event) error {
					return test.err
				}),
				Libpcap: compositeEngineFunc(func(context.Context, capture.Request, chan<- capture.Event) error {
					libpcapRuns++
					return nil
				}),
			}
			req := compositeRequest()
			req.Mode = test.mode
			if err := composite.Run(context.Background(), req, make(chan capture.Event)); !errors.Is(err, test.err) {
				t.Fatalf("Run() error = %v, want %v", err, test.err)
			}
			if libpcapRuns != test.runs {
				t.Fatalf("libpcap runs = %d, want %d", libpcapRuns, test.runs)
			}
		})
	}
}
