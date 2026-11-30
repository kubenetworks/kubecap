package agent

import (
	"context"
	"errors"

	"github.com/kubenetworks/kubecap/internal/capture"
)

type Composite struct {
	EBPF, Libpcap capture.Engine
	Capabilities  capture.Capabilities
}

func (c Composite) Run(ctx context.Context, req capture.Request, out chan<- capture.Event) error {
	mode, err := capture.SelectMode(req, c.Capabilities)
	if err != nil {
		return err
	}
	if mode != capture.ModeEBPF {
		return c.Libpcap.Run(ctx, req, out)
	}

	ebpfEvents := make(chan capture.Event)
	forwarded := make(chan bool, 1)
	go func() {
		emitted := false
		defer func() { forwarded <- emitted }()
		for {
			select {
			case <-ctx.Done():
				return
			case event, ok := <-ebpfEvents:
				if !ok {
					return
				}
				select {
				case out <- event:
					emitted = true
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	err = c.EBPF.Run(ctx, req, ebpfEvents)
	close(ebpfEvents)
	emitted := <-forwarded

	var capability *capture.CapabilityError
	if req.Mode == capture.ModeAuto && !emitted && errors.As(err, &capability) && c.Capabilities.Libpcap {
		req.FallbackReason = capability.Error()
		return c.Libpcap.Run(ctx, req, out)
	}
	return err
}
