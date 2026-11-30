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
	production := make(chan bool, 1)
	go func() {
		produced := false
		defer func() { production <- produced }()
		for {
			select {
			case <-ctx.Done():
				return
			case event, ok := <-ebpfEvents:
				if !ok {
					return
				}
				produced = true
				select {
				case out <- event:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	err = c.EBPF.Run(ctx, req, ebpfEvents)
	close(ebpfEvents)
	produced := <-production

	var capability *capture.CapabilityError
	if req.Mode == capture.ModeAuto && !produced && ctx.Err() == nil && errors.As(err, &capability) && c.Capabilities.Libpcap {
		req.FallbackReason = capability.Error()
		return c.Libpcap.Run(ctx, req, out)
	}
	return err
}
