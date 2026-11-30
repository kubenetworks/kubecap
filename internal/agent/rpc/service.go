package rpc

import (
	"context"
	"errors"
	"fmt"
	"time"

	agentv1 "github.com/kubenetworks/kubecap/api/agent/v1"
	"github.com/kubenetworks/kubecap/internal/capture"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type HostInfoProvider interface {
	HostInfo(context.Context) (capture.HostInfo, error)
}

type Service struct {
	agentv1.UnimplementedAgentServer
	Engine capture.Engine
	Host   HostInfoProvider
}

func (s *Service) GetInfo(ctx context.Context, _ *agentv1.GetInfoRequest) (*agentv1.GetInfoResponse, error) {
	info, err := s.Host.HostInfo(ctx)
	if err != nil {
		return nil, status.Error(codes.Unavailable, err.Error())
	}
	return &agentv1.GetInfoResponse{
		Version:      info.Version,
		Node:         info.Node,
		Kernel:       info.Kernel,
		Architecture: info.Architecture,
		Btf:          info.BTF,
		Ebpf:         info.EBPF,
		Libpcap:      info.Libpcap,
	}, nil
}

func (s *Service) Capture(req *agentv1.CaptureRequest, stream agentv1.Agent_CaptureServer) error {
	converted, err := RequestFromProto(req)
	if err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	events := make(chan capture.Event, 256)
	ctx, cancel := context.WithCancel(stream.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		defer close(events)
		done <- s.Engine.Run(ctx, converted, events)
	}()
	batch := make([]*agentv1.PacketEvent, 0, 256)
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		err := stream.Send(&agentv1.CaptureEvent{Payload: &agentv1.CaptureEvent_Batch{Batch: &agentv1.PacketBatch{Packets: batch}}})
		batch = make([]*agentv1.PacketEvent, 0, 256)
		return err
	}
	finish := func(sendErr error) error {
		cancel()
		for range events {
		}
		return captureTerminalError(stream.Context(), sendErr, <-done)
	}
	seenInfo := false
	for {
		select {
		case <-stream.Context().Done():
			return finish(nil)
		case event, ok := <-events:
			if !ok {
				if !seenInfo {
					engineErr := <-done
					if engineErr == nil && stream.Context().Err() == nil {
						return status.Error(codes.Internal, "capture engine completed without initial Info")
					}
					return captureTerminalError(stream.Context(), nil, engineErr)
				}
				if err := flush(); err != nil {
					return finish(err)
				}
				return captureTerminalError(stream.Context(), nil, <-done)
			}
			if !seenInfo {
				if event.Info == nil || event.Packet != nil || event.Stats != nil {
					return finish(status.Error(codes.Internal, "first capture event must be exactly one Info"))
				}
				seenInfo = true
				if err := stream.Send(&agentv1.CaptureEvent{Payload: &agentv1.CaptureEvent_Info{Info: InfoToProto(*event.Info)}}); err != nil {
					return finish(err)
				}
				continue
			}
			if event.Info != nil {
				return finish(status.Error(codes.Internal, "capture engine emitted duplicate Info"))
			}
			switch {
			case event.Packet != nil:
				batch = append(batch, PacketToProto(*event.Packet))
				if len(batch) == 256 {
					if err := flush(); err != nil {
						return finish(err)
					}
				}
			case event.Stats != nil:
				if err := flush(); err != nil {
					return finish(err)
				}
				if err := stream.Send(&agentv1.CaptureEvent{Payload: &agentv1.CaptureEvent_Stats{Stats: StatsToProto(*event.Stats)}}); err != nil {
					return finish(err)
				}
			}
		case <-ticker.C:
			if err := flush(); err != nil {
				return finish(err)
			}
		}
	}
}

func captureTerminalError(streamCtx context.Context, sendErr, engineErr error) error {
	streamErr := streamCtx.Err()
	if sendErr != nil {
		if cancellationOnly(engineErr) {
			engineErr = nil
		}
		if engineErr != nil {
			joined := errors.Join(sendErr, engineErr)
			return status.Error(status.Code(sendErr), joined.Error())
		}
		return sendErr
	}
	if engineErr != nil {
		if streamErr != nil && cancellationOnly(engineErr) && errors.Is(engineErr, streamErr) {
			return status.Error(contextCode(streamErr), streamErr.Error())
		}
		return status.Error(codes.Internal, engineErr.Error())
	}
	if streamErr != nil {
		return status.Error(contextCode(streamErr), streamErr.Error())
	}
	return nil
}

func cancellationOnly(err error) bool {
	if err == nil {
		return false
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		children := joined.Unwrap()
		if len(children) == 0 {
			return false
		}
		for _, child := range children {
			if !cancellationOnly(child) {
				return false
			}
		}
		return true
	}
	if wrapped, ok := err.(interface{ Unwrap() error }); ok {
		return cancellationOnly(wrapped.Unwrap())
	}
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func contextCode(err error) codes.Code {
	if errors.Is(err, context.DeadlineExceeded) {
		return codes.DeadlineExceeded
	}
	if errors.Is(err, context.Canceled) {
		return codes.Canceled
	}
	return codes.Internal
}

func RequestFromProto(p *agentv1.CaptureRequest) (capture.Request, error) {
	if p == nil {
		return capture.Request{}, fmt.Errorf("request is required")
	}
	if err := capture.ValidateMode(capture.Mode(p.Mode)); err != nil {
		return capture.Request{}, err
	}
	r := capture.Request{
		SessionID:            p.SessionId,
		Generation:           p.Generation,
		PodUID:               p.PodUid,
		ContainerID:          p.ContainerId,
		Mode:                 capture.Mode(p.Mode),
		Interface:            p.Interface,
		BPFFilter:            p.BpfFilter,
		SnapLen:              int(p.SnapLen),
		MaxPacketsPerSecond:  p.MaxPacketsPerSecond,
		MaxBytesPerSecond:    p.MaxBytesPerSecond,
		HostNetwork:          p.HostNetwork,
		ConfigurationVersion: p.ConfigurationVersion,
	}
	if f := p.Filter; f != nil {
		r.Filter.Protocols = append([]string(nil), f.Protocols...)
		r.Filter.SourceCIDRs = append([]string(nil), f.SourceCidrs...)
		r.Filter.DestinationCIDRs = append([]string(nil), f.DestinationCidrs...)
		var err error
		r.Filter.SourcePorts, err = portsFromProto(f.SourcePorts)
		if err != nil {
			return capture.Request{}, err
		}
		r.Filter.DestinationPorts, err = portsFromProto(f.DestinationPorts)
		if err != nil {
			return capture.Request{}, err
		}
	}
	return r, capture.ValidateRequest(r)
}

func portsFromProto(values []*agentv1.PortRange) ([]capture.PortRange, error) {
	result := make([]capture.PortRange, len(values))
	for i, p := range values {
		if p == nil || p.First == 0 || p.First > 65535 || p.Last > 65535 || p.First > p.Last {
			return nil, fmt.Errorf("invalid port range at index %d", i)
		}
		result[i] = capture.PortRange{First: uint16(p.First), Last: uint16(p.Last)}
	}
	return result, nil
}
