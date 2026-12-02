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
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type HostInfoProvider interface {
	HostInfo(context.Context) (capture.HostInfo, error)
}

const (
	defaultMaxCaptureEventBytes = 3 * 1024 * 1024
	// Controllers issue five-minute start deadlines. The ten-minute future bound
	// tolerates up to five minutes of clock skew in either direction while still
	// expiring delayed starts before the ten-minute replay shield can disappear.
	maxCaptureStartDeadlineFuture = 10 * time.Minute
)

var errCaptureStartDeadlineExpired = errors.New("capture start deadline has expired")

type Service struct {
	agentv1.UnimplementedAgentServer
	Engine capture.Engine
	Host   HostInfoProvider

	coordinator   streamCoordinator
	maxEventBytes int
	flushInterval time.Duration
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

func (s *Service) StopCapture(ctx context.Context, req *agentv1.StopCaptureRequest) (*agentv1.StopCaptureResponse, error) {
	if req == nil || req.SessionId == "" || req.Generation == 0 {
		return nil, status.Error(codes.InvalidArgument, "session and generation are required")
	}
	if err := s.coordinator.stop(ctx, req.SessionId, req.Generation); err != nil {
		if ctx.Err() != nil {
			return nil, status.Error(contextCode(ctx.Err()), ctx.Err().Error())
		}
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	return &agentv1.StopCaptureResponse{}, nil
}

func (s *Service) Capture(req *agentv1.CaptureRequest, stream agentv1.Agent_CaptureServer) error {
	if req == nil {
		return status.Error(codes.InvalidArgument, "request is required")
	}
	if err := validateCaptureStartDeadline(req.StartDeadline, s.coordinator.clock()()); err != nil {
		code := codes.InvalidArgument
		if errors.Is(err, errCaptureStartDeadlineExpired) {
			code = codes.DeadlineExceeded
		}
		return status.Error(code, err.Error())
	}
	converted, err := RequestFromProto(req)
	if err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	coordinatorContext, release, err := s.coordinator.start(stream.Context(), converted.SessionID, converted.Generation)
	if err != nil {
		code := codes.FailedPrecondition
		switch {
		case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			code = contextCode(err)
		case errors.Is(err, errGenerationHistoryFull):
			code = codes.ResourceExhausted
		}
		return status.Error(code, err.Error())
	}
	defer release()
	events := make(chan capture.Event, 256)
	ctx, cancel := context.WithCancel(coordinatorContext)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		defer close(events)
		done <- s.Engine.Run(ctx, converted, events)
	}()
	batch := make([]*agentv1.PacketEvent, 0, 256)
	batchBytes := 0
	maxEventBytes := s.maxEventBytes
	if maxEventBytes <= 0 {
		maxEventBytes = defaultMaxCaptureEventBytes
	}
	var transportDropped uint64
	var latestEngineStats capture.Stats
	haveEngineStats := false
	var lastSentStats capture.Stats
	haveSentStats := false
	flushInterval := s.flushInterval
	if flushInterval <= 0 {
		flushInterval = 10 * time.Millisecond
	}
	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		if err := stream.Send(&agentv1.CaptureEvent{Payload: &agentv1.CaptureEvent_Batch{Batch: &agentv1.PacketBatch{Packets: batch}}}); err != nil {
			return err
		}
		batch = make([]*agentv1.PacketEvent, 0, 256)
		batchBytes = 0
		return nil
	}
	seenInfo := false
	finish := func(sendErr error) error {
		cancel()
		canSend := sendErr == nil && stream.Context().Err() == nil
		discarded := uint64(0)
		if !canSend {
			discarded += uint64(len(batch))
			transportDropped += uint64(len(batch))
			batch = nil
		}
		for event := range events {
			if event.Packet != nil && !canSend {
				discarded++
				transportDropped++
			}
			if event.Stats != nil {
				latestEngineStats = *event.Stats
				haveEngineStats = true
			}
		}
		engineErr := <-done
		if canSend {
			if err := flush(); err != nil {
				sendErr = err
				canSend = false
				discarded += uint64(len(batch))
				transportDropped += uint64(len(batch))
				batch = nil
			}
		}
		terminalStats := latestEngineStats
		terminalStats.QueueDropped += transportDropped
		if canSend && seenInfo && (haveEngineStats || transportDropped > 0) && (!haveSentStats || terminalStats != lastSentStats) {
			if err := stream.Send(&agentv1.CaptureEvent{Payload: &agentv1.CaptureEvent_Stats{Stats: StatsToProto(terminalStats)}}); err != nil {
				sendErr = err
			}
		}
		terminalErr := captureTerminalError(stream.Context(), sendErr, engineErr)
		if sendErr == nil && stream.Context().Err() == nil && coordinatorContext.Err() != nil && cancellationOnly(engineErr) {
			// The coordinator, not an arbitrary engine failure, requested this
			// cancellation. Its canonical status lets the controller distinguish a
			// clean controlled stop from discarded or otherwise unknown delivery.
			terminalErr = status.Error(contextCode(coordinatorContext.Err()), coordinatorContext.Err().Error())
		}
		if discarded > 0 {
			return status.Error(status.Code(terminalErr), fmt.Sprintf("%v; transport delivery unknown (discarded=%d)", terminalErr, discarded))
		}
		return terminalErr
	}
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
				return finish(nil)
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
				convertedPacket := PacketToProto(*event.Packet)
				packetEvent := &agentv1.CaptureEvent{Payload: &agentv1.CaptureEvent_Batch{Batch: &agentv1.PacketBatch{Packets: []*agentv1.PacketEvent{convertedPacket}}}}
				packetBytes := proto.Size(packetEvent)
				if packetBytes > maxEventBytes {
					if err := flush(); err != nil {
						return finish(err)
					}
					transportDropped++
					continue
				}
				if len(batch) > 0 && batchBytes+packetBytes > maxEventBytes {
					if err := flush(); err != nil {
						return finish(err)
					}
				}
				batch = append(batch, convertedPacket)
				batchBytes += packetBytes
				if len(batch) == 256 || batchBytes == maxEventBytes {
					if err := flush(); err != nil {
						return finish(err)
					}
				}
			case event.Stats != nil:
				if err := flush(); err != nil {
					return finish(err)
				}
				latestEngineStats = *event.Stats
				haveEngineStats = true
				combined := latestEngineStats
				combined.QueueDropped += transportDropped
				if err := stream.Send(&agentv1.CaptureEvent{Payload: &agentv1.CaptureEvent_Stats{Stats: StatsToProto(combined)}}); err != nil {
					return finish(err)
				}
				lastSentStats = combined
				haveSentStats = true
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
		if streamErr != nil && cancellationOnly(engineErr) {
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

func validateCaptureStartDeadline(deadline *timestamppb.Timestamp, now time.Time) error {
	if deadline == nil {
		return fmt.Errorf("capture start deadline is required")
	}
	if err := deadline.CheckValid(); err != nil {
		return fmt.Errorf("invalid capture start deadline: %w", err)
	}
	expires := deadline.AsTime()
	if !expires.After(now) {
		return errCaptureStartDeadlineExpired
	}
	if expires.After(now.Add(maxCaptureStartDeadlineFuture)) {
		return fmt.Errorf("capture start deadline exceeds the ten-minute clock-skew bound")
	}
	return nil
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
