package rpc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	agentv1 "github.com/kubenetworks/kubecap/api/agent/v1"
	"github.com/kubenetworks/kubecap/internal/capture"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestCaptureSerializesSuccessorAfterPredecessorCleanupAcrossModes(t *testing.T) {
	for _, modes := range [][2]capture.Mode{{capture.ModeLibpcap, capture.ModeLibpcap}, {capture.ModeEBPF, capture.ModeLibpcap}} {
		t.Run(string(modes[0])+"-to-"+string(modes[1]), func(t *testing.T) {
			started := make(chan capture.Request, 3)
			cleanupStarted := make(chan uint64, 2)
			releaseCleanup := make(chan uint64, 2)
			service := Service{Engine: engineFunc(func(ctx context.Context, req capture.Request, out chan<- capture.Event) error {
				out <- capture.Event{Info: &capture.Info{Mode: req.Mode}}
				started <- req
				<-ctx.Done()
				cleanupStarted <- req.Generation
				generation := <-releaseCleanup
				if generation != req.Generation {
					t.Errorf("cleanup release generation=%d, want %d", generation, req.Generation)
				}
				return ctx.Err()
			})}
			firstRequest := validProtoRequest()
			firstRequest.Generation = 1
			firstRequest.Mode = string(modes[0])
			firstResult := make(chan error, 1)
			go func() {
				firstResult <- service.Capture(firstRequest, &directCaptureStream{ctx: context.Background(), send: func(*agentv1.CaptureEvent) error { return nil }})
			}()
			if req := <-started; req.Generation != 1 {
				t.Fatalf("first generation=%d", req.Generation)
			}

			secondRequest := validProtoRequest()
			secondRequest.Generation = 2
			secondRequest.Mode = string(modes[1])
			secondContext, cancelSecond := context.WithCancel(context.Background())
			secondResult := make(chan error, 1)
			go func() {
				secondResult <- service.Capture(secondRequest, &directCaptureStream{ctx: secondContext, send: func(*agentv1.CaptureEvent) error { return nil }})
			}()
			select {
			case generation := <-cleanupStarted:
				if generation != 1 {
					t.Fatalf("cleaned generation=%d", generation)
				}
			case <-time.After(time.Second):
				t.Fatal("successor did not cancel predecessor")
			}
			select {
			case req := <-started:
				t.Fatalf("generation %d started before predecessor cleanup completed", req.Generation)
			case <-time.After(50 * time.Millisecond):
			}
			releaseCleanup <- 1
			select {
			case req := <-started:
				if req.Generation != 2 || req.Mode != modes[1] {
					t.Fatalf("successor request=%#v", req)
				}
			case <-time.After(time.Second):
				t.Fatal("successor did not start after cleanup acknowledgment")
			}
			if err := <-firstResult; err == nil {
				t.Fatal("replaced predecessor returned success")
			}

			staleRequest := validProtoRequest()
			staleRequest.Generation = 1
			staleRequest.Mode = string(capture.ModeEBPF)
			err := service.Capture(staleRequest, &directCaptureStream{ctx: context.Background(), send: func(*agentv1.CaptureEvent) error { return nil }})
			if status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("stale generation error=%v, want FailedPrecondition", err)
			}
			cancelSecond()
			select {
			case generation := <-cleanupStarted:
				if generation != 2 {
					t.Fatalf("final cleaned generation=%d", generation)
				}
			case <-time.After(time.Second):
				t.Fatal("second generation did not stop")
			}
			releaseCleanup <- 2
			if err := <-secondResult; status.Code(err) != codes.Canceled {
				t.Fatalf("second cancellation error=%v", err)
			}
		})
	}
}

func TestCaptureRejectsEqualAndDelayedGenerationsWithoutStartingEngine(t *testing.T) {
	var mu sync.Mutex
	var generations []uint64
	service := Service{Engine: engineFunc(func(_ context.Context, req capture.Request, out chan<- capture.Event) error {
		mu.Lock()
		generations = append(generations, req.Generation)
		mu.Unlock()
		out <- capture.Event{Info: &capture.Info{Mode: capture.ModeEBPF}}
		return nil
	})}
	for index, generation := range []uint64{7, 7, 6} {
		req := validProtoRequest()
		req.Generation = generation
		err := service.Capture(req, &directCaptureStream{ctx: context.Background(), send: func(*agentv1.CaptureEvent) error { return nil }})
		if index > 0 && status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("generation %d error=%v", generation, err)
		}
		if index == 0 && err != nil {
			t.Fatalf("first generation error=%v", err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(generations) != 1 || generations[0] != 7 {
		t.Fatalf("engine generations=%v, want only 7", generations)
	}
}

func TestCaptureBatchExactSerializedBoundaryAndSingleOversize(t *testing.T) {
	base := validProtoRequest()
	packet := capture.Packet{SessionID: base.SessionId, Generation: base.Generation, Sequence: 1, Data: []byte{1, 2, 3}}
	single := &agentv1.CaptureEvent{Payload: &agentv1.CaptureEvent_Batch{Batch: &agentv1.PacketBatch{Packets: []*agentv1.PacketEvent{PacketToProto(packet)}}}}
	limit := proto.Size(single)
	var sent []*agentv1.CaptureEvent
	service := Service{maxEventBytes: limit, Engine: engineFunc(func(_ context.Context, req capture.Request, out chan<- capture.Event) error {
		out <- capture.Event{Info: &capture.Info{Mode: capture.ModeEBPF}}
		out <- capture.Event{Packet: &packet}
		second := packet
		second.Sequence = 2
		out <- capture.Event{Packet: &second}
		return nil
	})}
	stream := &directCaptureStream{ctx: context.Background(), send: func(event *agentv1.CaptureEvent) error {
		sent = append(sent, event)
		return nil
	}}
	if err := service.Capture(base, stream); err != nil {
		t.Fatal(err)
	}
	var batches int
	for _, event := range sent {
		if event.GetBatch() == nil {
			continue
		}
		batches++
		if len(event.GetBatch().Packets) != 1 || proto.Size(event) != limit {
			t.Fatalf("exact-boundary batch packets=%d bytes=%d limit=%d", len(event.GetBatch().Packets), proto.Size(event), limit)
		}
	}
	if batches != 2 {
		t.Fatalf("batches=%d, want two single-packet exact-boundary batches", batches)
	}

	sent = nil
	service.Engine = engineFunc(func(_ context.Context, _ capture.Request, out chan<- capture.Event) error {
		out <- capture.Event{Info: &capture.Info{Mode: capture.ModeEBPF}}
		out <- capture.Event{Packet: &packet}
		return nil
	})
	service.maxEventBytes = limit - 1
	base.Generation++
	if err := service.Capture(base, stream); err != nil {
		t.Fatalf("single oversize packet returned an inevitable transport error: %v", err)
	}
	var terminalStats *agentv1.Stats
	for _, event := range sent {
		if event.GetStats() != nil {
			terminalStats = event.GetStats()
		}
	}
	if terminalStats == nil || terminalStats.QueueDropped != 1 {
		t.Fatalf("single oversize packet Stats=%v, want one explicit queue drop", terminalStats)
	}
}

func TestCanceledCaptureAccountsUndeliveredTransportPackets(t *testing.T) {
	queued := make(chan struct{})
	service := Service{flushInterval: time.Hour, Engine: engineFunc(func(ctx context.Context, req capture.Request, out chan<- capture.Event) error {
		out <- capture.Event{Info: &capture.Info{Mode: capture.ModeEBPF}}
		for sequence := uint64(1); sequence <= 2; sequence++ {
			out <- capture.Event{Packet: &capture.Packet{SessionID: req.SessionID, Generation: req.Generation, Sequence: sequence}}
		}
		close(queued)
		<-ctx.Done()
		return ctx.Err()
	})}
	streamContext, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		result <- service.Capture(validProtoRequest(), &directCaptureStream{ctx: streamContext, send: func(*agentv1.CaptureEvent) error { return nil }})
	}()
	<-queued
	cancel()
	err := <-result
	if !strings.Contains(err.Error(), "transport delivery unknown") || !strings.Contains(err.Error(), "discarded=2") {
		t.Fatalf("canceled transport error=%v, want explicit unknown delivery for two discarded packets", err)
	}
}

func TestStopCaptureAcknowledgesEngineCleanup(t *testing.T) {
	started := make(chan struct{})
	cleanupStarted := make(chan struct{})
	releaseCleanup := make(chan struct{})
	service := Service{Engine: engineFunc(func(ctx context.Context, _ capture.Request, out chan<- capture.Event) error {
		out <- capture.Event{Info: &capture.Info{Mode: capture.ModeLibpcap}}
		close(started)
		<-ctx.Done()
		close(cleanupStarted)
		<-releaseCleanup
		return ctx.Err()
	})}
	request := validProtoRequest()
	captureResult := make(chan error, 1)
	go func() {
		captureResult <- service.Capture(request, &directCaptureStream{ctx: context.Background(), send: func(*agentv1.CaptureEvent) error { return nil }})
	}()
	<-started
	stopResult := make(chan error, 1)
	go func() {
		_, err := service.StopCapture(context.Background(), &agentv1.StopCaptureRequest{SessionId: request.SessionId, Generation: request.Generation})
		stopResult <- err
	}()
	select {
	case <-cleanupStarted:
	case <-time.After(time.Second):
		t.Fatal("StopCapture did not cancel engine")
	}
	select {
	case err := <-stopResult:
		t.Fatalf("StopCapture returned before cleanup acknowledgment: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(releaseCleanup)
	if err := <-stopResult; err != nil {
		t.Fatalf("StopCapture error=%v", err)
	}
	if err := <-captureResult; err == nil {
		t.Fatal("stopped capture returned success")
	}
}

func TestStopCaptureMarksCancellationOnlyEngineExitAsExpectedCancellation(t *testing.T) {
	started := make(chan struct{})
	service := Service{Engine: engineFunc(func(ctx context.Context, _ capture.Request, out chan<- capture.Event) error {
		out <- capture.Event{Info: &capture.Info{Mode: capture.ModeEBPF}}
		close(started)
		<-ctx.Done()
		return fmt.Errorf("engine cleanup: %w", ctx.Err())
	})}
	request := validProtoRequest()
	result := make(chan error, 1)
	go func() {
		result <- service.Capture(request, &directCaptureStream{ctx: context.Background(), send: func(*agentv1.CaptureEvent) error { return nil }})
	}()
	<-started
	if _, err := service.StopCapture(context.Background(), &agentv1.StopCaptureRequest{SessionId: request.SessionId, Generation: request.Generation}); err != nil {
		t.Fatalf("StopCapture error=%v", err)
	}
	if err := <-result; status.Code(err) != codes.Canceled {
		t.Fatalf("controlled Capture terminal error=%v, want Canceled without discarded delivery", err)
	}
}

func TestCaptureLargeSnapshotsUseDefaultGRPCReceiveLimit(t *testing.T) {
	const packetCount = 100
	client, cleanup := newBufconnClient(t, &Service{Engine: engineFunc(func(_ context.Context, req capture.Request, out chan<- capture.Event) error {
		out <- capture.Event{Info: &capture.Info{Mode: capture.ModeLibpcap, LinkType: 1}}
		for sequence := uint64(1); sequence <= packetCount; sequence++ {
			out <- capture.Event{Packet: &capture.Packet{SessionID: req.SessionID, Generation: req.Generation, Sequence: sequence, Data: make([]byte, 65535)}}
		}
		return nil
	})})
	defer cleanup()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream, err := client.Capture(ctx, validProtoRequest())
	if err != nil {
		t.Fatal(err)
	}
	if event, err := stream.Recv(); err != nil || event.GetInfo() == nil {
		t.Fatalf("Info event=%v err=%v", event, err)
	}
	received := 0
	for {
		event, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("large snapshot stream failed with default receive limit: %v", err)
		}
		if event.GetBatch() == nil || proto.Size(event) >= 4*1024*1024 {
			t.Fatalf("unsafe batch bytes=%d event=%v", proto.Size(event), event)
		}
		received += len(event.GetBatch().Packets)
	}
	if received != packetCount {
		t.Fatalf("received=%d, want %d", received, packetCount)
	}
}
