package rpc

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	agentv1 "github.com/kubenetworks/kubecap/api/agent/v1"
	"github.com/kubenetworks/kubecap/internal/capture"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestStreamCoordinatorBoundsCompletedHistoryAndRejectsDelayedStaleRPCs(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	coordinator := streamCoordinator{
		historyRetention: time.Minute,
		historyCapacity:  4,
		now:              func() time.Time { return now },
	}
	for index := 0; index < 100; index++ {
		if index > 0 {
			// Session UUIDs are single-use. Advancing beyond the replay-shield
			// window makes older completed IDs eligible for reclamation.
			now = now.Add(2 * time.Minute)
		}
		sessionID := fmt.Sprintf("session-%03d", index)
		_, release, err := coordinator.start(context.Background(), sessionID, 7)
		if err != nil {
			t.Fatalf("start %s: %v", sessionID, err)
		}
		release()
		if got := coordinatorHistoryLength(&coordinator); got > 4 {
			t.Fatalf("history length=%d exceeds capacity after %s", got, sessionID)
		}
	}

	if _, _, err := coordinator.start(context.Background(), "session-099", 6); err == nil {
		t.Fatal("delayed stale generation revived a retained completed Session")
	} else if !errors.Is(err, errStaleGeneration) {
		t.Fatalf("delayed stale error=%v, want errStaleGeneration", err)
	}
	if _, release, err := coordinator.start(context.Background(), "session-099", 8); err != nil {
		t.Fatalf("a newer controller generation must be allowed during retention: %v", err)
	} else {
		release()
	}
}

func TestStreamCoordinatorRefusesUnsafeCapacityEviction(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	coordinator := streamCoordinator{
		historyRetention: time.Hour,
		historyCapacity:  4,
		now:              func() time.Time { return now },
	}
	for index := 0; index < 4; index++ {
		_, release, err := coordinator.start(context.Background(), fmt.Sprintf("session-%d", index), 1)
		if err != nil {
			t.Fatal(err)
		}
		release()
	}
	if _, _, err := coordinator.start(context.Background(), "brand-new", 1); !errors.Is(err, errGenerationHistoryFull) {
		t.Fatalf("new Session at capacity error=%v, want errGenerationHistoryFull", err)
	}
	if got := coordinatorHistoryLength(&coordinator); got != 4 {
		t.Fatalf("history length=%d, want all four unexpired tombstones retained", got)
	}
	if _, _, err := coordinator.start(context.Background(), "session-0", 0); !errors.Is(err, errStaleGeneration) {
		t.Fatalf("capacity pressure allowed delayed stale RPC: %v", err)
	}

	now = now.Add(2 * time.Hour)
	_, release, err := coordinator.start(context.Background(), "brand-new", 1)
	if err != nil {
		t.Fatalf("expired history did not admit a brand-new Session: %v", err)
	}
	release()
	if got := coordinatorHistoryLength(&coordinator); got != 1 {
		t.Fatalf("history length=%d after expiry, want only brand-new Session", got)
	}
}

func TestStreamCoordinatorClockRegressionDoesNotExpireReplayShield(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	coordinator := streamCoordinator{
		historyRetention: time.Minute,
		historyCapacity:  1,
		now:              func() time.Time { return now },
	}
	_, release, err := coordinator.start(context.Background(), "original", 9)
	if err != nil {
		t.Fatal(err)
	}
	release()
	now = now.Add(-time.Hour)
	if _, _, err := coordinator.start(context.Background(), "new", 1); !errors.Is(err, errGenerationHistoryFull) {
		t.Fatalf("clock regression expired replay shield: %v", err)
	}
	if _, _, err := coordinator.start(context.Background(), "original", 8); !errors.Is(err, errStaleGeneration) {
		t.Fatalf("clock regression allowed stale revival: %v", err)
	}
}

func TestStreamCoordinatorStopCancelsAnnouncedSuccessorBeforeActivation(t *testing.T) {
	coordinator := streamCoordinator{}
	firstContext, firstRelease, err := coordinator.start(context.Background(), "session", 1)
	if err != nil {
		t.Fatal(err)
	}

	type startResult struct {
		ctx     context.Context
		release func()
		err     error
	}
	secondResult := make(chan startResult, 1)
	go func() {
		ctx, release, err := coordinator.start(context.Background(), "session", 2)
		secondResult <- startResult{ctx: ctx, release: release, err: err}
	}()
	select {
	case <-firstContext.Done():
	case <-time.After(time.Second):
		t.Fatal("successor was not announced and did not cancel its predecessor")
	}

	stopContext := &stopWaitingContext{Context: context.Background(), waiting: make(chan struct{})}
	stopResult := make(chan error, 1)
	go func() { stopResult <- coordinator.stop(stopContext, "session", 2) }()
	select {
	case <-stopContext.waiting:
	case <-time.After(time.Second):
		t.Fatal("StopCapture did not linearize against the announced successor")
	}
	firstRelease()

	var second startResult
	select {
	case second = <-secondResult:
	case <-time.After(time.Second):
		t.Fatal("announced successor did not finish after StopCapture")
	}
	if second.release != nil {
		second.release()
	}
	if !errors.Is(second.err, context.Canceled) {
		t.Fatalf("stopped successor start error=%v, want context.Canceled; ctx=%v", second.err, second.ctx)
	}
	if err := <-stopResult; err != nil {
		t.Fatalf("StopCapture for announced successor error=%v", err)
	}
	if _, _, err := coordinator.start(context.Background(), "session", 2); !errors.Is(err, errStaleGeneration) {
		t.Fatalf("stopped successor was revived: %v", err)
	}
	_, thirdRelease, err := coordinator.start(context.Background(), "session", 3)
	if err != nil {
		t.Fatalf("newer generation after stopped successor: %v", err)
	}
	thirdRelease()
}

func TestStreamCoordinatorCanceledSuccessorKeepsCleanupAndStaleOrdering(t *testing.T) {
	coordinator := streamCoordinator{}
	firstContext, firstRelease, err := coordinator.start(context.Background(), "session", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer firstRelease()

	secondContext, cancelSecond := context.WithCancel(context.Background())
	secondResult := make(chan error, 1)
	go func() {
		_, _, err := coordinator.start(secondContext, "session", 2)
		secondResult <- err
	}()
	select {
	case <-firstContext.Done():
	case <-time.After(time.Second):
		t.Fatal("successor did not cancel predecessor")
	}
	cancelSecond()
	if err := <-secondResult; !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled successor error=%v", err)
	}
	firstRelease()
	if _, _, err := coordinator.start(context.Background(), "session", 1); !errors.Is(err, errStaleGeneration) {
		t.Fatalf("old generation revived after canceled successor: %v", err)
	}
	if _, _, err := coordinator.start(context.Background(), "session", 2); !errors.Is(err, errStaleGeneration) {
		t.Fatalf("announced canceled generation was illegally restarted: %v", err)
	}
	_, thirdRelease, err := coordinator.start(context.Background(), "session", 3)
	if err != nil {
		t.Fatalf("newer generation after canceled successor: %v", err)
	}
	thirdRelease()
}

type stopWaitingContext struct {
	context.Context
	waiting chan struct{}
	once    sync.Once
}

func (c *stopWaitingContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

type cancelOnSecondErrContext struct {
	context.Context
	calls int
}

func (c *cancelOnSecondErrContext) Err() error {
	c.calls++
	if c.calls == 2 {
		return context.Canceled
	}
	return nil
}

func TestStreamCoordinatorCancellationDoesNotAllocatePermanentEmptyHistory(t *testing.T) {
	coordinator := streamCoordinator{historyCapacity: 1}
	parent := &cancelOnSecondErrContext{Context: context.Background()}
	if _, _, err := coordinator.start(parent, "canceled", 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation race error=%v", err)
	}
	if got := coordinatorHistoryLength(&coordinator); got != 0 {
		t.Fatalf("cancellation left %d permanent empty history entries", got)
	}
	if _, release, err := coordinator.start(context.Background(), "new", 1); err != nil {
		t.Fatalf("cancellation consumed capacity permanently: %v", err)
	} else {
		release()
	}
}

func TestStreamCoordinatorConcurrentCompletionIsBounded(t *testing.T) {
	coordinator := streamCoordinator{historyCapacity: 32, historyRetention: time.Hour}
	var wait sync.WaitGroup
	for index := 0; index < 256; index++ {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			_, release, err := coordinator.start(context.Background(), fmt.Sprintf("session-%d", index), 1)
			if err != nil && !errors.Is(err, errGenerationHistoryFull) {
				t.Errorf("start: %v", err)
				return
			}
			if release != nil {
				release()
			}
		}(index)
	}
	wait.Wait()
	if got := coordinatorHistoryLength(&coordinator); got > 32 {
		t.Fatalf("concurrent history length=%d exceeds capacity", got)
	}
}

func coordinatorHistoryLength(coordinator *streamCoordinator) int {
	coordinator.mu.Lock()
	defer coordinator.mu.Unlock()
	return len(coordinator.sessions)
}

func TestCaptureRejectsDelayedStartAfterTombstoneExpiryWithoutAllocatingHistory(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	runs := 0
	service := Service{Engine: engineFunc(func(_ context.Context, _ capture.Request, out chan<- capture.Event) error {
		runs++
		out <- capture.Event{Info: &capture.Info{Mode: capture.ModeEBPF}}
		return nil
	})}
	service.coordinator.now = func() time.Time { return now }
	request := validProtoRequest()
	request.StartDeadline = timestamppb.New(now.Add(5 * time.Minute))
	stream := &directCaptureStream{ctx: context.Background(), send: func(*agentv1.CaptureEvent) error { return nil }}
	if err := service.Capture(request, stream); err != nil {
		t.Fatalf("fresh Capture: %v", err)
	}

	now = now.Add(defaultGenerationHistoryRetention + time.Minute)
	service.coordinator.mu.Lock()
	service.coordinator.reclaimCompletedLocked(now)
	service.coordinator.mu.Unlock()
	if got := coordinatorHistoryLength(&service.coordinator); got != 0 {
		t.Fatalf("completed history length=%d after expiry, want zero", got)
	}
	if err := service.Capture(request, stream); status.Code(err) != codes.DeadlineExceeded {
		t.Fatalf("delayed Capture error=%v, want DeadlineExceeded", err)
	}
	if runs != 1 {
		t.Fatalf("engine runs=%d after delayed Capture, want only the fresh start", runs)
	}
	if got := coordinatorHistoryLength(&service.coordinator); got != 0 {
		t.Fatalf("expired request allocated %d history entries before rejection", got)
	}

	freshSuccessor := validProtoRequest()
	freshSuccessor.Generation = request.Generation + 1
	freshSuccessor.StartDeadline = timestamppb.New(now.Add(5 * time.Minute))
	if err := service.Capture(freshSuccessor, stream); err != nil {
		t.Fatalf("fresh new-generation Capture after reclamation: %v", err)
	}
	if runs != 2 {
		t.Fatalf("engine runs=%d, want fresh initial and successor starts", runs)
	}
}

func TestCaptureValidatesStartDeadlineBeforeCoordinatorState(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	runs := 0
	service := Service{Engine: engineFunc(func(_ context.Context, _ capture.Request, out chan<- capture.Event) error {
		runs++
		out <- capture.Event{Info: &capture.Info{Mode: capture.ModeEBPF}}
		return nil
	})}
	service.coordinator.now = func() time.Time { return now }
	tests := []struct {
		name     string
		deadline *timestamppb.Timestamp
		code     codes.Code
	}{
		{name: "missing", code: codes.InvalidArgument},
		{name: "invalid", deadline: &timestamppb.Timestamp{Seconds: 253402300800}, code: codes.InvalidArgument},
		{name: "expired", deadline: timestamppb.New(now.Add(-time.Nanosecond)), code: codes.DeadlineExceeded},
		{name: "unreasonably future", deadline: timestamppb.New(now.Add(10*time.Minute + time.Nanosecond)), code: codes.InvalidArgument},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := validProtoRequest()
			request.StartDeadline = test.deadline
			err := service.Capture(request, &directCaptureStream{ctx: context.Background(), send: func(*agentv1.CaptureEvent) error { return nil }})
			if status.Code(err) != test.code {
				t.Fatalf("Capture error=%v, want %s", err, test.code)
			}
			if runs != 0 {
				t.Fatalf("invalid deadline started engine %d times", runs)
			}
			if got := coordinatorHistoryLength(&service.coordinator); got != 0 {
				t.Fatalf("invalid deadline allocated %d history entries", got)
			}
		})
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	request := validProtoRequest()
	request.StartDeadline = timestamppb.New(now.Add(5 * time.Minute))
	if err := service.Capture(request, &directCaptureStream{ctx: canceled, send: func(*agentv1.CaptureEvent) error { return nil }}); status.Code(err) != codes.Canceled {
		t.Fatalf("canceled fresh Capture error=%v, want Canceled", err)
	}
	if got := coordinatorHistoryLength(&service.coordinator); got != 0 {
		t.Fatalf("cancellation allocated %d history entries", got)
	}
}

func TestStopCaptureAfterHistoryExpiryDoesNotAllocateOrRevive(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	service := Service{}
	service.coordinator.now = func() time.Time { return now }
	_, err := service.StopCapture(context.Background(), &agentv1.StopCaptureRequest{SessionId: "expired", Generation: 1})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("StopCapture error=%v, want FailedPrecondition", err)
	}
	if got := coordinatorHistoryLength(&service.coordinator); got != 0 {
		t.Fatalf("StopCapture allocated %d history entries", got)
	}
}

func TestCaptureHistoryCapacityIsResourceExhaustedWithoutEngineStart(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	service := Service{}
	service.coordinator.historyRetention = time.Hour
	service.coordinator.historyCapacity = 1
	service.coordinator.now = func() time.Time { return now }
	runs := 0
	service.Engine = engineFunc(func(_ context.Context, _ capture.Request, out chan<- capture.Event) error {
		runs++
		out <- capture.Event{Info: &capture.Info{Mode: capture.ModeEBPF}}
		return nil
	})
	request := validProtoRequest()
	request.StartDeadline = timestamppb.New(now.Add(5 * time.Minute))
	if err := service.Capture(request, &directCaptureStream{ctx: context.Background(), send: func(*agentv1.CaptureEvent) error { return nil }}); err != nil {
		t.Fatal(err)
	}
	request.SessionId = "33333333-3333-3333-3333-333333333333"
	err := service.Capture(request, &directCaptureStream{ctx: context.Background(), send: func(*agentv1.CaptureEvent) error { return nil }})
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("capacity error=%v, want ResourceExhausted", err)
	}
	if runs != 1 {
		t.Fatalf("engine runs=%d, capacity rejection must precede engine start", runs)
	}
}
