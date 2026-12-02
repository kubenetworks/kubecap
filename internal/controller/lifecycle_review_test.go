package controller

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	kubecapv1 "github.com/kubenetworks/kubecap/api/kubecap/v1alpha1"
	"github.com/kubenetworks/kubecap/internal/capture"
	"github.com/kubenetworks/kubecap/internal/ingest"
	"github.com/kubenetworks/kubecap/internal/traffic"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	"k8s.io/apimachinery/pkg/types"
	k8stesting "k8s.io/client-go/testing"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func TestPolicyReconcilerRemovesLegacySelectedPolicyOwner(t *testing.T) {
	policy := testPolicy("web", "web")
	deployment, replicaSet, pod := testDeploymentPod("web", "pod-uid")
	c, scheme := newControllerClient(t, policy, deployment, replicaSet, pod)
	reconciler := &PolicyReconciler{Client: c, Scheme: scheme}
	request := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNamespace, Name: policy.Name}}
	if _, err := reconciler.Reconcile(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	sessions := &kubecapv1.CaptureSessionList{}
	if err := c.List(context.Background(), sessions, client.InNamespace(testNamespace)); err != nil {
		t.Fatal(err)
	}
	session := &sessions.Items[0]
	controlled := true
	session.OwnerReferences = []metav1.OwnerReference{{APIVersion: kubecapv1.SchemeGroupVersion.String(), Kind: "CapturePolicy", Name: policy.Name, UID: policy.UID, Controller: &controlled}}
	if err := c.Update(context.Background(), session); err != nil {
		t.Fatal(err)
	}
	if _, err := reconciler.Reconcile(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	updated := &kubecapv1.CaptureSession{}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(session), updated); err != nil {
		t.Fatal(err)
	}
	if len(updated.OwnerReferences) != 0 {
		t.Fatalf("legacy selected-policy owner survives: %#v", updated.OwnerReferences)
	}
}

func TestPolicyReconcilerWaitsForUnscheduledPod(t *testing.T) {
	policy := testPolicy("web", "web")
	deployment, replicaSet, pod := testDeploymentPod("web", "pod-uid")
	pod.Spec.NodeName = ""
	c, scheme := newControllerClient(t, policy, deployment, replicaSet, pod)
	reconciler := &PolicyReconciler{Client: c, Scheme: scheme}
	request := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNamespace, Name: policy.Name}}
	if _, err := reconciler.Reconcile(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	assertSessionCount(t, c, 0)

	pod.Spec.NodeName = "node-a"
	if err := c.Update(context.Background(), pod); err != nil {
		t.Fatal(err)
	}
	if _, err := reconciler.Reconcile(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	assertSessionCount(t, c, 1)
	sessions := &kubecapv1.CaptureSessionList{}
	if err := c.List(context.Background(), sessions, client.InNamespace(testNamespace)); err != nil {
		t.Fatal(err)
	}
	if sessions.Items[0].Spec.NodeName != "node-a" {
		t.Fatalf("scheduled Session node=%q", sessions.Items[0].Spec.NodeName)
	}
}

func TestNoRunningContainerRetriesAndStartsWhenReady(t *testing.T) {
	policy, pod, session := testSessionResources()
	pod.Status.ContainerStatuses[0].State = corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{}}
	agentPod := testAgentPod("agent-a", "node-a", true)
	c, _ := newControllerClient(t, policy, pod, session, agentPod)
	agent := &fakeAgentClient{handler: func(ctx context.Context, _ string, _ capture.Request, _ int) (AgentStream, error) {
		return blockingAgentStream(ctx, capture.Info{Mode: capture.ModeEBPF}), nil
	}}
	reconciler, cancel := newTestSessionReconciler(t, c, agent, nil)
	defer cancel()
	result, err := reconciler.Reconcile(context.Background(), sessionRequest(session))
	if err != nil {
		t.Fatal(err)
	}
	if result.RequeueAfter == 0 || readSession(t, c, session).Status.Phase != phasePending || agent.requestCount() != 0 {
		t.Fatalf("not-running result=%v status=%#v calls=%d", result, readSession(t, c, session).Status, agent.requestCount())
	}
	pod.Status.ContainerStatuses[0].State = corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}
	if err := c.Status().Update(context.Background(), pod); err != nil {
		t.Fatal(err)
	}
	if _, err := reconciler.Reconcile(context.Background(), sessionRequest(session)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return agent.requestCount() == 1 })
}

func TestPolicyDeletionIsPendingAndSameHashHandoffRecovers(t *testing.T) {
	policy, pod, session := testSessionResources()
	agentPod := testAgentPod("agent-a", "node-a", true)
	c, _ := newControllerClient(t, policy, pod, session, agentPod)
	agent := &fakeAgentClient{handler: func(ctx context.Context, _ string, request capture.Request, _ int) (AgentStream, error) {
		if request.Generation != 1 {
			t.Errorf("same-hash recovery generation=%d", request.Generation)
		}
		return blockingAgentStream(ctx, capture.Info{Mode: capture.ModeEBPF}), nil
	}}
	reconciler, cancel := newTestSessionReconciler(t, c, agent, nil)
	defer cancel()
	if err := c.Delete(context.Background(), policy); err != nil {
		t.Fatal(err)
	}
	result, err := reconciler.Reconcile(context.Background(), sessionRequest(session))
	if err != nil {
		t.Fatal(err)
	}
	got := readSession(t, c, session)
	if result.RequeueAfter == 0 || got.Status.Phase != phasePending {
		t.Fatalf("missing policy result=%v phase=%q, want retrying Pending", result, got.Status.Phase)
	}
	replacement := policy.DeepCopy()
	replacement.ResourceVersion = ""
	replacement.UID = ""
	if err := c.Create(context.Background(), replacement); err != nil {
		t.Fatal(err)
	}
	if _, err := reconciler.Reconcile(context.Background(), sessionRequest(session)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return agent.requestCount() == 1 })
}

func TestLoadCaptureObjectsDistinguishesMissingPolicyAndPod(t *testing.T) {
	policy, _, session := testSessionResources()
	c, _ := newControllerClient(t, session)
	reconciler := &SessionReconciler{Client: c}
	_, _, _, err := reconciler.loadCaptureObjects(context.Background(), sessionRequest(session).NamespacedName)
	if !errors.Is(err, errCapturePolicyNotFound) || errors.Is(err, errTargetPodNotFound) {
		t.Fatalf("missing policy error=%v", err)
	}
	if err := c.Create(context.Background(), policy); err != nil {
		t.Fatal(err)
	}
	_, _, _, err = reconciler.loadCaptureObjects(context.Background(), sessionRequest(session).NamespacedName)
	if !errors.Is(err, errTargetPodNotFound) || errors.Is(err, errCapturePolicyNotFound) {
		t.Fatalf("missing Pod error=%v", err)
	}
}

func TestConfigRolloverPreservesCumulativeCounters(t *testing.T) {
	policy, pod, session := testSessionResources()
	agentPod := testAgentPod("agent-a", "node-a", true)
	c, _ := newControllerClient(t, policy, pod, session, agentPod)
	writer := &lifecycleWriter{written: make(chan struct{}, 4)}
	agent := &fakeAgentClient{handler: func(ctx context.Context, _ string, request capture.Request, _ int) (AgentStream, error) {
		return lifecycleStreamWithPacket(ctx, request.Generation), nil
	}}
	reconciler := newLifecycleSessionReconciler(t, c, agent, writer)
	if _, err := reconciler.Reconcile(context.Background(), sessionRequest(session)); err != nil {
		t.Fatal(err)
	}
	waitWriter(t, writer)
	if _, err := reconciler.Reconcile(context.Background(), sessionRequest(session)); err != nil {
		t.Fatal(err)
	}
	if got := readSession(t, c, session); got.Status.Received != 1 || got.Status.Written != 1 || got.Status.Dropped != 0 {
		t.Fatalf("first generation counters=%d/%d/%d", got.Status.Received, got.Status.Written, got.Status.Dropped)
	}
	updated := &kubecapv1.CapturePolicy{}
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: policy.Name}, updated); err != nil {
		t.Fatal(err)
	}
	updated.Spec.BPFFilter = "tcp"
	if err := c.Update(context.Background(), updated); err != nil {
		t.Fatal(err)
	}
	if _, err := reconciler.Reconcile(context.Background(), sessionRequest(session)); err != nil {
		t.Fatal(err)
	}
	waitWriter(t, writer)
	waitFor(t, func() bool { return readSession(t, c, session).Status.Generation == 2 })
	if _, err := reconciler.Reconcile(context.Background(), sessionRequest(session)); err != nil {
		t.Fatal(err)
	}
	got := readSession(t, c, session)
	if got.Status.Received != 2 || got.Status.Written != 2 || got.Status.Dropped != 0 {
		t.Fatalf("cumulative counters after rollover=%d/%d/%d, want 2/2/0", got.Status.Received, got.Status.Written, got.Status.Dropped)
	}
}

func TestGenerationPersistenceRetriesWithoutAgentOrExtraIncrement(t *testing.T) {
	for _, test := range []struct {
		name       string
		failStatus bool
	}{
		{name: "metadata write"},
		{name: "status write", failStatus: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			policy, pod, session := testSessionResources()
			agentPod := testAgentPod("agent-a", "node-a", true)
			var failed atomic.Bool
			injected := errors.New("injected generation persistence failure")
			funcs := interceptor.Funcs{}
			if test.failStatus {
				funcs.SubResourceUpdate = func(ctx context.Context, c client.Client, name string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
					if _, ok := obj.(*kubecapv1.CaptureSession); ok && name == "status" && failed.CompareAndSwap(false, true) {
						return injected
					}
					return c.Status().Update(ctx, obj, opts...)
				}
			} else {
				funcs.Update = func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
					if _, ok := obj.(*kubecapv1.CaptureSession); ok && failed.CompareAndSwap(false, true) {
						return injected
					}
					return c.Update(ctx, obj, opts...)
				}
			}
			c := newLifecycleControllerClient(t, funcs, policy, pod, session, agentPod)
			agent := &fakeAgentClient{handler: func(ctx context.Context, _ string, request capture.Request, _ int) (AgentStream, error) {
				if request.Generation != 1 {
					t.Errorf("Agent generation=%d, want exactly one initial increment", request.Generation)
				}
				return blockingAgentStream(ctx, capture.Info{Mode: capture.ModeEBPF}), nil
			}}
			reconciler, cancel := newTestSessionReconciler(t, c, agent, nil)
			defer cancel()
			if _, err := reconciler.Reconcile(context.Background(), sessionRequest(session)); !errors.Is(err, injected) {
				t.Fatalf("first Reconcile error=%v, want injected failure", err)
			}
			if agent.requestCount() != 0 {
				t.Fatal("Agent called before generation metadata and status both persisted")
			}
			persisted := readSession(t, c, session)
			if persisted.Status.Generation != 0 {
				t.Fatalf("failed status write persisted generation %d", persisted.Status.Generation)
			}
			if test.failStatus && persisted.Annotations[configHashAnnotation] == "" {
				t.Fatal("test did not inject between successful metadata and failed status writes")
			}
			if _, err := reconciler.Reconcile(context.Background(), sessionRequest(session)); err != nil {
				t.Fatal(err)
			}
			waitFor(t, func() bool { return agent.requestCount() == 1 })
			if got := readSession(t, c, session); got.Status.Generation != 1 {
				t.Fatalf("recovered generation=%d, want 1", got.Status.Generation)
			}
			if _, err := reconciler.Reconcile(context.Background(), sessionRequest(session)); err != nil {
				t.Fatal(err)
			}
			if got := readSession(t, c, session); got.Status.Generation != 1 || agent.requestCount() != 1 {
				t.Fatalf("stable reconciliation changed generation/calls: %d/%d", got.Status.Generation, agent.requestCount())
			}
		})
	}
}

func TestRolloverCountersSurviveGenerationAndStartingStatusFailures(t *testing.T) {
	for _, failurePoint := range []string{"generation status", "CaptureStarting"} {
		t.Run(failurePoint, func(t *testing.T) {
			policy, pod, session := testSessionResources()
			agentPod := testAgentPod("agent-a", "node-a", true)
			writer := &lifecycleWriter{written: make(chan struct{}, 1)}
			var armed, failed atomic.Bool
			injected := errors.New("injected rollover status failure")
			funcs := interceptor.Funcs{SubResourceUpdate: func(ctx context.Context, c client.Client, name string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
				session := obj.(*kubecapv1.CaptureSession)
				atFailurePoint := name == "status"
				if failurePoint == "CaptureStarting" {
					condition := meta.FindStatusCondition(session.Status.Conditions, conditionReady)
					atFailurePoint = atFailurePoint && condition != nil && condition.Reason == "CaptureStarting"
				}
				if atFailurePoint && armed.Load() && failed.CompareAndSwap(false, true) {
					return injected
				}
				return c.Status().Update(ctx, obj, opts...)
			}}
			c := newLifecycleControllerClient(t, funcs, policy, pod, session, agentPod)
			agent := &fakeAgentClient{handler: func(ctx context.Context, _ string, request capture.Request, call int) (AgentStream, error) {
				switch call {
				case 1:
					return lifecycleStreamWithPacket(ctx, request.Generation), nil
				case 2:
					return blockingAgentStream(ctx, capture.Info{Mode: capture.ModeEBPF}), nil
				default:
					return AgentStream{}, errors.New("unexpected extra Agent call")
				}
			}}
			reconciler := newLifecycleSessionReconciler(t, c, agent, writer)
			if _, err := reconciler.Reconcile(context.Background(), sessionRequest(session)); err != nil {
				t.Fatal(err)
			}
			waitWriter(t, writer)
			updated := &kubecapv1.CapturePolicy{}
			if err := c.Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: policy.Name}, updated); err != nil {
				t.Fatal(err)
			}
			updated.Spec.BPFFilter = "tcp"
			if err := c.Update(context.Background(), updated); err != nil {
				t.Fatal(err)
			}
			armed.Store(true)
			if _, err := reconciler.Reconcile(context.Background(), sessionRequest(session)); !errors.Is(err, injected) {
				t.Fatalf("rollover error=%v, want injected %s failure", err, failurePoint)
			}
			if calls := agent.requestCount(); calls != 1 {
				t.Fatalf("Agent calls after failed rollover=%d", calls)
			}
			persisted := readSession(t, c, session)
			wantGeneration := uint64(2)
			if failurePoint == "generation status" {
				wantGeneration = 1
			}
			if persisted.Status.Generation != wantGeneration {
				t.Fatalf("persisted generation after %s failure=%d, want %d", failurePoint, persisted.Status.Generation, wantGeneration)
			}
			if failurePoint == "CaptureStarting" && (persisted.Status.Received != 1 || persisted.Status.Written != 1) {
				t.Fatalf("successful generation write omitted inherited counters: %#v", persisted.Status)
			}
			if _, err := reconciler.Reconcile(context.Background(), sessionRequest(session)); err != nil {
				t.Fatal(err)
			}
			waitFor(t, func() bool { return agent.requestCount() == 2 })
			got := readSession(t, c, session)
			if got.Status.Generation != 2 || got.Status.Received != 1 || got.Status.Written != 1 || got.Status.Dropped != 0 {
				t.Fatalf("recovered rollover status=%#v, want generation 2 counters 1/1/0", got.Status)
			}
		})
	}
}

func TestControllerPassesStoreRawFalseToIngester(t *testing.T) {
	policy, pod, session := testSessionResources()
	disabled := false
	policy.Spec.StoreRaw = &disabled
	agentPod := testAgentPod("agent-a", "node-a", true)
	c, _ := newControllerClient(t, policy, pod, session, agentPod)
	writer := &lifecycleWriter{written: make(chan struct{}, 1)}
	agent := &fakeAgentClient{handler: func(ctx context.Context, _ string, request capture.Request, _ int) (AgentStream, error) {
		return lifecycleStreamWithPacket(ctx, request.Generation), nil
	}}
	reconciler := newLifecycleSessionReconciler(t, c, agent, writer)
	if _, err := reconciler.Reconcile(context.Background(), sessionRequest(session)); err != nil {
		t.Fatal(err)
	}
	waitWriter(t, writer)
	decoded, raw, _ := writer.counts()
	if decoded != 1 || raw != 0 {
		t.Fatalf("storeRaw=false wrote decoded/raw=%d/%d, want 1/0", decoded, raw)
	}
}

func TestIncompatibleAgentIsVisibleSessionCondition(t *testing.T) {
	policy, pod, session := testSessionResources()
	c, _ := newControllerClient(t, policy, pod, session, testAgentPod("agent-a", "node-a", true))
	agent := &fakeAgentClient{handler: func(context.Context, string, capture.Request, int) (AgentStream, error) {
		return AgentStream{}, &AgentCompatibilityError{ServerVersion: "v1.0.0", AgentVersion: "v2.0.0"}
	}}
	reconciler := newLifecycleSessionReconciler(t, c, agent, &lifecycleWriter{written: make(chan struct{}, 1)})
	if _, err := reconciler.Reconcile(context.Background(), sessionRequest(session)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		got := readSession(t, c, session)
		condition := meta.FindStatusCondition(got.Status.Conditions, conditionReady)
		return got.Status.Phase == phaseDegraded && condition != nil && condition.Reason == "AgentIncompatible" && strings.Contains(condition.Message, "incompatible")
	})
}

func TestIngestionQueueLossMarksSessionDegraded(t *testing.T) {
	policy, pod, session := testSessionResources()
	c, _ := newControllerClient(t, policy, pod, session, testAgentPod("agent-a", "node-a", true))
	agent := &fakeAgentClient{handler: func(ctx context.Context, _ string, _ capture.Request, _ int) (AgentStream, error) {
		return blockingAgentStream(ctx, capture.Info{Mode: capture.ModeEBPF}), nil
	}}
	ctx, cancel := context.WithCancel(context.Background())
	reconciler := &SessionReconciler{Client: c, Agent: agent, Ingester: queueLossIngester{}, Context: ctx}
	defer func() {
		cancel()
		reconciler.stopAll()
	}()
	if _, err := reconciler.Reconcile(context.Background(), sessionRequest(session)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		got := readSession(t, c, session)
		condition := meta.FindStatusCondition(got.Status.Conditions, conditionReady)
		return got.Status.Phase == phaseDegraded && condition != nil && condition.Reason == "IngestionQueueFull"
	})
}

type queueLossIngester struct{}

func (queueLossIngester) RunSessionWithOptions(ctx context.Context, _ traffic.SessionMetadata, _ <-chan capture.Packet, options ingest.Options) error {
	options.OnQueueDrop()
	<-ctx.Done()
	return ctx.Err()
}

func TestUncontrolledStreamLossRemainsUnknownAfterReconnect(t *testing.T) {
	policy, pod, session := testSessionResources()
	c, _ := newControllerClient(t, policy, pod, session, testAgentPod("agent-a", "node-a", true))
	var calls atomic.Int32
	agent := &fakeAgentClient{handler: func(ctx context.Context, _ string, _ capture.Request, _ int) (AgentStream, error) {
		if calls.Add(1) > 1 {
			return blockingAgentStream(ctx, capture.Info{Mode: capture.ModeEBPF}), nil
		}
		packets := make(chan capture.Packet)
		stats := make(chan capture.Stats)
		errs := make(chan error, 1)
		close(packets)
		close(stats)
		errs <- errors.New("connection reset with unknown buffered delivery")
		close(errs)
		return AgentStream{Info: capture.Info{Mode: capture.ModeEBPF}, Packets: packets, Stats: stats, Err: errs}, nil
	}}
	ctx, cancel := context.WithCancel(context.Background())
	reconciler := &SessionReconciler{
		Client: c, Agent: agent, Ingester: sessionIngesterFunc(func(ctx context.Context, _ traffic.SessionMetadata, input <-chan capture.Packet, _ ingest.Options) error {
			for range input {
			}
			return nil
		}), Context: ctx, ReconnectMin: time.Millisecond, ReconnectMax: time.Millisecond,
	}
	defer func() {
		cancel()
		reconciler.stopAll()
	}()
	if _, err := reconciler.Reconcile(context.Background(), sessionRequest(session)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		got := readSession(t, c, session)
		return calls.Load() >= 2 && got.Status.Phase == phaseRunning && got.Status.TransportLossUnknown
	})
}

type sessionIngesterFunc func(context.Context, traffic.SessionMetadata, <-chan capture.Packet, ingest.Options) error

func (f sessionIngesterFunc) RunSessionWithOptions(ctx context.Context, metadata traffic.SessionMetadata, input <-chan capture.Packet, options ingest.Options) error {
	return f(ctx, metadata, input, options)
}

func TestManagerCancellationStillRequestsRemoteDrainBeforeStreamCancellation(t *testing.T) {
	policy, pod, session := testSessionResources()
	c, _ := newControllerClient(t, policy, pod, session, testAgentPod("agent-a", "node-a", true))
	stopCalled := make(chan struct{})
	agent := &fakeAgentClient{handler: func(ctx context.Context, _ string, _ capture.Request, _ int) (AgentStream, error) {
		stream := blockingAgentStream(ctx, capture.Info{Mode: capture.ModeEBPF})
		stream.Stop = func(context.Context) error {
			if ctx.Err() != nil {
				t.Error("manager cancellation canceled Agent RPC before controlled drain")
			}
			close(stopCalled)
			return nil
		}
		return stream, nil
	}}
	root, cancelRoot := context.WithCancel(context.Background())
	reconciler := &SessionReconciler{
		Client: c, Agent: agent, Context: root,
		Ingester: sessionIngesterFunc(func(ctx context.Context, _ traffic.SessionMetadata, input <-chan capture.Packet, _ ingest.Options) error {
			for range input {
			}
			return nil
		}),
	}
	if _, err := reconciler.Reconcile(context.Background(), sessionRequest(session)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return agent.requestCount() == 1 })
	cancelRoot()
	reconciler.stopAll()
	select {
	case <-stopCalled:
	default:
		t.Fatal("manager cancellation did not request Agent drain")
	}
}

func TestControlledRunStopRequestsRemoteDrainBeforeCancellation(t *testing.T) {
	runContext, cancel := context.WithCancel(context.Background())
	run := &captureRun{ctx: runContext, cancel: cancel, done: make(chan struct{})}
	run.stop = func(context.Context) error {
		if run.ctx.Err() != nil {
			t.Error("capture RPC was canceled before Agent drain acknowledgment")
		}
		return nil
	}
	close(run.done)
	(&SessionReconciler{}).stopRun(run)
	if run.ctx.Err() == nil {
		t.Fatal("run context was not canceled after Agent acknowledgment")
	}
}

func TestControlledRunStopWaitsForAgentAcknowledgment(t *testing.T) {
	runContext, cancel := context.WithCancel(context.Background())
	run := &captureRun{ctx: runContext, cancel: cancel, done: make(chan struct{}), stop: func(context.Context) error {
		return nil
	}}
	go func() {
		<-runContext.Done()
		close(run.done)
	}()
	ackStarted := make(chan struct{})
	releaseAck := make(chan struct{})
	run.stop = func(context.Context) error {
		close(ackStarted)
		<-releaseAck
		return nil
	}
	reconciler := &SessionReconciler{}
	stopped := make(chan struct{})
	go func() {
		reconciler.stopRun(run)
		close(stopped)
	}()
	select {
	case <-ackStarted:
	case <-time.After(time.Second):
		t.Fatal("controlled stop did not request Agent acknowledgment")
	}
	select {
	case <-stopped:
		t.Fatal("controlled stop returned before Agent acknowledgment")
	case <-time.After(50 * time.Millisecond):
	}
	close(releaseAck)
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("controlled stop did not finish after Agent acknowledgment")
	}
}

type lifecycleWriter struct {
	mu                     sync.Mutex
	decoded, raw, messages int
	written                chan struct{}
}

func (w *lifecycleWriter) WriteBatch(_ context.Context, packets []traffic.PacketRecord, raw []traffic.RawPacket, messages []traffic.ProtocolMessage) error {
	w.mu.Lock()
	w.decoded += len(packets)
	w.raw += len(raw)
	w.messages += len(messages)
	w.mu.Unlock()
	select {
	case w.written <- struct{}{}:
	default:
	}
	return nil
}

func (w *lifecycleWriter) counts() (int, int, int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.decoded, w.raw, w.messages
}

func waitWriter(t *testing.T, writer *lifecycleWriter) {
	t.Helper()
	select {
	case <-writer.written:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for ingestion write")
	}
}

func lifecycleStreamWithPacket(ctx context.Context, generation uint64) AgentStream {
	packets := make(chan capture.Packet, 1)
	stats := make(chan capture.Stats)
	errs := make(chan error)
	packets <- capture.Packet{SessionID: "session-id", Generation: generation, Sequence: 1}
	go func() {
		<-ctx.Done()
		close(packets)
		close(stats)
		close(errs)
	}()
	return AgentStream{Info: capture.Info{Mode: capture.ModeEBPF}, Packets: packets, Stats: stats, Err: errs}
}

func newLifecycleSessionReconciler(t *testing.T, c client.Client, agent AgentClient, writer *lifecycleWriter) *SessionReconciler {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	reconciler := &SessionReconciler{
		Client: c, Agent: agent, Context: ctx,
		Ingester:     ingest.NewIngester(writer, nil, ingest.Config{QueueSize: 8, BatchSize: 1, BatchInterval: time.Hour}),
		ReconnectMin: time.Millisecond, ReconnectMax: 2 * time.Millisecond,
	}
	t.Cleanup(func() {
		cancel()
		reconciler.stopAll()
	})
	return reconciler
}

func newLifecycleControllerClient(t *testing.T, funcs interceptor.Funcs, objects ...client.Object) client.Client {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, appsv1.AddToScheme, kubecapv1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	tracker := k8stesting.NewObjectTracker(scheme, serializer.NewCodecFactory(scheme).UniversalDecoder())
	return fake.NewClientBuilder().WithScheme(scheme).WithObjectTracker(tracker).WithObjects(objects...).
		WithStatusSubresource(&kubecapv1.CapturePolicy{}, &kubecapv1.CaptureSession{}).
		WithInterceptorFuncs(funcs).Build()
}

func assertSessionCount(t *testing.T, c client.Client, want int) {
	t.Helper()
	sessions := &kubecapv1.CaptureSessionList{}
	if err := c.List(context.Background(), sessions, client.InNamespace(testNamespace)); err != nil {
		t.Fatal(err)
	}
	if len(sessions.Items) != want {
		t.Fatalf("Session count=%d, want %d", len(sessions.Items), want)
	}
}
