package controller

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/kubenetworks/kubecap/api/agent/v1"
	kubecapv1 "github.com/kubenetworks/kubecap/api/kubecap/v1alpha1"
	agentrpc "github.com/kubenetworks/kubecap/internal/agent/rpc"
	"github.com/kubenetworks/kubecap/internal/buildinfo"
	"github.com/kubenetworks/kubecap/internal/capture"
	"github.com/kubenetworks/kubecap/internal/ingest"
	"github.com/kubenetworks/kubecap/internal/traffic"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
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
)

func TestPolicyReconcilerSelectsOldestAndCreatesOneSessionPerPodUID(t *testing.T) {
	older := testPolicy("older", "web")
	older.CreationTimestamp = metav1.NewTime(time.Unix(100, 0))
	newer := testPolicy("newer", "web")
	newer.CreationTimestamp = metav1.NewTime(time.Unix(200, 0))
	deployment, replicaSet, pod := testDeploymentPod("web", "pod-uid")
	c, scheme := newControllerClient(t, older, newer, deployment, replicaSet, pod)
	reconciler := &PolicyReconciler{Client: c, Scheme: scheme}
	request := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNamespace, Name: older.Name}}
	for i := 0; i < 2; i++ {
		if _, err := reconciler.Reconcile(context.Background(), request); err != nil {
			t.Fatal(err)
		}
	}

	sessions := &kubecapv1.CaptureSessionList{}
	if err := c.List(context.Background(), sessions, client.InNamespace(testNamespace)); err != nil {
		t.Fatal(err)
	}
	if len(sessions.Items) != 1 {
		t.Fatalf("sessions=%d, want exactly one", len(sessions.Items))
	}
	session := sessions.Items[0]
	if session.Spec.PolicyRef != older.Name || session.Spec.PodUID != "pod-uid" ||
		session.Spec.PodName != pod.Name || session.Spec.NodeName != "node-a" {
		t.Fatalf("unexpected session: %#v", session.Spec)
	}

	var gotOlder, gotNewer kubecapv1.CapturePolicy
	if err := c.Get(context.Background(), request.NamespacedName, &gotOlder); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: newer.Name}, &gotNewer); err != nil {
		t.Fatal(err)
	}
	if condition := meta.FindStatusCondition(gotOlder.Status.Conditions, conditionConflict); condition == nil || condition.Status != metav1.ConditionFalse {
		t.Fatalf("oldest policy conflict condition=%v", condition)
	}
	if condition := meta.FindStatusCondition(gotNewer.Status.Conditions, conditionConflict); condition == nil || condition.Status != metav1.ConditionTrue || condition.Reason != "WorkloadConflict" {
		t.Fatalf("newer policy conflict condition=%v", condition)
	}
}

func TestPolicyReconcilerCreatesReplacementSessionForNewPodUID(t *testing.T) {
	policy := testPolicy("web", "web")
	deployment, replicaSet, oldPod := testDeploymentPod("web", "old-uid")
	c, scheme := newControllerClient(t, policy, deployment, replicaSet, oldPod)
	reconciler := &PolicyReconciler{Client: c, Scheme: scheme}
	request := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNamespace, Name: policy.Name}}
	if _, err := reconciler.Reconcile(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	if err := c.Delete(context.Background(), oldPod); err != nil {
		t.Fatal(err)
	}
	_, _, newPod := testDeploymentPod("web", "new-uid")
	if err := c.Create(context.Background(), newPod); err != nil {
		t.Fatal(err)
	}
	if _, err := reconciler.Reconcile(context.Background(), request); err != nil {
		t.Fatal(err)
	}

	sessions := &kubecapv1.CaptureSessionList{}
	if err := c.List(context.Background(), sessions, client.InNamespace(testNamespace)); err != nil {
		t.Fatal(err)
	}
	if len(sessions.Items) != 2 {
		t.Fatalf("sessions=%d, want old and replacement", len(sessions.Items))
	}
	seen := map[string]bool{}
	for _, session := range sessions.Items {
		seen[session.Spec.PodUID] = true
	}
	if !seen["old-uid"] || !seen["new-uid"] {
		t.Fatalf("session Pod UIDs=%v", seen)
	}
}

func TestPolicyReconcilerHandsOffWithoutDuplicatingPodSession(t *testing.T) {
	older := testPolicy("older", "web")
	older.CreationTimestamp = metav1.NewTime(time.Unix(100, 0))
	newer := testPolicy("newer", "web")
	newer.CreationTimestamp = metav1.NewTime(time.Unix(200, 0))
	deployment, replicaSet, pod := testDeploymentPod("web", "pod-uid")
	c, scheme := newControllerClient(t, older, newer, deployment, replicaSet, pod)
	reconciler := &PolicyReconciler{Client: c, Scheme: scheme}
	olderRequest := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNamespace, Name: older.Name}}
	if _, err := reconciler.Reconcile(context.Background(), olderRequest); err != nil {
		t.Fatal(err)
	}
	sessions := &kubecapv1.CaptureSessionList{}
	if err := c.List(context.Background(), sessions, client.InNamespace(testNamespace)); err != nil {
		t.Fatal(err)
	}
	if len(sessions.Items) != 1 {
		t.Fatalf("initial Sessions=%d", len(sessions.Items))
	}
	original := sessions.Items[0]
	if err := c.Delete(context.Background(), older); err != nil {
		t.Fatal(err)
	}
	newerRequest := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNamespace, Name: newer.Name}}
	if _, err := reconciler.Reconcile(context.Background(), newerRequest); err != nil {
		t.Fatal(err)
	}
	if err := c.List(context.Background(), sessions, client.InNamespace(testNamespace)); err != nil {
		t.Fatal(err)
	}
	if len(sessions.Items) != 1 {
		t.Fatalf("Sessions after policy handoff=%d, want one per Pod UID", len(sessions.Items))
	}
	got := sessions.Items[0]
	if got.Name != original.Name || got.Spec.PolicyRef != newer.Name || got.Spec.PodUID != original.Spec.PodUID || got.Status.SessionID != original.Status.SessionID {
		t.Fatalf("handoff Session=%#v, original=%#v", got, original)
	}
	for _, owner := range got.OwnerReferences {
		if owner.Controller != nil && *owner.Controller {
			t.Fatalf("Session still depends on selected Policy controller owner: %#v", owner)
		}
	}
}

func TestDeletedPolicyEventEnqueuesNextOldestPolicy(t *testing.T) {
	older := testPolicy("older", "web")
	newer := testPolicy("newer", "web")
	unrelated := testPolicy("unrelated", "other")
	c, scheme := newControllerClient(t, newer, unrelated)
	reconciler := &PolicyReconciler{Client: c, Scheme: scheme}
	requests := reconciler.policyRequestsForPolicy(context.Background(), older)
	if len(requests) != 1 || requests[0].Name != newer.Name {
		t.Fatalf("requests=%v, want only next policy for deleted workload owner", requests)
	}
}

func TestSessionReconcilerRequiresSameNodeReadyAgent(t *testing.T) {
	policy, pod, session := testSessionResources()
	c, _ := newControllerClient(t, policy, pod, session)
	agent := &fakeAgentClient{}
	reconciler, cancel := newTestSessionReconciler(t, c, agent, nil)
	defer cancel()
	result, err := reconciler.Reconcile(context.Background(), sessionRequest(session))
	if err != nil {
		t.Fatal(err)
	}
	if result.RequeueAfter == 0 {
		t.Fatal("missing Agent must requeue")
	}
	if got := readSession(t, c, session); got.Status.Phase != phasePending {
		t.Fatalf("phase=%q, want Pending", got.Status.Phase)
	}
	if calls := agent.requestCount(); calls != 0 {
		t.Fatalf("Agent Capture calls=%d without a Ready Agent", calls)
	}
}

func TestSessionReconcilerRunsCaptureWithActualModeAndFallback(t *testing.T) {
	policy, pod, session := testSessionResources()
	readyAgent := testAgentPod("agent-a", "node-a", true)
	wrongNode := testAgentPod("agent-b", "node-b", true)
	notReady := testAgentPod("agent-c", "node-a", false)
	c, _ := newControllerClient(t, policy, pod, session, readyAgent, wrongNode, notReady)
	agent := &fakeAgentClient{handler: func(ctx context.Context, address string, request capture.Request, call int) (AgentStream, error) {
		if address != readyAgent.Status.PodIP {
			t.Errorf("Agent address=%q, want same-node Ready Agent %q", address, readyAgent.Status.PodIP)
		}
		if request.SessionID != "session-id" || request.Generation != 1 || request.PodUID != "pod-uid" {
			t.Errorf("unexpected request identity: %#v", request)
		}
		return blockingAgentStream(ctx, capture.Info{Mode: capture.ModeLibpcap, HostInterface: "eth0", FallbackReason: "BTF unavailable"}), nil
	}}
	reconciler, cancel := newTestSessionReconciler(t, c, agent, nil)
	defer cancel()
	if _, err := reconciler.Reconcile(context.Background(), sessionRequest(session)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return agent.requestCount() == 1 })
	waitFor(t, func() bool {
		got := readSession(t, c, session)
		return got.Status.Phase == phaseRunning && got.Status.AgentName == readyAgent.Name &&
			got.Status.CaptureMode == string(capture.ModeLibpcap) && got.Status.FallbackReason == "BTF unavailable" && got.Status.Generation == 1
	})
}

func TestSessionReconcilerReconnectsOnlyAfterOldStreamEnds(t *testing.T) {
	policy, pod, session := testSessionResources()
	agentPod := testAgentPod("agent-a", "node-a", true)
	c, _ := newControllerClient(t, policy, pod, session, agentPod)
	firstEnded := make(chan struct{})
	secondStarted := make(chan struct{})
	releaseSecond := make(chan struct{})
	agent := &fakeAgentClient{handler: func(ctx context.Context, _ string, request capture.Request, call int) (AgentStream, error) {
		switch call {
		case 1:
			if request.Generation != 1 {
				t.Errorf("first generation=%d", request.Generation)
			}
			packets := make(chan capture.Packet, 1)
			stats := make(chan capture.Stats, 1)
			errs := make(chan error, 1)
			packets <- capture.Packet{SessionID: "session-id", Generation: 1, Sequence: 1}
			stats <- capture.Stats{Received: 1, Sent: 1}
			close(packets)
			close(stats)
			errs <- errors.New("connection lost")
			close(errs)
			close(firstEnded)
			return AgentStream{Info: capture.Info{Mode: capture.ModeEBPF}, Packets: packets, Stats: stats, Err: errs}, nil
		case 2:
			select {
			case <-firstEnded:
			default:
				t.Error("second generation started before the first stream ended")
			}
			if request.Generation != 2 {
				t.Errorf("reconnect generation=%d, want 2", request.Generation)
			}
			if request.ConfigurationVersion == "" {
				t.Error("reconnect lost configuration version")
			}
			close(secondStarted)
			<-releaseSecond
			return blockingAgentStream(ctx, capture.Info{Mode: capture.ModeEBPF}), nil
		default:
			return AgentStream{}, fmt.Errorf("unexpected Capture call %d", call)
		}
	}}
	reconciler, cancel := newTestSessionReconciler(t, c, agent, nil)
	defer cancel()
	if _, err := reconciler.Reconcile(context.Background(), sessionRequest(session)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		select {
		case <-secondStarted:
			return true
		default:
			return false
		}
	})
	if _, err := reconciler.Reconcile(context.Background(), sessionRequest(session)); err != nil {
		t.Fatal(err)
	}
	got := readSession(t, c, session)
	if got.Status.Phase != phaseDegraded || got.Status.Generation != 2 {
		t.Fatalf("status after disconnect=%#v, want Degraded generation 2", got.Status)
	}
	if got.Status.Received != 1 || got.Status.Written != 1 || got.Status.Dropped != 0 {
		t.Fatalf("counters after reconnect=%d/%d/%d, want 1/1/0", got.Status.Received, got.Status.Written, got.Status.Dropped)
	}
	close(releaseSecond)
	waitFor(t, func() bool { return readSession(t, c, session).Status.Phase == phaseRunning })
}

func TestSessionReconcilerConfigChangeWaitsForOldGeneration(t *testing.T) {
	policy, pod, session := testSessionResources()
	agentPod := testAgentPod("agent-a", "node-a", true)
	c, _ := newControllerClient(t, policy, pod, session, agentPod)
	firstEnded := make(chan struct{})
	var firstHash string
	agent := &fakeAgentClient{handler: func(ctx context.Context, _ string, request capture.Request, call int) (AgentStream, error) {
		if call == 1 {
			firstHash = request.ConfigurationVersion
			packets := make(chan capture.Packet)
			stats := make(chan capture.Stats)
			errs := make(chan error)
			go func() {
				<-ctx.Done()
				close(packets)
				close(stats)
				close(errs)
				close(firstEnded)
			}()
			return AgentStream{Info: capture.Info{Mode: capture.ModeEBPF}, Packets: packets, Stats: stats, Err: errs}, nil
		}
		if call != 2 {
			return AgentStream{}, fmt.Errorf("unexpected Capture call %d", call)
		}
		select {
		case <-firstEnded:
		default:
			t.Error("new configuration started before old generation cleanup")
		}
		if request.Generation != 2 || request.ConfigurationVersion == firstHash {
			t.Errorf("config rollover generation=%d old/new hash=%q/%q", request.Generation, firstHash, request.ConfigurationVersion)
		}
		return blockingAgentStream(ctx, capture.Info{Mode: capture.ModeLibpcap}), nil
	}}
	reconciler, cancel := newTestSessionReconciler(t, c, agent, nil)
	defer cancel()
	if _, err := reconciler.Reconcile(context.Background(), sessionRequest(session)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return agent.requestCount() == 1 })
	updatedPolicy := &kubecapv1.CapturePolicy{}
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: policy.Name}, updatedPolicy); err != nil {
		t.Fatal(err)
	}
	updatedPolicy.Spec.BPFFilter = "tcp port 443"
	if err := c.Update(context.Background(), updatedPolicy); err != nil {
		t.Fatal(err)
	}
	if _, err := reconciler.Reconcile(context.Background(), sessionRequest(session)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return agent.requestCount() == 2 })
	got := readSession(t, c, session)
	if got.Annotations[configHashAnnotation] == firstHash || got.Status.Generation != 2 {
		t.Fatalf("configuration rollover was not persisted: %#v", got)
	}
}

func TestSessionReconcilerCompletesWhenPodDisappears(t *testing.T) {
	policy, pod, session := testSessionResources()
	agentPod := testAgentPod("agent-a", "node-a", true)
	c, _ := newControllerClient(t, policy, pod, session, agentPod)
	agent := &fakeAgentClient{handler: func(ctx context.Context, _ string, _ capture.Request, _ int) (AgentStream, error) {
		return blockingAgentStream(ctx, capture.Info{Mode: capture.ModeEBPF}), nil
	}}
	reconciler, cancel := newTestSessionReconciler(t, c, agent, nil)
	defer cancel()
	if _, err := reconciler.Reconcile(context.Background(), sessionRequest(session)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return agent.requestCount() == 1 })
	if err := c.Delete(context.Background(), pod); err != nil {
		t.Fatal(err)
	}
	if _, err := reconciler.Reconcile(context.Background(), sessionRequest(session)); err != nil {
		t.Fatal(err)
	}
	got := readSession(t, c, session)
	if got.Status.Phase != phaseCompleted {
		t.Fatalf("phase=%q, want Completed", got.Status.Phase)
	}
	condition := meta.FindStatusCondition(got.Status.Conditions, conditionReady)
	if condition == nil || condition.Reason != "PodDeleted" {
		t.Fatalf("Pod completion condition=%v", condition)
	}
	time.Sleep(20 * time.Millisecond)
	if calls := agent.requestCount(); calls != 1 {
		t.Fatalf("completed Session reconnected %d times", calls-1)
	}
}

func TestSessionReconcilerCompletesOldSessionForSameNamePodReplacement(t *testing.T) {
	policy, pod, session := testSessionResources()
	c, _ := newControllerClient(t, policy, pod, session)
	if err := c.Delete(context.Background(), pod); err != nil {
		t.Fatal(err)
	}
	replacement := runningPod(pod.Name, "new-pod-uid")
	if err := c.Create(context.Background(), replacement); err != nil {
		t.Fatal(err)
	}
	reconciler, cancel := newTestSessionReconciler(t, c, &fakeAgentClient{}, nil)
	defer cancel()
	if _, err := reconciler.Reconcile(context.Background(), sessionRequest(session)); err != nil {
		t.Fatal(err)
	}
	got := readSession(t, c, session)
	condition := meta.FindStatusCondition(got.Status.Conditions, conditionReady)
	if got.Status.Phase != phaseCompleted || condition == nil || condition.Reason != "PodReplaced" {
		t.Fatalf("replacement status=%#v condition=%v", got.Status, condition)
	}
}

func TestSessionReconcilerRetriesIngestionFailure(t *testing.T) {
	policy, pod, session := testSessionResources()
	agentPod := testAgentPod("agent-a", "node-a", true)
	c, _ := newControllerClient(t, policy, pod, session, agentPod)
	secondStarted := make(chan struct{})
	releaseSecond := make(chan struct{})
	agent := &fakeAgentClient{handler: func(ctx context.Context, _ string, _ capture.Request, call int) (AgentStream, error) {
		if call == 2 {
			close(secondStarted)
			<-releaseSecond
			return blockingAgentStream(ctx, capture.Info{Mode: capture.ModeEBPF}), nil
		}
		packets := make(chan capture.Packet, 1)
		stats := make(chan capture.Stats)
		errs := make(chan error)
		packets <- capture.Packet{SessionID: "session-id", Generation: 1, Sequence: 1}
		go func() {
			<-ctx.Done()
			close(packets)
			close(stats)
			close(errs)
		}()
		return AgentStream{Info: capture.Info{Mode: capture.ModeEBPF}, Packets: packets, Stats: stats, Err: errs}, nil
	}}
	reconciler, cancel := newTestSessionReconciler(t, c, agent, errors.New("storage unavailable"))
	defer cancel()
	if _, err := reconciler.Reconcile(context.Background(), sessionRequest(session)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		select {
		case <-secondStarted:
			return true
		default:
			return false
		}
	})
	got := readSession(t, c, session)
	condition := meta.FindStatusCondition(got.Status.Conditions, conditionReady)
	if got.Status.Phase != phaseDegraded || condition == nil || condition.Reason != "IngestionFailed" {
		t.Fatalf("ingestion retry status=%#v condition=%v", got.Status, condition)
	}
	close(releaseSecond)
}

type fakeAgentClient struct {
	mu       sync.Mutex
	requests []capture.Request
	handler  func(context.Context, string, capture.Request, int) (AgentStream, error)
}

func (f *fakeAgentClient) Capture(ctx context.Context, address string, request capture.Request, _ ...AgentStopRegistrar) (AgentStream, error) {
	f.mu.Lock()
	f.requests = append(f.requests, request)
	call := len(f.requests)
	handler := f.handler
	f.mu.Unlock()
	if handler == nil {
		return AgentStream{}, errors.New("unexpected Capture")
	}
	return handler(ctx, address, request, call)
}

func (f *fakeAgentClient) requestCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

func blockingAgentStream(ctx context.Context, info capture.Info) AgentStream {
	packets := make(chan capture.Packet, 1)
	stats := make(chan capture.Stats, 1)
	errs := make(chan error, 1)
	go func() {
		<-ctx.Done()
		close(packets)
		close(stats)
		close(errs)
	}()
	return AgentStream{Info: info, Packets: packets, Stats: stats, Err: errs}
}

type recordingWriter struct {
	err error
}

func (w *recordingWriter) WriteBatch(context.Context, []traffic.PacketRecord, []traffic.RawPacket, []traffic.ProtocolMessage) error {
	return w.err
}

func newTestSessionReconciler(t *testing.T, c client.Client, agent AgentClient, writerErr error) (*SessionReconciler, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ingester := ingest.NewIngester(&recordingWriter{err: writerErr}, nil, ingest.Config{QueueSize: 16, BatchSize: 1, BatchInterval: time.Hour})
	reconciler := &SessionReconciler{
		Client: c, Agent: agent, Ingester: ingester, Context: ctx,
		ReconnectMin: time.Millisecond, ReconnectMax: 2 * time.Millisecond,
	}
	t.Cleanup(func() {
		cancel()
		reconciler.stopAll()
	})
	return reconciler, cancel
}

func testPolicy(name, workload string) *kubecapv1.CapturePolicy {
	return &kubecapv1.CapturePolicy{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace},
		Spec:       kubecapv1.CapturePolicySpec{WorkloadRef: kubecapv1.WorkloadRef{Kind: "Deployment", Name: workload}},
	}
}

func testDeploymentPod(workload, uid string) (*appsv1.Deployment, *appsv1.ReplicaSet, *corev1.Pod) {
	controlled := true
	deployment := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: workload, Namespace: testNamespace, UID: types.UID(workload + "-uid")}}
	replicaSet := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{
		Name: workload + "-7d4f", Namespace: testNamespace, UID: types.UID(workload + "-rs-uid"),
		OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "Deployment", Name: workload, UID: deployment.UID, Controller: &controlled}},
	}}
	pod := runningPod(workload+"-7d4f-"+uid, uid)
	pod.OwnerReferences = []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: replicaSet.Name, UID: replicaSet.UID, Controller: &controlled}}
	return deployment, replicaSet, pod
}

func testSessionResources() (*kubecapv1.CapturePolicy, *corev1.Pod, *kubecapv1.CaptureSession) {
	policy := testPolicy("web", "web")
	_, _, pod := testDeploymentPod("web", "pod-uid")
	session := &kubecapv1.CaptureSession{
		ObjectMeta: metav1.ObjectMeta{Name: "web-pod-uid", Namespace: testNamespace},
		Spec:       kubecapv1.CaptureSessionSpec{PolicyRef: policy.Name, PodUID: "pod-uid", PodName: pod.Name, NodeName: pod.Spec.NodeName},
		Status:     kubecapv1.CaptureSessionStatus{SessionID: "session-id", Phase: phasePending},
	}
	return policy, pod, session
}

func testAgentPod(name, node string, ready bool) *corev1.Pod {
	condition := corev1.ConditionFalse
	if ready {
		condition = corev1.ConditionTrue
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "kubecap-system", Labels: map[string]string{"app.kubernetes.io/name": "kubecap-agent"}},
		Spec:       corev1.PodSpec{NodeName: node},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.0.0." + fmt.Sprintf("%d", len(name)), Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: condition}}},
	}
}

func newControllerClient(t *testing.T, objects ...client.Object) (client.Client, *runtime.Scheme) {
	t.Helper()
	scheme := runtime.NewScheme()
	for name, add := range map[string]func(*runtime.Scheme) error{
		"core": corev1.AddToScheme, "apps": appsv1.AddToScheme, "kubecap": kubecapv1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatalf("add %s scheme: %v", name, err)
		}
	}
	tracker := k8stesting.NewObjectTracker(scheme, serializer.NewCodecFactory(scheme).UniversalDecoder())
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjectTracker(tracker).WithObjects(objects...).
		WithStatusSubresource(&kubecapv1.CapturePolicy{}, &kubecapv1.CaptureSession{}).Build()
	return c, scheme
}

func sessionRequest(session *kubecapv1.CaptureSession) ctrl.Request {
	return ctrl.Request{NamespacedName: types.NamespacedName{Namespace: session.Namespace, Name: session.Name}}
}

func readSession(t *testing.T, c client.Client, original *kubecapv1.CaptureSession) kubecapv1.CaptureSession {
	t.Helper()
	var session kubecapv1.CaptureSession
	if err := c.Get(context.Background(), sessionRequest(original).NamespacedName, &session); err != nil {
		t.Fatalf("read Session: %v", err)
	}
	return session
}

func waitFor(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition was not satisfied within five seconds")
}

func TestAgentClientUsesMTLSInfoHandshakeAndPropagatesStreamDataAndErrors(t *testing.T) {
	pki := newControllerPKI(t)
	timestamp := time.Unix(123, 456).UTC()
	request := capture.Request{
		SessionID: "session-id", Generation: 9, PodUID: "pod-uid", ContainerID: "containerd://app",
		Mode: capture.ModeLibpcap, Interface: "eth0", BPFFilter: "tcp", SnapLen: 128,
		MaxPacketsPerSecond: 100, MaxBytesPerSecond: 2000, ConfigurationVersion: "config-hash",
		Filter: capture.Filter{
			Protocols: []string{"tcp"}, SourceCIDRs: []string{"10.0.0.0/8"}, DestinationCIDRs: []string{"192.168.0.0/16"},
			SourcePorts: []capture.PortRange{{First: 1000, Last: 1001}}, DestinationPorts: []capture.PortRange{{First: 443, Last: 443}},
		},
	}
	requestSeen := make(chan capture.Request, 1)
	engine := agentEngineFunc(func(ctx context.Context, got capture.Request, events chan<- capture.Event) error {
		requestSeen <- got
		events <- capture.Event{Info: &capture.Info{Mode: capture.ModeLibpcap, LinkType: 1, HostInterface: "eth0", FallbackReason: "eBPF unavailable"}}
		events <- capture.Event{Packet: &capture.Packet{
			SessionID: request.SessionID, Generation: request.Generation, Sequence: 22, Timestamp: timestamp,
			LinkType: 1, Direction: capture.DirectionEgress, OriginalLength: 99, Data: []byte{1, 2, 3},
		}}
		events <- capture.Event{Stats: &capture.Stats{Received: 8, Sent: 7, RateDropped: 6, PacketRateDropped: 4, ByteRateDropped: 2, RingBufferDropped: 2, QueueDropped: 3}}
		return errors.New("engine exploded")
	})
	port := startControllerAgent(t, pki, agentrpc.AgentURI, engine)
	metrics := &recordingAgentMetrics{}
	client, err := NewAgentClient(AgentClientConfig{
		CAPath: pki.caPath, CertPath: pki.serverCertPath, KeyPath: pki.serverKeyPath, Port: port, Metrics: metrics,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := client.Capture(ctx, "127.0.0.1", request)
	if err != nil {
		t.Fatal(err)
	}
	if stream.Info.Mode != capture.ModeLibpcap || stream.Info.LinkType != 1 || stream.Info.HostInterface != "eth0" || stream.Info.FallbackReason != "eBPF unavailable" {
		t.Fatalf("Info handshake=%#v", stream.Info)
	}
	if got := <-requestSeen; !reflect.DeepEqual(got, request) {
		t.Fatalf("Agent request mismatch\n got: %#v\nwant: %#v", got, request)
	}
	select {
	case packet := <-stream.Packets:
		if packet.SessionID != request.SessionID || packet.Generation != request.Generation || packet.Sequence != 22 ||
			!packet.Timestamp.Equal(timestamp) || packet.LinkType != 1 || packet.Direction != capture.DirectionEgress ||
			packet.OriginalLength != 99 || !reflect.DeepEqual(packet.Data, []byte{1, 2, 3}) {
			t.Fatalf("packet=%#v", packet)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for packet")
	}
	select {
	case stats := <-stream.Stats:
		want := capture.Stats{Received: 8, Sent: 7, RateDropped: 6, PacketRateDropped: 4, ByteRateDropped: 2, RingBufferDropped: 2, QueueDropped: 3}
		if stats != want {
			t.Fatalf("stats=%#v, want %#v", stats, want)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for stats")
	}
	select {
	case err := <-stream.Err:
		if status.Code(err) != codes.Internal || !strings.Contains(err.Error(), "engine exploded") {
			t.Fatalf("terminal stream error=%v", err)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for stream error")
	}
	metrics.mu.Lock()
	defer metrics.mu.Unlock()
	if metrics.packets != 1 || metrics.mode != string(capture.ModeLibpcap) || !reflect.DeepEqual(metrics.dropped, map[string]uint64{"rate": 6, "rate_packet": 4, "rate_byte": 2, "ring_buffer": 2, "queue": 3}) {
		t.Fatalf("independent Agent metrics packets=%d mode=%q dropped=%v", metrics.packets, metrics.mode, metrics.dropped)
	}
}

func TestAgentClientNegotiatesVersionBeforeCapture(t *testing.T) {
	pki := newControllerPKI(t)
	var captures atomic.Int32
	port := startControllerAgentWithVersion(t, pki, agentrpc.AgentURI, agentEngineFunc(func(context.Context, capture.Request, chan<- capture.Event) error {
		captures.Add(1)
		return nil
	}), "v2.0.0")
	client, err := NewAgentClient(AgentClientConfig{CAPath: pki.caPath, CertPath: pki.serverCertPath, KeyPath: pki.serverKeyPath, Port: port, Version: "v1.9.0"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Capture(context.Background(), "127.0.0.1", validAgentRequest())
	var incompatible *AgentCompatibilityError
	if !errors.As(err, &incompatible) || !strings.Contains(err.Error(), "incompatible") {
		t.Fatalf("version negotiation error=%v, want AgentCompatibilityError", err)
	}
	if captures.Load() != 0 {
		t.Fatalf("incompatible Agent started %d captures", captures.Load())
	}
}

func TestAgentClientHandshakesSharedReleaseAndRejectsMixedMajor(t *testing.T) {
	originalVersion := buildinfo.Version
	buildinfo.Version = "0.1.0"
	t.Cleanup(func() { buildinfo.Version = originalVersion })
	// A stale deployment override must not relabel either actual binary.
	t.Setenv("KUBECAP_VERSION", "9.9.9")
	pki := newControllerPKI(t)
	engine := agentEngineFunc(func(_ context.Context, _ capture.Request, events chan<- capture.Event) error {
		events <- capture.Event{Info: &capture.Info{Mode: capture.ModeEBPF, LinkType: 1}}
		return nil
	})
	matchingPort := startControllerAgentWithVersion(t, pki, agentrpc.AgentURI, engine, buildinfo.LinkedVersion())
	client, err := NewAgentClient(AgentClientConfig{
		CAPath: pki.caPath, CertPath: pki.serverCertPath, KeyPath: pki.serverKeyPath,
		Port: matchingPort, Version: buildinfo.LinkedVersion(),
	})
	if err != nil {
		t.Fatal(err)
	}
	stream, err := client.Capture(context.Background(), "127.0.0.1", validAgentRequest())
	if err != nil {
		t.Fatalf("identical chart releases did not negotiate: %v", err)
	}
	if stream.Info.Mode != capture.ModeEBPF {
		t.Fatalf("matching handshake Info=%#v", stream.Info)
	}
	select {
	case err, ok := <-stream.Err:
		if ok {
			t.Fatalf("matching handshake terminal error=%v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("matching handshake stream did not terminate")
	}

	mixedPort := startControllerAgentWithVersion(t, pki, agentrpc.AgentURI, engine, "1.0.0")
	mixedClient, err := NewAgentClient(AgentClientConfig{
		CAPath: pki.caPath, CertPath: pki.serverCertPath, KeyPath: pki.serverKeyPath,
		Port: mixedPort, Version: buildinfo.LinkedVersion(),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = mixedClient.Capture(context.Background(), "127.0.0.1", validAgentRequest())
	var incompatible *AgentCompatibilityError
	if !errors.As(err, &incompatible) {
		t.Fatalf("mixed release error=%v, want AgentCompatibilityError", err)
	}
	if incompatible.ServerVersion != "0.1.0" || incompatible.AgentVersion != "1.0.0" {
		t.Fatalf("mixed release identities=%#v", incompatible)
	}
}

func TestAgentStreamStopUsesRemoteCleanupAcknowledgment(t *testing.T) {
	pki := newControllerPKI(t)
	cleanupStarted := make(chan struct{})
	releaseCleanup := make(chan struct{})
	port := startControllerAgent(t, pki, agentrpc.AgentURI, agentEngineFunc(func(ctx context.Context, _ capture.Request, events chan<- capture.Event) error {
		events <- capture.Event{Info: &capture.Info{Mode: capture.ModeLibpcap}}
		<-ctx.Done()
		close(cleanupStarted)
		<-releaseCleanup
		return ctx.Err()
	}))
	client, err := NewAgentClient(AgentClientConfig{CAPath: pki.caPath, CertPath: pki.serverCertPath, KeyPath: pki.serverKeyPath, Port: port})
	if err != nil {
		t.Fatal(err)
	}
	stream, err := client.Capture(context.Background(), "127.0.0.1", validAgentRequest())
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		stopped <- stream.Stop(ctx)
	}()
	select {
	case <-cleanupStarted:
	case <-time.After(time.Second):
		t.Fatal("Stop did not cancel remote engine")
	}
	select {
	case err := <-stopped:
		t.Fatalf("Stop returned before remote cleanup: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(releaseCleanup)
	if err := <-stopped; err != nil {
		t.Fatalf("Stop error=%v", err)
	}
}

type recordingAgentMetrics struct {
	mu      sync.Mutex
	packets uint64
	mode    string
	dropped map[string]uint64
}

func (m *recordingAgentMetrics) AgentPackets(mode string, count uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.packets += count
	m.mode = mode
}

func (m *recordingAgentMetrics) AgentDropped(reason string, count uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dropped == nil {
		m.dropped = map[string]uint64{}
	}
	m.dropped[reason] += count
}

func TestAgentClientRejectsMismatchedSessionAndGeneration(t *testing.T) {
	for _, test := range []struct {
		name       string
		sessionID  string
		generation uint64
	}{
		{name: "Session", sessionID: "other-session", generation: 4},
		{name: "generation", sessionID: "session-id", generation: 5},
	} {
		t.Run(test.name, func(t *testing.T) {
			pki := newControllerPKI(t)
			engineStopped := make(chan struct{})
			engine := agentEngineFunc(func(ctx context.Context, _ capture.Request, events chan<- capture.Event) error {
				defer close(engineStopped)
				events <- capture.Event{Info: &capture.Info{Mode: capture.ModeEBPF}}
				events <- capture.Event{Packet: &capture.Packet{SessionID: test.sessionID, Generation: test.generation, Timestamp: time.Now()}}
				<-ctx.Done()
				return ctx.Err()
			})
			port := startControllerAgent(t, pki, agentrpc.AgentURI, engine)
			client, err := NewAgentClient(AgentClientConfig{CAPath: pki.caPath, CertPath: pki.serverCertPath, KeyPath: pki.serverKeyPath, Port: port})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			stream, err := client.Capture(ctx, "127.0.0.1", validAgentRequest())
			if err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-stream.Err:
				if err == nil || !strings.Contains(strings.ToLower(err.Error()), "mismatch") {
					t.Fatalf("mismatch error=%v", err)
				}
			case <-ctx.Done():
				t.Fatal("mismatched event did not close the stream")
			}
			select {
			case <-engineStopped:
			case <-ctx.Done():
				t.Fatal("mismatched event did not cancel the Agent engine")
			}
		})
	}
}

func TestAgentClientRequiresProductionInfoHandshake(t *testing.T) {
	pki := newControllerPKI(t)
	port := startControllerAgent(t, pki, agentrpc.AgentURI, agentEngineFunc(func(context.Context, capture.Request, chan<- capture.Event) error {
		return nil
	}))
	client, err := NewAgentClient(AgentClientConfig{CAPath: pki.caPath, CertPath: pki.serverCertPath, KeyPath: pki.serverKeyPath, Port: port})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = client.Capture(ctx, "127.0.0.1", validAgentRequest())
	if status.Code(err) != codes.Internal || !strings.Contains(err.Error(), "Info") {
		t.Fatalf("missing-Info error=%v", err)
	}
}

func TestAgentClientRejectsWrongAgentURIAndSnapLenOverflow(t *testing.T) {
	pki := newControllerPKI(t)
	port := startControllerAgent(t, pki, "spiffe://kubecap/not-agent", agentEngineFunc(func(context.Context, capture.Request, chan<- capture.Event) error {
		return nil
	}))
	client, err := NewAgentClient(AgentClientConfig{CAPath: pki.caPath, CertPath: pki.serverCertPath, KeyPath: pki.serverKeyPath, Port: port})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := client.Capture(ctx, "127.0.0.1", validAgentRequest()); err == nil {
		t.Fatal("accepted an Agent certificate without the exact Agent URI")
	}
	request := validAgentRequest()
	if ^uint(0)>>32 != 0 {
		request.SnapLen = int(uint64(1) << 32)
		if _, err := client.Capture(ctx, "127.0.0.1", request); err == nil || !strings.Contains(err.Error(), "snapLen") {
			t.Fatalf("snapLen overflow error=%v", err)
		}
	}
}

func TestAgentPumpDoesNotCountPacketDiscardedOnCancellation(t *testing.T) {
	connection, err := grpc.NewClient("passthrough:///unused", grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	request := validAgentRequest()
	stream := &terminalCaptureStream{events: []*agentv1.CaptureEvent{{Payload: &agentv1.CaptureEvent_Batch{Batch: &agentv1.PacketBatch{Packets: []*agentv1.PacketEvent{{
		SessionId: request.SessionID, Generation: request.Generation, Sequence: 1, LinkType: 1,
	}}}}}}}
	metrics := &recordingAgentMetrics{}
	pumpAgentStream(ctx, func() {}, connection, stream, request, make(chan capture.Packet), make(chan capture.Stats, 1), make(chan error, 1), metrics)
	metrics.mu.Lock()
	defer metrics.mu.Unlock()
	if metrics.packets != 0 {
		t.Fatalf("Agent metric counted %d packets discarded during cancellation", metrics.packets)
	}
}

func TestAgentPumpPreservesTerminalRPCErrorDuringCancellation(t *testing.T) {
	connection, err := grpc.NewClient("passthrough:///unused", grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	packets := make(chan capture.Packet, 1)
	stats := make(chan capture.Stats, 1)
	errs := make(chan error, 1)
	terminal := status.Error(codes.Internal, "real terminal stream failure")
	go pumpAgentStream(ctx, func() {}, connection, &terminalCaptureStream{err: terminal}, validAgentRequest(), packets, stats, errs, nil)
	select {
	case err := <-errs:
		if status.Code(err) != codes.Internal || !strings.Contains(err.Error(), "real terminal stream failure") {
			t.Fatalf("terminal error was replaced by cancellation: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for terminal stream error")
	}
}

type terminalCaptureStream struct {
	events []*agentv1.CaptureEvent
	err    error
}

func (s *terminalCaptureStream) Recv() (*agentv1.CaptureEvent, error) {
	if len(s.events) != 0 {
		event := s.events[0]
		s.events = s.events[1:]
		return event, nil
	}
	return nil, s.err
}
func (s *terminalCaptureStream) Header() (metadata.MD, error) { return nil, nil }
func (s *terminalCaptureStream) Trailer() metadata.MD         { return nil }
func (s *terminalCaptureStream) CloseSend() error             { return nil }
func (s *terminalCaptureStream) Context() context.Context     { return context.Background() }
func (s *terminalCaptureStream) SendMsg(any) error            { return nil }
func (s *terminalCaptureStream) RecvMsg(any) error            { return s.err }

type agentEngineFunc func(context.Context, capture.Request, chan<- capture.Event) error

func (f agentEngineFunc) Run(ctx context.Context, request capture.Request, events chan<- capture.Event) error {
	return f(ctx, request, events)
}

func validAgentRequest() capture.Request {
	return capture.Request{
		SessionID: "session-id", Generation: 4, PodUID: "pod-uid", ContainerID: "containerd://app",
		Mode: capture.ModeAuto, Interface: "any", SnapLen: 2048, MaxPacketsPerSecond: 1000, MaxBytesPerSecond: 1048576,
	}
}

type controllerPKI struct {
	dir                           string
	caPath                        string
	serverCertPath, serverKeyPath string
	caCertificate                 *x509.Certificate
	caKey                         ed25519.PrivateKey
	nextSerial                    int64
}

func newControllerPKI(t *testing.T) *controllerPKI {
	t.Helper()
	dir := t.TempDir()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "controller test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(nil, ca, ca, public, private)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pki := &controllerPKI{dir: dir, caPath: filepath.Join(dir, "ca.pem"), caCertificate: parsed, caKey: private, nextSerial: 10}
	writeControllerPEM(t, pki.caPath, "CERTIFICATE", der)
	pki.serverCertPath, pki.serverKeyPath = pki.issue(t, "server", agentrpc.ServerURI, x509.ExtKeyUsageClientAuth)
	return pki
}

func (p *controllerPKI) issue(t *testing.T, name, uri string, usage x509.ExtKeyUsage) (string, string) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(p.nextSerial), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
	}
	p.nextSerial++
	if uri != "" {
		parsedURI, err := url.Parse(uri)
		if err != nil {
			t.Fatal(err)
		}
		leaf.URIs = []*url.URL{parsedURI}
	}
	der, err := x509.CreateCertificate(nil, leaf, p.caCertificate, public, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(p.dir, name+"-cert.pem"), filepath.Join(p.dir, name+"-key.pem")
	writeControllerPEM(t, certPath, "CERTIFICATE", der)
	writeControllerPEM(t, keyPath, "PRIVATE KEY", keyDER)
	return certPath, keyPath
}

func writeControllerPEM(t *testing.T, path, blockType string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

type hostInfoProviderFunc func(context.Context) (capture.HostInfo, error)

func (f hostInfoProviderFunc) HostInfo(ctx context.Context) (capture.HostInfo, error) {
	return f(ctx)
}

func startControllerAgent(t *testing.T, pki *controllerPKI, agentURI string, engine capture.Engine) int {
	t.Helper()
	return startControllerAgentWithVersion(t, pki, agentURI, engine, "dev")
}

func startControllerAgentWithVersion(t *testing.T, pki *controllerPKI, agentURI string, engine capture.Engine, version string) int {
	t.Helper()
	host := hostInfoProviderFunc(func(context.Context) (capture.HostInfo, error) {
		return capture.HostInfo{Version: version, EBPF: true, Libpcap: true}, nil
	})
	return startControllerAgentService(t, pki, agentURI, &agentrpc.Service{Engine: engine, Host: host})
}

func startControllerAgentService(t *testing.T, pki *controllerPKI, agentURI string, service *agentrpc.Service, options ...grpc.ServerOption) int {
	t.Helper()
	certPath, keyPath := pki.issue(t, "agent-"+fmt.Sprint(pki.nextSerial), agentURI, x509.ExtKeyUsageServerAuth)
	server, err := agentrpc.NewServer(service, pki.caPath, certPath, keyPath, options...)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		_ = listener.Close()
	})
	return listener.Addr().(*net.TCPAddr).Port
}
