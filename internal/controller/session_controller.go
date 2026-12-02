package controller

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"
	kubecapv1 "github.com/kubenetworks/kubecap/api/kubecap/v1alpha1"
	"github.com/kubenetworks/kubecap/internal/capture"
	"github.com/kubenetworks/kubecap/internal/ingest"
	"github.com/kubenetworks/kubecap/internal/traffic"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlcontroller "sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/manager"
)

const (
	PhasePending   = phasePending
	PhaseRunning   = "Running"
	PhaseDegraded  = "Degraded"
	PhaseCompleted = "Completed"
	PhaseFailed    = "Failed"

	phaseRunning   = PhaseRunning
	phaseDegraded  = PhaseDegraded
	phaseCompleted = PhaseCompleted
	phaseFailed    = PhaseFailed
	conditionReady = "Ready"

	defaultReconnectMin = 250 * time.Millisecond
	defaultReconnectMax = 5 * time.Second
)

var (
	errCaptureSessionNotFound = errors.New("CaptureSession not found")
	errCapturePolicyNotFound  = errors.New("CapturePolicy not found")
	errTargetPodNotFound      = errors.New("target Pod not found")
)

type SessionIngester interface {
	RunSessionWithOptions(context.Context, traffic.SessionMetadata, <-chan capture.Packet, ingest.Options) error
}

type SessionReconciler struct {
	client.Client
	Agent    AgentClient
	Ingester SessionIngester

	AgentNamespace             string
	ReconnectMin, ReconnectMax time.Duration
	Context                    context.Context

	reconcileMu sync.Mutex
	mu          sync.Mutex
	runs        map[types.NamespacedName]*captureRun
	pending     map[types.NamespacedName]*pendingCapture
}

type pendingCapture struct {
	counters            sessionCounters
	generationPersisted bool
}

type captureRun struct {
	key    types.NamespacedName
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	mu            sync.Mutex
	configHash    string
	stop          func(context.Context) error
	totals        sessionCounters
	current       *ingest.SessionStatsHandle
	agentStats    capture.Stats
	hasAgentStats bool
	stopping      bool
	unknownLoss   bool
}

type sessionCounters struct {
	received, written, dropped uint64
	transportLossUnknown       bool
}

func countersFromStatus(status kubecapv1.CaptureSessionStatus) sessionCounters {
	return sessionCounters{received: status.Received, written: status.Written, dropped: status.Dropped, transportLossUnknown: status.TransportLossUnknown}
}

func (r *SessionReconciler) retainPendingCounters(key types.NamespacedName, counters sessionCounters) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pending == nil {
		r.pending = map[types.NamespacedName]*pendingCapture{}
	}
	r.pending[key] = &pendingCapture{counters: counters}
}

func (r *SessionReconciler) pendingCounters(key types.NamespacedName) (sessionCounters, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	pending := r.pending[key]
	if pending == nil {
		return sessionCounters{}, false
	}
	return pending.counters, true
}

func (r *SessionReconciler) countersForRestart(key types.NamespacedName, status kubecapv1.CaptureSessionStatus) sessionCounters {
	if counters, ok := r.pendingCounters(key); ok {
		return counters
	}
	return countersFromStatus(status)
}

func (r *SessionReconciler) pendingGenerationPersisted(key types.NamespacedName) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.pending[key] != nil && r.pending[key].generationPersisted
}

func (r *SessionReconciler) markPendingGenerationPersisted(key types.NamespacedName) {
	r.mu.Lock()
	if pending := r.pending[key]; pending != nil {
		pending.generationPersisted = true
	}
	r.mu.Unlock()
}

func (r *SessionReconciler) clearPending(key types.NamespacedName) {
	r.mu.Lock()
	delete(r.pending, key)
	r.mu.Unlock()
}

func terminalFailedConfiguration(session *kubecapv1.CaptureSession, hash string) bool {
	if session.Status.Phase != phaseFailed || session.Annotations[configHashAnnotation] != hash {
		return false
	}
	for _, condition := range session.Status.Conditions {
		if condition.Type != conditionReady {
			continue
		}
		switch condition.Reason {
		case "InvalidConfiguration", "HostNetworkUnsupported", "PodIdentityChanged", "WorkloadMismatch":
			return true
		}
	}
	return false
}

func (r *SessionReconciler) Reconcile(ctx context.Context, request ctrl.Request) (ctrl.Result, error) {
	r.reconcileMu.Lock()
	defer r.reconcileMu.Unlock()
	if r.Agent == nil || r.Ingester == nil {
		return ctrl.Result{}, fmt.Errorf("Session reconciler requires Agent and Ingester")
	}
	key := request.NamespacedName
	session := &kubecapv1.CaptureSession{}
	if err := r.Get(ctx, key, session); err != nil {
		if apierrors.IsNotFound(err) {
			r.stopActive(key)
			r.clearPending(key)
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}
	pod := &corev1.Pod{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: session.Namespace, Name: session.Spec.PodName}, pod); err != nil {
		if apierrors.IsNotFound(err) {
			stopped := r.stopAndGetRun(key)
			if stopped != nil {
				r.retainPendingCounters(key, stopped.snapshot())
			}
			return ctrl.Result{}, r.setSessionStatus(ctx, key, phaseCompleted, "PodDeleted", "Target Pod was deleted", "", stopped)
		}
		return ctrl.Result{}, err
	}
	policy := &kubecapv1.CapturePolicy{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: session.Namespace, Name: session.Spec.PolicyRef}, policy); err != nil {
		if apierrors.IsNotFound(err) {
			stopped := r.stopAndGetRun(key)
			if stopped != nil {
				r.retainPendingCounters(key, stopped.snapshot())
			}
			if err := r.setSessionStatus(ctx, key, phasePending, "PolicyDeleted", "Waiting for a replacement CapturePolicy", "", stopped); err != nil {
				return ctrl.Result{}, err
			}
			return ctrl.Result{RequeueAfter: 2 * time.Second}, nil
		}
		return ctrl.Result{}, err
	}
	if pod.UID != "" && session.Spec.PodUID != string(pod.UID) {
		stopped := r.stopAndGetRun(key)
		if stopped != nil {
			r.retainPendingCounters(key, stopped.snapshot())
		}
		return ctrl.Result{}, r.setSessionStatus(ctx, key, phaseCompleted, "PodReplaced", "Target Pod was replaced by a new UID", "", stopped)
	}
	if pod.UID == "" || session.Spec.NodeName != pod.Spec.NodeName {
		stopped := r.stopAndGetRun(key)
		if stopped != nil {
			r.retainPendingCounters(key, stopped.snapshot())
		}
		return ctrl.Result{}, r.setSessionStatus(ctx, key, phaseFailed, "PodIdentityChanged", "Session Pod UID and node are immutable", "", stopped)
	}
	hash := ConfigurationHash(policy.Spec)
	active := r.activeRun(key)
	if active != nil && active.hash() == hash {
		return ctrl.Result{}, r.updateActiveStatus(ctx, active)
	}
	inherited := r.countersForRestart(key, session.Status)
	var stopped *captureRun
	if active != nil {
		stopped = r.stopAndGetRun(key)
		inherited = stopped.snapshot()
		r.retainPendingCounters(key, inherited)
	}
	if session.Status.Phase == phaseCompleted || terminalFailedConfiguration(session, hash) {
		return ctrl.Result{}, nil
	}
	if pod.Spec.HostNetwork {
		return ctrl.Result{}, r.setSessionStatus(ctx, key, phaseFailed, "HostNetworkUnsupported", errHostNetworkPod.Error(), "", stopped)
	}
	if !hasRunningContainer(pod) {
		if err := r.setSessionStatus(ctx, key, phasePending, "NoRunningContainer", "Waiting for a Running target container", "", stopped); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: 2 * time.Second}, nil
	}
	if _, err := r.selectReadyAgent(ctx, session.Spec.NodeName); err != nil {
		if err := r.setSessionStatus(ctx, key, phasePending, "AgentUnavailable", err.Error(), "", stopped); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: 2 * time.Second}, nil
	}
	reconnect := session.Status.Generation > 0 && !r.pendingGenerationPersisted(key)
	if err := r.prepareSessionGeneration(ctx, session, hash, reconnect); err != nil {
		return ctrl.Result{}, err
	}
	if _, err := ToCaptureRequest(policy, session, pod); err != nil {
		if errors.Is(err, errNoRunningContainer) {
			_ = r.setSessionStatus(ctx, key, phasePending, "NoRunningContainer", "Waiting for a Running target container", "", stopped)
			return ctrl.Result{RequeueAfter: 2 * time.Second}, nil
		}
		return ctrl.Result{}, r.setSessionStatus(ctx, key, phaseFailed, "InvalidConfiguration", err.Error(), "", stopped)
	}
	if err := r.setSessionStatus(ctx, key, phasePending, "CaptureStarting", "Connecting to a same-node Ready Agent", "", stopped); err != nil {
		return ctrl.Result{}, err
	}

	r.mu.Lock()
	root := r.Context
	r.mu.Unlock()
	if root == nil {
		root = context.Background()
	}
	// The manager's shutdown runnable explicitly calls stopAll. Do not let root
	// cancellation preempt StopCapture acknowledgment and the terminal drain.
	runContext, cancel := context.WithCancel(context.WithoutCancel(root))
	run := &captureRun{key: key, ctx: runContext, cancel: cancel, done: make(chan struct{}), configHash: hash, totals: inherited}
	r.mu.Lock()
	if r.runs == nil {
		r.runs = map[types.NamespacedName]*captureRun{}
	}
	r.runs[key] = run
	delete(r.pending, key) // replacement now owns the finalized totals
	r.mu.Unlock()
	go r.runCapture(run)
	return ctrl.Result{}, nil
}

func (r *SessionReconciler) prepareSessionGeneration(ctx context.Context, session *kubecapv1.CaptureSession, hash string, reconnect bool) error {
	changed := planGeneration(session, hash, reconnect)
	if session.Status.SessionID == "" {
		session.Status.SessionID = uuid.NewString()
		changed = true
	}
	if !changed {
		return nil
	}
	desiredStatus := session.Status
	if counters, ok := r.pendingCounters(types.NamespacedName{Namespace: session.Namespace, Name: session.Name}); ok {
		desiredStatus.Received = counters.received
		desiredStatus.Written = counters.written
		desiredStatus.Dropped = counters.dropped
		desiredStatus.TransportLossUnknown = counters.transportLossUnknown
	}
	if err := r.Update(ctx, session); err != nil {
		return fmt.Errorf("update Session generation metadata: %w", err)
	}
	// The metadata update response carries the previously persisted status when
	// the status subresource is enabled; write the intended new generation.
	session.Status = desiredStatus
	if err := r.Status().Update(ctx, session); err != nil {
		return fmt.Errorf("update Session generation status: %w", err)
	}
	r.markPendingGenerationPersisted(types.NamespacedName{Namespace: session.Namespace, Name: session.Name})
	return nil
}

func (r *SessionReconciler) runCapture(run *captureRun) {
	defer func() {
		r.mu.Lock()
		if r.runs[run.key] == run {
			delete(r.runs, run.key)
		}
		r.mu.Unlock()
		close(run.done)
	}()

	attempt := 0
	reconnect := false
	for run.ctx.Err() == nil {
		ctx := run.ctx
		session, policy, pod, err := r.loadCaptureObjects(ctx, run.key)
		if err != nil {
			if run.ctx.Err() != nil {
				return
			}
			switch {
			case errors.Is(err, errCaptureSessionNotFound):
				return
			case errors.Is(err, errTargetPodNotFound):
				_ = r.setSessionStatus(context.Background(), run.key, phaseCompleted, "TargetDeleted", err.Error(), "", run)
				return
			case errors.Is(err, errCapturePolicyNotFound):
				_ = r.setSessionStatus(context.Background(), run.key, phasePending, "PolicyDeleted", "Waiting for a replacement CapturePolicy", "", run)
			default:
				_ = r.setSessionStatus(context.Background(), run.key, phaseDegraded, "KubernetesReadFailed", err.Error(), "", run)
			}
			if !r.sleepReconnect(ctx, attempt) {
				return
			}
			attempt++
			continue
		}
		if pod.Spec.HostNetwork {
			_ = r.setSessionStatus(context.Background(), run.key, phaseFailed, "HostNetworkUnsupported", errHostNetworkPod.Error(), "", run)
			return
		}
		if !hasRunningContainer(pod) {
			phase := phasePending
			if reconnect {
				phase = phaseDegraded
			}
			_ = r.setSessionStatus(context.Background(), run.key, phase, "NoRunningContainer", "Waiting for a Running target container", "", run)
			if !r.sleepReconnect(ctx, attempt) {
				return
			}
			attempt++
			continue
		}
		hash := ConfigurationHash(policy.Spec)
		run.setHash(hash)
		agent, err := r.selectReadyAgent(ctx, session.Spec.NodeName)
		if err != nil {
			phase, reason := phasePending, "AgentUnavailable"
			if reconnect {
				phase = phaseDegraded
			}
			_ = r.setSessionStatus(context.Background(), run.key, phase, reason, err.Error(), "", run)
			if !r.sleepReconnect(ctx, attempt) {
				return
			}
			attempt++
			continue
		}
		if err := r.prepareSessionGeneration(ctx, session, hash, reconnect); err != nil {
			if run.ctx.Err() != nil {
				return
			}
			_ = r.setSessionStatus(context.Background(), run.key, phaseDegraded, "GenerationUpdateFailed", err.Error(), agent.Name, run)
			attempt++
			if !r.sleepReconnect(ctx, attempt) {
				return
			}
			continue
		}
		reconnect = true
		request, err := ToCaptureRequest(policy, session, pod)
		if err != nil {
			if errors.Is(err, errNoRunningContainer) {
				reconnect = false
				_ = r.setSessionStatus(context.Background(), run.key, phasePending, "NoRunningContainer", "Waiting for a Running target container", agent.Name, run)
				if !r.sleepReconnect(ctx, attempt) {
					return
				}
				attempt++
				continue
			}
			_ = r.setSessionStatus(context.Background(), run.key, phaseFailed, "InvalidConfiguration", err.Error(), agent.Name, run)
			return
		}

		generationContext, cancelGeneration := context.WithCancel(ctx)
		run.mu.Lock()
		run.stop = nil
		run.mu.Unlock()
		stream, captureErr := r.Agent.Capture(generationContext, agent.Status.PodIP, request, func(stop AgentStopFunc) {
			run.mu.Lock()
			run.stop = stop
			run.mu.Unlock()
		})
		if captureErr != nil {
			if stream.Stop != nil {
				// The Capture RPC may have started an engine even though initial Info
				// never became trustworthy. Cleanup failure or success cannot prove
				// that pre-Info queued delivery was reconciled.
				run.markTransportLossUnknown()
				stopContext, stopCancel := context.WithTimeout(context.Background(), 10*time.Second)
				_ = stream.Stop(stopContext)
				stopCancel()
			}
			cancelGeneration()
			reason := "AgentStreamFailed"
			var incompatible *AgentCompatibilityError
			if errors.As(captureErr, &incompatible) {
				reason = "AgentIncompatible"
			}
			_ = r.setSessionStatus(context.Background(), run.key, phaseDegraded, reason, captureErr.Error(), agent.Name, run)
			if !r.sleepReconnect(ctx, attempt) {
				return
			}
			attempt++
			continue
		}
		run.mu.Lock()
		run.stop = stream.Stop
		run.mu.Unlock()
		_ = r.setSessionStatus(context.Background(), run.key, phaseRunning, "CaptureRunning", "Agent capture is active", agent.Name, run, stream.Info)
		generationStats := ingest.NewSessionStats(request.SessionID, request.Generation)
		run.startGeneration(generationStats)
		metadata := traffic.SessionMetadata{
			SessionID: request.SessionID, Namespace: session.Namespace,
			WorkloadKind: policy.Spec.WorkloadRef.Kind, WorkloadName: policy.Spec.WorkloadRef.Name,
			PodName: session.Spec.PodName, PodUID: session.Spec.PodUID, NodeName: session.Spec.NodeName,
		}
		ingestErr, streamErr := r.consumeGeneration(generationContext, cancelGeneration, run, metadata, stream, generationStats, *defaultedPolicySpec(policy.Spec).StoreRaw)
		if streamErr != nil && run.ctx.Err() == nil && !run.isStopping() {
			run.markTransportLossUnknown()
		}
		run.finishGeneration()
		if run.ctx.Err() != nil || run.isStopping() {
			return
		}
		if ingestErr != nil && !errors.Is(ingestErr, context.Canceled) && !errors.Is(ingestErr, context.DeadlineExceeded) {
			_ = r.setSessionStatus(context.Background(), run.key, phaseDegraded, "IngestionFailed", ingestErr.Error(), agent.Name, run, stream.Info)
			if !r.sleepReconnect(ctx, attempt) {
				return
			}
			attempt++
			continue
		}
		if streamErr == nil {
			streamErr = errors.New("Agent stream ended; reconnecting without backfill")
		}
		reason := "AgentStreamEnded"
		message := streamErr.Error()
		if run.snapshot().transportLossUnknown {
			reason = "AgentTransportLossUnknown"
			message += "; terminal Agent transport delivery is unknown and is not reported as reconciled zero loss"
		}
		_ = r.setSessionStatus(context.Background(), run.key, phaseDegraded, reason, message, agent.Name, run, stream.Info)
		if !r.sleepReconnect(ctx, attempt) {
			return
		}
		attempt++
	}
}

func (r *SessionReconciler) consumeGeneration(
	ctx context.Context, cancel context.CancelFunc, run *captureRun, metadata traffic.SessionMetadata,
	stream AgentStream, stats *ingest.SessionStatsHandle, storeRaw bool,
) (ingestErr, streamErr error) {
	defer cancel()
	ingestDone := make(chan error, 1)
	go func() {
		ingestDone <- r.Ingester.RunSessionWithOptions(ctx, metadata, stream.Packets, ingest.Options{
			StoreRaw: storeRaw, Stats: stats, CancelCapture: cancel, FinalFlushTimeout: 10 * time.Second,
			OnQueueDrop: func() {
				_ = r.setSessionStatus(context.Background(), run.key, phaseDegraded, "IngestionQueueFull", "Ingestion queue overflow dropped captured packets", "", run, stream.Info)
			},
		})
	}()
	statsChannel := stream.Stats
	errorChannel := stream.Err
	for ingestDone != nil || statsChannel != nil || errorChannel != nil {
		select {
		case <-run.ctx.Done():
			cancel()
		case value, ok := <-statsChannel:
			if !ok {
				statsChannel = nil
				continue
			}
			run.setAgentStats(value)
			_ = r.updateActiveStatus(context.Background(), run)
		case err, ok := <-errorChannel:
			if !ok {
				errorChannel = nil
				continue
			}
			if err != nil {
				streamErr = err
				if !expectedAgentCancellation(err) {
					// Latch the actual terminal result before controlled-stop handling can
					// hide it. Only a canonical, delivery-accounted cancellation is clean.
					run.markTransportLossUnknown()
				}
			}
		case err := <-ingestDone:
			ingestErr = err
			ingestDone = nil
			if err != nil {
				cancel()
			}
		}
	}
	return ingestErr, streamErr
}

func (r *SessionReconciler) loadCaptureObjects(ctx context.Context, key types.NamespacedName) (*kubecapv1.CaptureSession, *kubecapv1.CapturePolicy, *corev1.Pod, error) {
	session := &kubecapv1.CaptureSession{}
	if err := r.Get(ctx, key, session); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil, nil, fmt.Errorf("%w: %s", errCaptureSessionNotFound, key)
		}
		return nil, nil, nil, err
	}
	policy := &kubecapv1.CapturePolicy{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: key.Namespace, Name: session.Spec.PolicyRef}, policy); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil, nil, fmt.Errorf("%w: %s/%s", errCapturePolicyNotFound, key.Namespace, session.Spec.PolicyRef)
		}
		return nil, nil, nil, err
	}
	pod := &corev1.Pod{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: key.Namespace, Name: session.Spec.PodName}, pod); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil, nil, fmt.Errorf("%w: %s/%s", errTargetPodNotFound, key.Namespace, session.Spec.PodName)
		}
		return nil, nil, nil, err
	}
	return session, policy, pod, nil
}

func (r *SessionReconciler) selectReadyAgent(ctx context.Context, nodeName string) (*corev1.Pod, error) {
	pods := &corev1.PodList{}
	var options []client.ListOption
	if r.AgentNamespace != "" {
		options = append(options, client.InNamespace(r.AgentNamespace))
	}
	if err := r.List(ctx, pods, options...); err != nil {
		return nil, fmt.Errorf("list Agent Pods: %w", err)
	}
	matches := make([]*corev1.Pod, 0)
	for i := range pods.Items {
		pod := &pods.Items[i]
		if pod.Spec.NodeName != nodeName || pod.Status.Phase != corev1.PodRunning || pod.Status.PodIP == "" || pod.DeletionTimestamp != nil || !isAgentPod(pod) {
			continue
		}
		ready := false
		for _, condition := range pod.Status.Conditions {
			if condition.Type == corev1.PodReady && condition.Status == corev1.ConditionTrue {
				ready = true
				break
			}
		}
		if ready {
			matches = append(matches, pod)
		}
	}
	if len(matches) == 0 {
		return nil, fmt.Errorf("no Ready Agent is available on node %q", nodeName)
	}
	sort.Slice(matches, func(i, j int) bool {
		if matches[i].Namespace != matches[j].Namespace {
			return matches[i].Namespace < matches[j].Namespace
		}
		return matches[i].Name < matches[j].Name
	})
	return matches[0], nil
}

func isAgentPod(pod *corev1.Pod) bool {
	labels := pod.Labels
	return labels["app.kubernetes.io/name"] == "kubecap-agent" ||
		labels["app.kubernetes.io/component"] == "agent" && labels["app.kubernetes.io/part-of"] == "kubecap" ||
		labels["app"] == "kubecap-agent"
}

func hasRunningContainer(pod *corev1.Pod) bool {
	for _, status := range pod.Status.ContainerStatuses {
		if status.State.Running != nil && status.ContainerID != "" {
			return true
		}
	}
	return false
}

func (r *SessionReconciler) reconnectDurations() (time.Duration, time.Duration) {
	minimum, maximum := r.ReconnectMin, r.ReconnectMax
	if minimum <= 0 {
		minimum = defaultReconnectMin
	}
	if maximum < minimum {
		maximum = defaultReconnectMax
		if maximum < minimum {
			maximum = minimum
		}
	}
	return minimum, maximum
}

func (r *SessionReconciler) sleepReconnect(ctx context.Context, attempt int) bool {
	minimum, maximum := r.reconnectDurations()
	return sleepReconnect(ctx, attempt, minimum, maximum)
}

func sleepReconnect(ctx context.Context, attempt int, minimum, maximum time.Duration) bool {
	base := minimum
	for i := 0; i < attempt && base < maximum; i++ {
		if base > maximum/2 {
			base = maximum
			break
		}
		base *= 2
	}
	if base > maximum {
		base = maximum
	}
	jitterRange := base / 2
	delay := base - jitterRange
	if jitterRange > 0 {
		delay += time.Duration(rand.Int63n(int64(jitterRange) + 1))
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (r *SessionReconciler) setSessionStatus(ctx context.Context, key types.NamespacedName, phase, reason, message, agentName string, run *captureRun, info ...capture.Info) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		session := &kubecapv1.CaptureSession{}
		if err := r.Get(ctx, key, session); err != nil {
			if apierrors.IsNotFound(err) {
				return nil
			}
			return err
		}
		session.Status.Phase = phase
		if agentName != "" {
			session.Status.AgentName = agentName
		}
		if len(info) > 0 {
			session.Status.CaptureMode = string(info[0].Mode)
			session.Status.FallbackReason = info[0].FallbackReason
		}
		if run != nil {
			counters := run.snapshot()
			session.Status.Received = counters.received
			session.Status.Written = counters.written
			session.Status.Dropped = counters.dropped
			session.Status.TransportLossUnknown = counters.transportLossUnknown
		} else if counters, ok := r.pendingCounters(key); ok {
			session.Status.Received = counters.received
			session.Status.Written = counters.written
			session.Status.Dropped = counters.dropped
			session.Status.TransportLossUnknown = counters.transportLossUnknown
		}
		ready := metav1.ConditionFalse
		if phase == phaseRunning {
			ready = metav1.ConditionTrue
		}
		setCondition(&session.Status.Conditions, metav1.Condition{
			Type: conditionReady, Status: ready, Reason: reason, Message: message, ObservedGeneration: session.Generation,
		})
		if err := r.Status().Update(ctx, session); err != nil {
			return err
		}
		if phase == phaseCompleted || phase == phaseFailed {
			r.clearPending(key)
		}
		return nil
	})
}

func (r *SessionReconciler) updateActiveStatus(ctx context.Context, run *captureRun) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		session := &kubecapv1.CaptureSession{}
		if err := r.Get(ctx, run.key, session); err != nil {
			if apierrors.IsNotFound(err) {
				return nil
			}
			return err
		}
		counters := run.snapshot()
		session.Status.Received = counters.received
		session.Status.Written = counters.written
		session.Status.Dropped = counters.dropped
		session.Status.TransportLossUnknown = counters.transportLossUnknown
		return r.Status().Update(ctx, session)
	})
}

func (r *SessionReconciler) activeRun(key types.NamespacedName) *captureRun {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.runs[key]
}

func (r *SessionReconciler) stopActive(key types.NamespacedName) {
	run := r.activeRun(key)
	if run != nil {
		r.stopRun(run)
	}
}

func (r *SessionReconciler) stopRun(run *captureRun) {
	run.mu.Lock()
	run.stopping = true
	stop := run.stop
	run.mu.Unlock()
	if stop != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if err := stop(ctx); err != nil {
			run.markTransportLossUnknown()
		}
		cancel()
	}
	// Keep the capture RPC alive until controlled remote cleanup has completed;
	// only then cancel local channels and await the final ingestion flush.
	run.cancel()
	<-run.done
}

func (r *SessionReconciler) stopAndGetRun(key types.NamespacedName) *captureRun {
	run := r.activeRun(key)
	if run != nil {
		r.stopRun(run)
	}
	return run
}

func (r *SessionReconciler) stopAll() {
	r.reconcileMu.Lock()
	defer r.reconcileMu.Unlock()
	r.mu.Lock()
	runs := make([]*captureRun, 0, len(r.runs))
	for _, run := range r.runs {
		runs = append(runs, run)
	}
	r.mu.Unlock()
	var workers sync.WaitGroup
	workers.Add(len(runs))
	for _, run := range runs {
		go func() {
			defer workers.Done()
			r.stopRun(run)
		}()
	}
	workers.Wait()
}

func (r *captureRun) hash() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.configHash
}

func (r *captureRun) setHash(hash string) {
	r.mu.Lock()
	r.configHash = hash
	r.mu.Unlock()
}

func (r *captureRun) startGeneration(stats *ingest.SessionStatsHandle) {
	r.mu.Lock()
	r.current = stats
	r.agentStats = capture.Stats{}
	r.hasAgentStats = false
	r.mu.Unlock()
}

func (r *captureRun) setAgentStats(stats capture.Stats) {
	r.mu.Lock()
	r.agentStats = stats
	r.hasAgentStats = true
	r.mu.Unlock()
}

func (r *captureRun) finishGeneration() {
	r.mu.Lock()
	r.totals = r.countersLocked()
	r.current = nil
	r.agentStats = capture.Stats{}
	r.hasAgentStats = false
	r.mu.Unlock()
}

func (r *captureRun) markTransportLossUnknown() {
	r.mu.Lock()
	r.unknownLoss = true
	r.mu.Unlock()
}

func (r *captureRun) isStopping() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stopping
}

func (r *captureRun) snapshot() sessionCounters {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.countersLocked()
}

func (r *captureRun) countersLocked() sessionCounters {
	counters := r.totals
	counters.transportLossUnknown = counters.transportLossUnknown || r.unknownLoss
	if r.current == nil {
		return counters
	}
	current := r.current.Snapshot()
	agentDropped := uint64(0)
	if r.hasAgentStats {
		agentDropped = r.agentStats.RateDropped + r.agentStats.RingBufferDropped + r.agentStats.QueueDropped
	}
	received := current.Received + agentDropped
	if r.hasAgentStats && r.agentStats.Received > received {
		received = r.agentStats.Received
	}
	counters.received += received
	counters.written += current.Persisted
	counters.dropped += current.Dropped + agentDropped
	return counters
}

func (r *SessionReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if err := mgr.Add(manager.RunnableFunc(func(ctx context.Context) error {
		r.mu.Lock()
		if r.Context == nil {
			r.Context = ctx
		}
		r.mu.Unlock()
		<-ctx.Done()
		r.stopAll()
		return nil
	})); err != nil {
		return err
	}
	return builder.ControllerManagedBy(mgr).
		For(&kubecapv1.CaptureSession{}).
		Watches(&corev1.Pod{}, handler.EnqueueRequestsFromMapFunc(r.sessionRequestsForPod)).
		Watches(&kubecapv1.CapturePolicy{}, handler.EnqueueRequestsFromMapFunc(r.sessionRequestsForPolicy)).
		WithOptions(ctrlcontroller.Options{MaxConcurrentReconciles: 1}).
		Complete(r)
}

func (r *SessionReconciler) sessionRequestsForPolicy(ctx context.Context, object client.Object) []ctrl.Request {
	sessions := &kubecapv1.CaptureSessionList{}
	if err := r.List(ctx, sessions, client.InNamespace(object.GetNamespace())); err != nil {
		return nil
	}
	var requests []ctrl.Request
	for _, session := range sessions.Items {
		if session.Spec.PolicyRef == object.GetName() {
			requests = append(requests, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: session.Namespace, Name: session.Name}})
		}
	}
	return requests
}

func (r *SessionReconciler) sessionRequestsForPod(ctx context.Context, object client.Object) []ctrl.Request {
	pod, ok := object.(*corev1.Pod)
	if !ok {
		return nil
	}
	sessions := &kubecapv1.CaptureSessionList{}
	if err := r.List(ctx, sessions); err != nil {
		return nil
	}
	var requests []ctrl.Request
	agentPod := isAgentPod(pod)
	for _, session := range sessions.Items {
		if agentPod && session.Spec.NodeName == pod.Spec.NodeName || !agentPod && session.Namespace == pod.Namespace && session.Spec.PodName == pod.Name {
			requests = append(requests, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: session.Namespace, Name: session.Name}})
		}
	}
	return requests
}
