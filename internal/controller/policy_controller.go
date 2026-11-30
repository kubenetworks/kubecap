package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"reflect"
	"sort"
	"strings"

	"github.com/google/uuid"
	kubecapv1 "github.com/kubenetworks/kubecap/api/kubecap/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
)

const (
	conditionConflict = "Conflict"
	phasePending      = "Pending"
)

type PolicyReconciler struct {
	client.Client
	Scheme *runtime.Scheme
}

func (r *PolicyReconciler) Reconcile(ctx context.Context, request ctrl.Request) (ctrl.Result, error) {
	policies := &kubecapv1.CapturePolicyList{}
	if err := r.List(ctx, policies, client.InNamespace(request.Namespace)); err != nil {
		return ctrl.Result{}, err
	}
	var requested *kubecapv1.CapturePolicy
	for i := range policies.Items {
		if policies.Items[i].Name == request.Name {
			requested = &policies.Items[i]
			break
		}
	}
	if requested == nil {
		return ctrl.Result{}, nil
	}
	if err := r.reconcileConflicts(ctx, policies.Items); err != nil {
		return ctrl.Result{}, err
	}
	if oldestPolicy(policies.Items, requested.Spec.WorkloadRef) != requested.Name {
		return ctrl.Result{}, nil
	}

	pods := &corev1.PodList{}
	if err := r.List(ctx, pods, client.InNamespace(request.Namespace)); err != nil {
		return ctrl.Result{}, err
	}
	sessions := &kubecapv1.CaptureSessionList{}
	if err := r.List(ctx, sessions, client.InNamespace(request.Namespace)); err != nil {
		return ctrl.Result{}, err
	}
	existing := make(map[string]*kubecapv1.CaptureSession)
	for i := range sessions.Items {
		session := &sessions.Items[i]
		existing[session.Spec.PodUID] = session
	}
	for i := range pods.Items {
		pod := &pods.Items[i]
		if pod.DeletionTimestamp != nil || pod.UID == "" {
			continue
		}
		owner, err := resolveWorkloadOwner(r.Client, pod)
		if err != nil || owner != requested.Spec.WorkloadRef {
			continue
		}
		key := string(pod.UID)
		if session := existing[key]; session != nil {
			if session.Spec.PolicyRef != requested.Name {
				session.Spec.PolicyRef = requested.Name
				if session.Labels == nil {
					session.Labels = map[string]string{}
				}
				session.Labels["kubecap.io/policy"] = requested.Name
				owners := make([]metav1.OwnerReference, 0, len(session.OwnerReferences))
				for _, owner := range session.OwnerReferences {
					if owner.Controller == nil || !*owner.Controller {
						owners = append(owners, owner)
					}
				}
				session.OwnerReferences = owners
				if r.Scheme != nil {
					if err := controllerutil.SetControllerReference(requested, session, r.Scheme); err != nil {
						return ctrl.Result{}, err
					}
				}
				if err := r.Update(ctx, session); err != nil {
					return ctrl.Result{}, fmt.Errorf("handoff Session for Pod %s: %w", pod.UID, err)
				}
			}
			if err := r.initializeSession(ctx, session); err != nil {
				return ctrl.Result{}, err
			}
			continue
		}
		session := &kubecapv1.CaptureSession{
			ObjectMeta: metav1.ObjectMeta{
				Name: captureSessionName(requested.Name, string(pod.UID)), Namespace: pod.Namespace,
				Labels: map[string]string{"kubecap.io/policy": requested.Name, "kubecap.io/pod-uid": string(pod.UID)},
			},
			Spec: kubecapv1.CaptureSessionSpec{
				PolicyRef: requested.Name, PodUID: string(pod.UID), PodName: pod.Name, NodeName: pod.Spec.NodeName,
			},
		}
		if r.Scheme != nil {
			if err := controllerutil.SetControllerReference(requested, session, r.Scheme); err != nil {
				return ctrl.Result{}, err
			}
		}
		if err := r.Create(ctx, session); err != nil {
			if !apierrors.IsAlreadyExists(err) {
				return ctrl.Result{}, fmt.Errorf("create CaptureSession for Pod %s: %w", pod.UID, err)
			}
			if err := r.Get(ctx, client.ObjectKeyFromObject(session), session); err != nil {
				return ctrl.Result{}, err
			}
		}
		if err := r.initializeSession(ctx, session); err != nil {
			return ctrl.Result{}, err
		}
	}
	return ctrl.Result{}, nil
}

func (r *PolicyReconciler) initializeSession(ctx context.Context, session *kubecapv1.CaptureSession) error {
	if session.Status.SessionID != "" && session.Status.Phase != "" {
		return nil
	}
	if session.Status.SessionID == "" {
		session.Status.SessionID = uuid.NewString()
	}
	session.Status.Phase = phasePending
	setCondition(&session.Status.Conditions, metav1.Condition{
		Type: conditionReady, Status: metav1.ConditionFalse, Reason: "SessionPending",
		Message: "Waiting for a same-node Ready Agent", ObservedGeneration: session.Generation,
	})
	return r.Status().Update(ctx, session)
}

func (r *PolicyReconciler) reconcileConflicts(ctx context.Context, policies []kubecapv1.CapturePolicy) error {
	for i := range policies {
		policy := &policies[i]
		oldest := oldestPolicy(policies, policy.Spec.WorkloadRef)
		condition := metav1.Condition{
			Type: conditionConflict, Status: metav1.ConditionFalse, Reason: "WorkloadSelected",
			Message: "This is the oldest policy for the workload", ObservedGeneration: policy.Generation,
		}
		if oldest != policy.Name {
			condition.Status = metav1.ConditionTrue
			condition.Reason = "WorkloadConflict"
			condition.Message = fmt.Sprintf("Older CapturePolicy %q owns this workload", oldest)
		}
		before := append([]metav1.Condition(nil), policy.Status.Conditions...)
		setCondition(&policy.Status.Conditions, condition)
		if reflect.DeepEqual(before, policy.Status.Conditions) {
			continue
		}
		if err := r.Status().Update(ctx, policy); err != nil {
			return fmt.Errorf("update CapturePolicy %s conflict status: %w", policy.Name, err)
		}
	}
	return nil
}

func oldestPolicy(policies []kubecapv1.CapturePolicy, workload kubecapv1.WorkloadRef) string {
	matches := make([]kubecapv1.CapturePolicy, 0, len(policies))
	for _, policy := range policies {
		if policy.DeletionTimestamp == nil && policy.Spec.WorkloadRef == workload {
			matches = append(matches, policy)
		}
	}
	if len(matches) == 0 {
		return ""
	}
	sort.Slice(matches, func(i, j int) bool {
		left, right := matches[i].CreationTimestamp.Time, matches[j].CreationTimestamp.Time
		if !left.Equal(right) {
			return left.Before(right)
		}
		return matches[i].Name < matches[j].Name
	})
	return matches[0].Name
}

func captureSessionName(policyName, podUID string) string {
	name := strings.ToLower(policyName + "-" + podUID)
	var normalized strings.Builder
	for _, r := range name {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' {
			normalized.WriteRune(r)
		} else {
			normalized.WriteByte('-')
		}
	}
	name = strings.Trim(normalized.String(), "-")
	if len(name) <= 253 && name != "" {
		return name
	}
	digest := sha256.Sum256([]byte(policyName + "/" + podUID))
	if len(name) > 220 {
		name = strings.Trim(name[:220], "-")
	}
	if name == "" {
		name = "capture"
	}
	return name + "-" + hex.EncodeToString(digest[:])[:16]
}

func (r *PolicyReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.Scheme == nil {
		r.Scheme = mgr.GetScheme()
	}
	return builder.ControllerManagedBy(mgr).
		For(&kubecapv1.CapturePolicy{}).
		Watches(&corev1.Pod{}, handler.EnqueueRequestsFromMapFunc(r.policyRequestsForPod)).
		Watches(&kubecapv1.CapturePolicy{}, handler.EnqueueRequestsFromMapFunc(r.policyRequestsForPolicy)).
		Complete(r)
}

func (r *PolicyReconciler) policyRequestsForPolicy(ctx context.Context, object client.Object) []ctrl.Request {
	policy, ok := object.(*kubecapv1.CapturePolicy)
	if !ok {
		return nil
	}
	policies := &kubecapv1.CapturePolicyList{}
	if err := r.List(ctx, policies, client.InNamespace(policy.Namespace)); err != nil {
		return nil
	}
	var requests []ctrl.Request
	for _, candidate := range policies.Items {
		if candidate.Spec.WorkloadRef == policy.Spec.WorkloadRef {
			requests = append(requests, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: candidate.Namespace, Name: candidate.Name}})
		}
	}
	return requests
}

func (r *PolicyReconciler) policyRequestsForPod(ctx context.Context, object client.Object) []ctrl.Request {
	pod, ok := object.(*corev1.Pod)
	if !ok {
		return nil
	}
	owner, err := resolveWorkloadOwner(r.Client, pod)
	if err != nil {
		return nil
	}
	policies := &kubecapv1.CapturePolicyList{}
	if err := r.List(ctx, policies, client.InNamespace(pod.Namespace)); err != nil {
		return nil
	}
	var requests []ctrl.Request
	for _, policy := range policies.Items {
		if policy.Spec.WorkloadRef == owner {
			requests = append(requests, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: policy.Namespace, Name: policy.Name}})
		}
	}
	return requests
}

func setCondition(conditions *[]metav1.Condition, condition metav1.Condition) {
	if condition.LastTransitionTime.IsZero() {
		condition.LastTransitionTime = metav1.Now()
	}
	meta.SetStatusCondition(conditions, condition)
}
