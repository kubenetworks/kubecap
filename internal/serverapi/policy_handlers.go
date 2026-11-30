package serverapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"

	kubecapv1 "github.com/kubenetworks/kubecap/api/kubecap/v1alpha1"
	"github.com/kubenetworks/kubecap/internal/auth"
	appsv1 "k8s.io/api/apps/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"
)

const maxPolicyBody = 1 << 20

type policyDTO struct {
	Metadata metav1.ObjectMeta           `json:"metadata,omitempty"`
	Spec     kubecapv1.CapturePolicySpec `json:"spec"`
}

func (r *Router) listPolicies(w http.ResponseWriter, req *http.Request) {
	namespace := req.URL.Query().Get("namespace")
	if !r.authorize(w, req, namespace, auth.VerbViewTraffic) || !r.kubernetesAvailable(w) {
		return
	}
	var policies kubecapv1.CapturePolicyList
	if err := r.deps.Kubernetes.List(req.Context(), &policies, ctrlclient.InNamespace(namespace)); err != nil {
		writeError(w, http.StatusServiceUnavailable, "could not list capture policies")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policies": policies.Items})
}

func (r *Router) createPolicy(w http.ResponseWriter, req *http.Request) {
	if !r.requireMutation(w, req) {
		return
	}
	input, err := decodePolicy(w, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	namespace, err := policyNamespace(req, input.Metadata.Namespace)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !r.authorize(w, req, namespace, auth.VerbCapture) || !r.kubernetesAvailable(w) {
		return
	}
	if err := validatePolicyNames(input.Metadata.Name, namespace); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	input.Spec.ApplyDefaults()
	if err := validatePolicySpec(input.Spec); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	policy := &kubecapv1.CapturePolicy{
		TypeMeta:   metav1.TypeMeta{APIVersion: kubecapv1.SchemeGroupVersion.String(), Kind: "CapturePolicy"},
		ObjectMeta: metav1.ObjectMeta{Name: input.Metadata.Name, Namespace: namespace},
		Spec:       input.Spec,
	}
	if err := r.deps.Kubernetes.Create(req.Context(), policy); err != nil {
		r.writeKubernetesError(w, err, "could not create capture policy")
		return
	}
	p := requestPrincipal(req)
	r.deps.Audit.PolicyChange(p.identity.Username, namespace, policy.Name, "create")
	writeJSON(w, http.StatusCreated, policy)
}

func (r *Router) updatePolicy(w http.ResponseWriter, req *http.Request) {
	if !r.requireMutation(w, req) {
		return
	}
	namespace := req.URL.Query().Get("namespace")
	name := req.PathValue("name")
	if !r.authorize(w, req, namespace, auth.VerbCapture) || !r.kubernetesAvailable(w) {
		return
	}
	if err := validatePolicyNames(name, namespace); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	input, err := decodePolicy(w, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var policy kubecapv1.CapturePolicy
	if err := r.deps.Kubernetes.Get(req.Context(), types.NamespacedName{Namespace: namespace, Name: name}, &policy); err != nil {
		r.writeKubernetesError(w, err, "could not read capture policy")
		return
	}
	updated := policy.DeepCopy()
	updated.Spec = input.Spec
	updated.Spec.ApplyDefaults()
	if err := kubecapv1.ValidateCapturePolicyUpdate(&policy, updated); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := validatePolicySpec(updated.Spec); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := r.deps.Kubernetes.Update(req.Context(), updated); err != nil {
		r.writeKubernetesError(w, err, "could not update capture policy")
		return
	}
	p := requestPrincipal(req)
	r.deps.Audit.PolicyChange(p.identity.Username, namespace, name, "update")
	writeJSON(w, http.StatusOK, updated)
}

func (r *Router) deletePolicy(w http.ResponseWriter, req *http.Request) {
	if !r.requireMutation(w, req) {
		return
	}
	namespace := req.URL.Query().Get("namespace")
	name := req.PathValue("name")
	if !r.authorize(w, req, namespace, auth.VerbCapture) || !r.kubernetesAvailable(w) {
		return
	}
	if err := validatePolicyNames(name, namespace); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	policy := &kubecapv1.CapturePolicy{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace}}
	if err := r.deps.Kubernetes.Delete(req.Context(), policy); err != nil {
		r.writeKubernetesError(w, err, "could not delete capture policy")
		return
	}
	p := requestPrincipal(req)
	r.deps.Audit.PolicyChange(p.identity.Username, namespace, name, "delete")
	w.WriteHeader(http.StatusNoContent)
}

func (r *Router) listSessions(w http.ResponseWriter, req *http.Request) {
	namespace := req.URL.Query().Get("namespace")
	if !r.authorize(w, req, namespace, auth.VerbViewTraffic) || !r.kubernetesAvailable(w) {
		return
	}
	var sessions kubecapv1.CaptureSessionList
	if err := r.deps.Kubernetes.List(req.Context(), &sessions, ctrlclient.InNamespace(namespace)); err != nil {
		writeError(w, http.StatusServiceUnavailable, "could not list capture sessions")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": sessions.Items})
}

func (r *Router) listWorkloads(w http.ResponseWriter, req *http.Request) {
	namespace := req.URL.Query().Get("namespace")
	if !r.authorize(w, req, namespace, auth.VerbViewTraffic) || !r.kubernetesAvailable(w) {
		return
	}
	var deployments appsv1.DeploymentList
	if err := r.deps.Kubernetes.List(req.Context(), &deployments, ctrlclient.InNamespace(namespace)); err != nil {
		writeError(w, http.StatusServiceUnavailable, "could not list Deployments")
		return
	}
	var statefulSets appsv1.StatefulSetList
	if err := r.deps.Kubernetes.List(req.Context(), &statefulSets, ctrlclient.InNamespace(namespace)); err != nil {
		writeError(w, http.StatusServiceUnavailable, "could not list StatefulSets")
		return
	}
	type workload struct {
		Kind      string `json:"kind"`
		Namespace string `json:"namespace"`
		Name      string `json:"name"`
	}
	workloads := make([]workload, 0, len(deployments.Items)+len(statefulSets.Items))
	for _, item := range deployments.Items {
		workloads = append(workloads, workload{Kind: "Deployment", Namespace: namespace, Name: item.Name})
	}
	for _, item := range statefulSets.Items {
		workloads = append(workloads, workload{Kind: "StatefulSet", Namespace: namespace, Name: item.Name})
	}
	writeJSON(w, http.StatusOK, map[string]any{"workloads": workloads})
}

func decodePolicy(w http.ResponseWriter, req *http.Request) (policyDTO, error) {
	var input policyDTO
	decoder := json.NewDecoder(http.MaxBytesReader(w, req.Body, maxPolicyBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		return policyDTO{}, fmt.Errorf("invalid policy JSON")
	}
	if err := requireJSONEOF(decoder); err != nil {
		return policyDTO{}, fmt.Errorf("policy body must contain one JSON object")
	}
	return input, nil
}

func requireJSONEOF(decoder *json.Decoder) error {
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return fmt.Errorf("unexpected trailing JSON")
	}
	return nil
}

func policyNamespace(req *http.Request, bodyNamespace string) (string, error) {
	queryNamespace := req.URL.Query().Get("namespace")
	if queryNamespace != "" && bodyNamespace != "" && queryNamespace != bodyNamespace {
		return "", fmt.Errorf("request and body namespaces differ")
	}
	if queryNamespace != "" {
		return queryNamespace, nil
	}
	return bodyNamespace, nil
}

func validatePolicyNames(name, namespace string) error {
	if problems := validation.IsDNS1123Subdomain(name); len(problems) != 0 {
		return fmt.Errorf("invalid policy name: %s", strings.Join(problems, ", "))
	}
	if problems := validation.IsDNS1123Label(namespace); len(problems) != 0 {
		return fmt.Errorf("invalid namespace: %s", strings.Join(problems, ", "))
	}
	return nil
}

func validatePolicySpec(spec kubecapv1.CapturePolicySpec) error {
	if spec.WorkloadRef.Name == "" || (spec.WorkloadRef.Kind != "Deployment" && spec.WorkloadRef.Kind != "StatefulSet") {
		return fmt.Errorf("spec.workloadRef must name a Deployment or StatefulSet")
	}
	switch spec.CaptureMode {
	case "auto", "ebpf", "libpcap":
	default:
		return fmt.Errorf("spec.captureMode is invalid")
	}
	if spec.SnapLen == nil || spec.StoreRaw == nil {
		return fmt.Errorf("policy defaults were not applied")
	}
	if *spec.SnapLen != 0 && *spec.SnapLen < 64 || int64(*spec.SnapLen) > math.MaxUint32 {
		return fmt.Errorf("spec.snapLen must be 0 or between 64 and uint32 maximum")
	}
	if spec.MaxPacketsPerSecond == 0 || spec.MaxBytesPerSecond == 0 {
		return fmt.Errorf("capture limits must be positive")
	}
	return nil
}

func (r *Router) kubernetesAvailable(w http.ResponseWriter) bool {
	if r.deps.Kubernetes == nil {
		writeError(w, http.StatusServiceUnavailable, "Kubernetes client unavailable")
		return false
	}
	return true
}

func (r *Router) writeKubernetesError(w http.ResponseWriter, err error, message string) {
	switch {
	case apierrors.IsNotFound(err):
		writeError(w, http.StatusNotFound, "capture policy not found")
	case apierrors.IsAlreadyExists(err):
		writeError(w, http.StatusConflict, "capture policy already exists")
	case apierrors.IsConflict(err):
		writeError(w, http.StatusConflict, "capture policy changed; retry the update")
	case apierrors.IsInvalid(err), apierrors.IsBadRequest(err):
		writeError(w, http.StatusBadRequest, message)
	default:
		writeError(w, http.StatusServiceUnavailable, message)
	}
}
