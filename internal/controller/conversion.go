package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	kubecapv1 "github.com/kubenetworks/kubecap/api/kubecap/v1alpha1"
	"github.com/kubenetworks/kubecap/internal/capture"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	configHashAnnotation       = "kubecap.io/config-hash"
	configGenerationAnnotation = "kubecap.io/config-generation"
)

var (
	errHostNetworkPod     = errors.New("hostNetwork Pods are unsupported")
	errNoRunningContainer = errors.New("no Running target container")
)

// advanceGeneration also repairs a metadata-only rollover. The generation
// annotation records intent; status generation records completed persistence.
func advanceGeneration(session *kubecapv1.CaptureSession, hash string) bool {
	return planGeneration(session, hash, false)
}

func planGeneration(session *kubecapv1.CaptureSession, hash string, reconnect bool) bool {
	annotations := session.Annotations
	oldHash := annotations[configHashAnnotation]
	recordedGeneration, recorded := parseRecordedGeneration(annotations[configGenerationAnnotation])
	persistedGeneration := session.Status.Generation
	desiredGeneration := persistedGeneration

	switch {
	case oldHash != hash:
		// Reuse an already persisted intent whose status write failed, even if
		// the configuration changed again before that write could be repaired.
		if recorded && recordedGeneration > persistedGeneration {
			desiredGeneration = recordedGeneration
		} else {
			desiredGeneration = persistedGeneration + 1
		}
	case reconnect && !(recorded && recordedGeneration > persistedGeneration):
		desiredGeneration = persistedGeneration + 1
	case recorded && recordedGeneration > persistedGeneration:
		desiredGeneration = recordedGeneration
	}

	changed := oldHash != hash || annotations[configGenerationAnnotation] != strconv.FormatUint(desiredGeneration, 10) || persistedGeneration != desiredGeneration
	if !changed {
		return false
	}
	if session.Annotations == nil {
		session.Annotations = map[string]string{}
	}
	session.Status.Generation = desiredGeneration
	session.Annotations[configHashAnnotation] = hash
	session.Annotations[configGenerationAnnotation] = strconv.FormatUint(desiredGeneration, 10)
	return true
}

func parseRecordedGeneration(value string) (uint64, bool) {
	generation, err := strconv.ParseUint(value, 10, 64)
	return generation, err == nil
}

// ConfigurationHash covers the complete defaulted policy spec. In particular,
// explicit zero and false values remain different from their defaulted peers.
func ConfigurationHash(spec kubecapv1.CapturePolicySpec) string {
	specCopy := defaultedPolicySpec(spec)
	encoded, _ := json.Marshal(specCopy)
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:])
}

func defaultedPolicySpec(spec kubecapv1.CapturePolicySpec) kubecapv1.CapturePolicySpec {
	copy := spec
	copy.ApplyDefaults()
	copy.Filter.Protocols = append([]string(nil), copy.Filter.Protocols...)
	copy.Filter.SourceCIDRs = append([]string(nil), copy.Filter.SourceCIDRs...)
	copy.Filter.DestinationCIDRs = append([]string(nil), copy.Filter.DestinationCIDRs...)
	copy.Filter.SourcePorts = append([]kubecapv1.PortRange(nil), copy.Filter.SourcePorts...)
	copy.Filter.DestinationPorts = append([]kubecapv1.PortRange(nil), copy.Filter.DestinationPorts...)
	return copy
}

func ToCaptureRequest(policy *kubecapv1.CapturePolicy, session *kubecapv1.CaptureSession, pod *corev1.Pod) (capture.Request, error) {
	if policy == nil || session == nil || pod == nil {
		return capture.Request{}, fmt.Errorf("policy, session and Pod are required")
	}
	if pod.Spec.HostNetwork {
		return capture.Request{}, errHostNetworkPod
	}
	if session.Spec.PodUID != "" && pod.UID != "" && session.Spec.PodUID != string(pod.UID) {
		return capture.Request{}, fmt.Errorf("session Pod UID %q does not match Pod UID %q", session.Spec.PodUID, pod.UID)
	}
	containerID := ""
	for _, status := range pod.Status.ContainerStatuses {
		if status.State.Running != nil && status.ContainerID != "" {
			containerID = status.ContainerID
			break
		}
	}
	if containerID == "" {
		return capture.Request{}, fmt.Errorf("%w in Pod %s/%s", errNoRunningContainer, pod.Namespace, pod.Name)
	}

	spec := defaultedPolicySpec(policy.Spec)
	// StoreRaw is a persistence setting rather than an Agent capture setting.
	// Dereference it after defaulting and retain it in ConfigurationHash; the
	// versioned Agent protocol deliberately has no StoreRaw field.
	storeRaw := *spec.StoreRaw
	_ = storeRaw
	podUID := session.Spec.PodUID
	if podUID == "" {
		podUID = string(pod.UID)
	}
	request := capture.Request{
		SessionID: session.Status.SessionID, Generation: session.Status.Generation,
		PodUID: podUID, ContainerID: containerID,
		Mode: capture.Mode(spec.CaptureMode), Interface: spec.Interface,
		Filter: capture.Filter{
			Protocols:        append([]string(nil), spec.Filter.Protocols...),
			SourceCIDRs:      append([]string(nil), spec.Filter.SourceCIDRs...),
			DestinationCIDRs: append([]string(nil), spec.Filter.DestinationCIDRs...),
			SourcePorts:      convertPortRanges(spec.Filter.SourcePorts),
			DestinationPorts: convertPortRanges(spec.Filter.DestinationPorts),
		},
		BPFFilter: spec.BPFFilter, SnapLen: *spec.SnapLen,
		MaxPacketsPerSecond: spec.MaxPacketsPerSecond, MaxBytesPerSecond: spec.MaxBytesPerSecond,
		HostNetwork: pod.Spec.HostNetwork, ConfigurationVersion: ConfigurationHash(policy.Spec),
	}
	return request, capture.ValidateRequest(request)
}

func convertPortRanges(ranges []kubecapv1.PortRange) []capture.PortRange {
	converted := make([]capture.PortRange, len(ranges))
	for i, value := range ranges {
		converted[i] = capture.PortRange{First: value.First, Last: value.Last}
	}
	return converted
}

func resolveWorkloadOwner(c client.Client, pod *corev1.Pod) (kubecapv1.WorkloadRef, error) {
	if pod == nil {
		return kubecapv1.WorkloadRef{}, fmt.Errorf("Pod is required")
	}
	owner := metav1.GetControllerOf(pod)
	if owner == nil {
		return kubecapv1.WorkloadRef{}, fmt.Errorf("Pod %s/%s has no controlling workload", pod.Namespace, pod.Name)
	}
	switch owner.Kind {
	case "StatefulSet":
		return kubecapv1.WorkloadRef{Kind: owner.Kind, Name: owner.Name}, nil
	case "ReplicaSet":
		replicaSet := &appsv1.ReplicaSet{}
		if err := c.Get(context.Background(), types.NamespacedName{Namespace: pod.Namespace, Name: owner.Name}, replicaSet); err != nil {
			return kubecapv1.WorkloadRef{}, fmt.Errorf("resolve ReplicaSet %s/%s: %w", pod.Namespace, owner.Name, err)
		}
		deployment := metav1.GetControllerOf(replicaSet)
		if deployment == nil || deployment.Kind != "Deployment" {
			return kubecapv1.WorkloadRef{}, fmt.Errorf("ReplicaSet %s/%s has no controlling Deployment", pod.Namespace, pod.Name)
		}
		return kubecapv1.WorkloadRef{Kind: "Deployment", Name: deployment.Name}, nil
	default:
		return kubecapv1.WorkloadRef{}, fmt.Errorf("unsupported Pod owner kind %q", owner.Kind)
	}
}
