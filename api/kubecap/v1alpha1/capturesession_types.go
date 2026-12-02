package v1alpha1

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

type CaptureSessionSpec struct {
	PolicyRef string `json:"policyRef"`
	PodUID    string `json:"podUID"`
	PodName   string `json:"podName"`
	NodeName  string `json:"nodeName"`
}

type CaptureSessionStatus struct {
	Phase          string `json:"phase,omitempty"`
	SessionID      string `json:"sessionID,omitempty"`
	AgentName      string `json:"agentName,omitempty"`
	CaptureMode    string `json:"captureMode,omitempty"`
	FallbackReason string `json:"fallbackReason,omitempty"`
	Generation     uint64 `json:"generation,omitempty"`
	Received       uint64 `json:"received,omitempty"`
	Written        uint64 `json:"written,omitempty"`
	Dropped        uint64 `json:"dropped,omitempty"`
	// TransportLossUnknown distinguishes an uncontrolled disconnect from a
	// reconciled zero-loss capture; numeric counters cannot account for packets
	// whose terminal Agent delivery was unknowable.
	TransportLossUnknown bool               `json:"transportLossUnknown,omitempty"`
	Conditions           []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,shortName=kcs
type CaptureSession struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              CaptureSessionSpec   `json:"spec"`
	Status            CaptureSessionStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true
type CaptureSessionList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []CaptureSession `json:"items"`
}
