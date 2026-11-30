package v1alpha1

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

type WorkloadRef struct {
	// +kubebuilder:validation:Enum=Deployment;StatefulSet
	Kind string `json:"kind"`
	Name string `json:"name"`
}

type PortRange struct {
	First uint16 `json:"first"`
	Last  uint16 `json:"last"`
}

type FilterSpec struct {
	// +kubebuilder:validation:MaxItems=16
	Protocols []string `json:"protocols,omitempty"`
	// +kubebuilder:validation:MaxItems=16
	SourceCIDRs []string `json:"sourceCIDRs,omitempty"`
	// +kubebuilder:validation:MaxItems=16
	DestinationCIDRs []string `json:"destinationCIDRs,omitempty"`
	// +kubebuilder:validation:MaxItems=16
	SourcePorts []PortRange `json:"sourcePorts,omitempty"`
	// +kubebuilder:validation:MaxItems=16
	DestinationPorts []PortRange `json:"destinationPorts,omitempty"`
}

// +kubebuilder:validation:XValidation:rule="self.workloadRef == oldSelf.workloadRef",message="workloadRef is immutable"
type CapturePolicySpec struct {
	WorkloadRef WorkloadRef `json:"workloadRef"`
	// +kubebuilder:validation:Enum=auto;ebpf;libpcap
	// +kubebuilder:default=auto
	CaptureMode string `json:"captureMode,omitempty"`
	// +kubebuilder:default=any
	Interface string     `json:"interface,omitempty"`
	Filter    FilterSpec `json:"filter,omitempty"`
	BPFFilter string     `json:"bpfFilter,omitempty"`
	// +kubebuilder:default=2048
	// +kubebuilder:validation:XValidation:rule="self == 0 || self >= 64",message="snapLen must be 0 or at least 64"
	SnapLen *int `json:"snapLen,omitempty"`
	// +kubebuilder:default=true
	StoreRaw *bool `json:"storeRaw,omitempty"`
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:default=1000
	MaxPacketsPerSecond uint64 `json:"maxPacketsPerSecond,omitempty"`
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:default=1048576
	MaxBytesPerSecond uint64 `json:"maxBytesPerSecond,omitempty"`
}

type CapturePolicyStatus struct {
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,shortName=kcap
type CapturePolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              CapturePolicySpec   `json:"spec"`
	Status            CapturePolicyStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true
type CapturePolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []CapturePolicy `json:"items"`
}
