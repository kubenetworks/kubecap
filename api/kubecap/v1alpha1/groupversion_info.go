// Package v1alpha1 contains the kubecap.io v1alpha1 API schema.
// +kubebuilder:object:generate=true
// +groupName=kubecap.io
package v1alpha1

import (
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/scheme"
)

var SchemeGroupVersion = schema.GroupVersion{Group: "kubecap.io", Version: "v1alpha1"}
var SchemeBuilder = &scheme.Builder{GroupVersion: SchemeGroupVersion}
var AddToScheme = SchemeBuilder.AddToScheme

func Resource(resource string) schema.GroupResource {
	return SchemeGroupVersion.WithResource(resource).GroupResource()
}

func init() {
	SchemeBuilder.Register(&CapturePolicy{}, &CapturePolicyList{}, &CaptureSession{}, &CaptureSessionList{})
}
