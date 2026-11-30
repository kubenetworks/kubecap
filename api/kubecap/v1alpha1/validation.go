package v1alpha1

import "fmt"

// ValidateCapturePolicyUpdate is the reusable Server/API update guard. The CRD
// enforces the same invariant for direct Kubernetes writes.
func ValidateCapturePolicyUpdate(oldPolicy, newPolicy *CapturePolicy) error {
	if oldPolicy == nil || newPolicy == nil {
		return fmt.Errorf("old and new CapturePolicies are required")
	}
	if newPolicy.Spec.WorkloadRef != oldPolicy.Spec.WorkloadRef {
		return fmt.Errorf("spec.workloadRef is immutable")
	}
	return nil
}
