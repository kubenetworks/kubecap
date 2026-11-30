package v1alpha1

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCapturePolicyWorkloadRefIsImmutable(t *testing.T) {
	oldPolicy := &CapturePolicy{Spec: CapturePolicySpec{WorkloadRef: WorkloadRef{Kind: "Deployment", Name: "web"}}}
	unchanged := oldPolicy.DeepCopy()
	if err := ValidateCapturePolicyUpdate(oldPolicy, unchanged); err != nil {
		t.Fatalf("unchanged workloadRef rejected: %v", err)
	}
	for _, updated := range []WorkloadRef{{Kind: "Deployment", Name: "api"}, {Kind: "StatefulSet", Name: "web"}} {
		newPolicy := oldPolicy.DeepCopy()
		newPolicy.Spec.WorkloadRef = updated
		if err := ValidateCapturePolicyUpdate(oldPolicy, newPolicy); err == nil || !strings.Contains(err.Error(), "immutable") {
			t.Fatalf("retarget to %#v returned %v", updated, err)
		}
	}
	if err := ValidateCapturePolicyUpdate(nil, unchanged); err == nil {
		t.Fatal("nil old policy accepted")
	}
}

func TestGeneratedCapturePolicyCRDEnforcesImmutableWorkloadRef(t *testing.T) {
	manifest, err := os.ReadFile(filepath.Join("..", "..", "..", "charts", "kubecap", "crds", "kubecap.io_capturepolicies.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(manifest)
	if !strings.Contains(text, "self.workloadRef == oldSelf.workloadRef") || !strings.Contains(text, "workloadRef is immutable") {
		t.Fatal("generated CapturePolicy CRD lacks workloadRef update immutability")
	}
}
