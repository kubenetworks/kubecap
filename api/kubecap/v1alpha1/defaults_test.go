package v1alpha1

import "testing"

func TestPolicyDefaults(t *testing.T) {
	p := CapturePolicy{}
	p.Spec.ApplyDefaults()
	if p.Spec.CaptureMode != "auto" || p.Spec.Interface != "any" || p.Spec.SnapLen == nil || *p.Spec.SnapLen != 2048 || p.Spec.StoreRaw == nil || !*p.Spec.StoreRaw || p.Spec.MaxPacketsPerSecond != 1000 || p.Spec.MaxBytesPerSecond != 1048576 {
		t.Fatalf("unexpected defaults: %#v", p.Spec)
	}
}

func TestPolicyDefaultsPreserveFullPacketAndDisabledRaw(t *testing.T) {
	zero, disabled := 0, false
	p := CapturePolicy{Spec: CapturePolicySpec{SnapLen: &zero, StoreRaw: &disabled}}
	p.Spec.ApplyDefaults()
	if *p.Spec.SnapLen != 0 || *p.Spec.StoreRaw {
		t.Fatalf("explicit values were overwritten: %#v", p.Spec)
	}
}
