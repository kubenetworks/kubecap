package buildinfo

import "testing"

func TestLinkedVersionIsAuthoritativeOverDeploymentEnvironment(t *testing.T) {
	original := Version
	Version = "0.1.0"
	t.Cleanup(func() { Version = original })
	t.Setenv("KUBECAP_VERSION", "9.9.9")
	if got := LinkedVersion(); got != "0.1.0" {
		t.Fatalf("LinkedVersion()=%q, want linked release 0.1.0 despite deployment override", got)
	}
}

func TestDevelopmentVersionIsExplicit(t *testing.T) {
	if DevelopmentVersion != "dev" {
		t.Fatalf("DevelopmentVersion=%q, want explicit dev identity", DevelopmentVersion)
	}
	original := Version
	Version = DevelopmentVersion
	t.Cleanup(func() { Version = original })
	if got := LinkedVersion(); got != DevelopmentVersion {
		t.Fatalf("LinkedVersion()=%q, want %q", got, DevelopmentVersion)
	}
}
