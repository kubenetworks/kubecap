package buildinfo

import "testing"

func TestVersionFromEnvironmentMakesDevelopmentAndReleaseIdentityExplicit(t *testing.T) {
	t.Setenv("KUBECAP_VERSION", "")
	if DevelopmentVersion != "dev" {
		t.Fatalf("DevelopmentVersion=%q, want explicit dev identity", DevelopmentVersion)
	}
	if got := VersionFromEnvironment(); got != Version {
		t.Fatalf("VersionFromEnvironment()=%q, want linked Version %q", got, Version)
	}
	t.Setenv("KUBECAP_VERSION", " 0.1.0 ")
	if got := VersionFromEnvironment(); got != "0.1.0" {
		t.Fatalf("VersionFromEnvironment()=%q, want trimmed chart release", got)
	}
}
