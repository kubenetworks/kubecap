// Package buildinfo provides the release identity shared by both capture
// endpoints. Release builds inject Version with -ldflags; chart deployments
// explicitly provide the same value to Server and Agent through the environment.
package buildinfo

import (
	"os"
	"strings"
)

const DevelopmentVersion = "dev"

// Version is deliberately dev for ordinary local go builds. Release image
// builds replace it with charts/kubecap/Chart.yaml's appVersion.
var Version = DevelopmentVersion

// VersionFromEnvironment gives an explicitly deployed release identity
// precedence over the linked value. Empty or whitespace-only input retains the
// linked development/release default rather than creating an empty identity.
func VersionFromEnvironment() string {
	if version := strings.TrimSpace(os.Getenv("KUBECAP_VERSION")); version != "" {
		return version
	}
	return Version
}
