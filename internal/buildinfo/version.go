// Package buildinfo provides the release identity linked into each capture
// endpoint. Release builds inject Version with -ldflags; deployment manifests
// cannot replace that identity at runtime.
package buildinfo

const DevelopmentVersion = "dev"

// Version is deliberately dev for ordinary local go builds. Release image
// builds replace it with charts/kubecap/Chart.yaml's appVersion.
var Version = DevelopmentVersion

// LinkedVersion returns the identity compiled into this executable. Environment
// variables are intentionally ignored so cached images and independent image
// tags cannot be mislabeled by chart release intent.
func LinkedVersion() string {
	return Version
}
