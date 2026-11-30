// Package charts embeds the release chart so the CLI and standalone Helm use
// exactly the same manifests.
package charts

import "embed"

// Files contains the complete kubecap chart, including its CRDs.
//
//go:embed all:kubecap
var Files embed.FS
