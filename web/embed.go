// Package web embeds the production browser analyzer.
package web

import "embed"

//go:embed all:dist
var Dist embed.FS
