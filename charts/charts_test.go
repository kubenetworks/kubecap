package charts

import (
	"strings"
	"testing"
)

func TestEmbeddedChartIncludesHelpers(t *testing.T) {
	data, err := Files.ReadFile("kubecap/templates/_helpers.tpl")
	if err != nil {
		t.Fatalf("embedded chart is missing Helm helpers: %v", err)
	}
	if !strings.Contains(string(data), `define "kubecap.tlsSecretName"`) {
		t.Fatal("embedded helpers do not define kubecap.tlsSecretName")
	}
}
