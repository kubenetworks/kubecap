package serverapi

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRouterServesEmbeddedAnalyzerAndOnlyNonAPIGETFallback(t *testing.T) {
	handler := NewRouter(Dependencies{})
	for _, path := range []string{"/", "/analyzer/packets"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET %s status=%d, want 200", path, rr.Code)
		}
		body, err := io.ReadAll(rr.Body)
		if err != nil || !strings.Contains(string(body), `id="root"`) {
			t.Fatalf("GET %s did not serve embedded index: %q, %v", path, body, err)
		}
	}

	for _, test := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/not-a-route"},
		{http.MethodPost, "/analyzer/packets"},
	} {
		req := httptest.NewRequest(test.method, test.path, nil)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusNotFound {
			t.Fatalf("%s %s status=%d, want 404", test.method, test.path, rr.Code)
		}
		if strings.Contains(rr.Body.String(), `id="root"`) {
			t.Fatalf("%s %s unexpectedly served SPA fallback", test.method, test.path)
		}
	}
}
