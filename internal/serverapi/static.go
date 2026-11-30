package serverapi

import (
	"io/fs"
	"net/http"
	"path"
	"strings"

	web "github.com/kubenetworks/kubecap/web"
)

// withStatic serves the embedded production UI and confines SPA fallback to
// non-API GET requests. API routes always retain their normal status codes.
func withStatic(api http.Handler) http.Handler {
	dist, err := fs.Sub(web.Dist, "dist")
	if err != nil {
		panic("kubecap: embedded web dist is unavailable: " + err.Error())
	}
	files := http.FileServer(http.FS(dist))
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		isAPI := strings.HasPrefix(req.URL.Path, "/api/") || req.URL.Path == "/api" || req.URL.Path == "/healthz" || req.URL.Path == "/readyz"
		if req.Method != http.MethodGet || isAPI {
			api.ServeHTTP(w, req)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		name := strings.TrimPrefix(path.Clean("/"+req.URL.Path), "/")
		if name != "" {
			if info, statErr := fs.Stat(dist, name); statErr == nil && !info.IsDir() {
				files.ServeHTTP(w, req)
				return
			}
		}
		clone := req.Clone(req.Context())
		urlCopy := *req.URL
		clone.URL = &urlCopy
		clone.URL.Path = "/"
		clone.URL.RawPath = ""
		files.ServeHTTP(w, clone)
	})
}
