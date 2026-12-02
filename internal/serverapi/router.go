// Package serverapi implements the authenticated HTTP and WebSocket boundary.
// It deliberately contains no static UI serving; that belongs to the web task.
package serverapi

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/kubenetworks/kubecap/internal/auth"
	"github.com/kubenetworks/kubecap/internal/observability"
	"github.com/kubenetworks/kubecap/internal/storage/clickhouse"
	"github.com/kubenetworks/kubecap/internal/traffic"
	"github.com/prometheus/client_golang/prometheus"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	sessionCookieName   = "kubecap_session"
	csrfCookieName      = "kubecap_csrf"
	csrfHeaderName      = "X-CSRF-Token"
	maxCSRFSessions     = 4096
	maxLoginPeers       = 1024
	loginWindow         = time.Minute
	defaultLoginPerPeer = 10
	defaultLoginGlobal  = 100
)

type ExportCoverage = clickhouse.ExportCoverage

type MessageFilter = clickhouse.MessageFilter

type Store interface {
	QueryPackets(context.Context, clickhouse.PacketFilter) ([]traffic.PacketRecord, error)
	QueryMessages(context.Context, MessageFilter) ([]traffic.ProtocolMessage, error)
	ReadRawPacket(context.Context, traffic.PacketKey) (traffic.RawPacket, error)
	StreamExport(context.Context, clickhouse.PacketFilter, func(clickhouse.ExportRecord) error) error
}

type LiveHub interface {
	Subscribe(sessionID string, size int) (<-chan traffic.LiveEvent, func())
}

type HealthCheck func(context.Context) error

type Dependencies struct {
	Authenticator       *auth.Authenticator
	Authorizer          *auth.Authorizer
	Store               Store
	Hub                 LiveHub
	Kubernetes          ctrlclient.Client
	KubernetesReadiness HealthCheck
	ClickHouseReadiness HealthCheck
	Metrics             *observability.Metrics
	Audit               *observability.AuditLogger
	AllowedOrigins      []string
	// SecureCookies is set only by trusted deployment configuration when an
	// HTTPS proxy terminates TLS before requests reach this process.
	SecureCookies bool
	LiveQueueSize int
	// Optional positive overrides for controlled environments. Zero preserves
	// the defensive 10-per-peer/100-global one-minute defaults.
	LoginPerPeer int
	LoginGlobal  int

	// ExportConcurrency and byte limits bound process-wide temporary PCAP
	// spooling. Zero values select 2 concurrent exports, 1 GiB per file, and
	// 2 GiB aggregate reservations. ExportTempDir should be a dedicated volume.
	ExportConcurrency     int
	ExportSpoolBytes      int64
	ExportTotalSpoolBytes int64
	ExportTempDir         string
}

type Router struct {
	deps    Dependencies
	mux     *http.ServeMux
	csrfMu  sync.Mutex
	csrf    map[string]csrfRecord
	now     func() time.Time
	maxCSRF int

	loginMu       sync.Mutex
	loginAttempts map[string]loginAttemptWindow
	loginTotal    loginAttemptWindow
	loginPerPeer  int
	loginGlobal   int

	exports          exportBudget
	exportSpoolLimit int64
	exportTempDir    string
}

type csrfRecord struct {
	token   string
	expires time.Time
}

type loginAttemptWindow struct {
	started time.Time
	count   int
}

type principal struct {
	identity  auth.Identity
	sessionID string
}

type contextKey struct{}

func NewRouter(dependencies Dependencies) http.Handler {
	return withStatic(newRouter(dependencies))
}

func newRouter(dependencies Dependencies) *Router {
	if dependencies.Metrics == nil {
		dependencies.Metrics = observability.NewMetrics(prometheus.NewRegistry())
	}
	if dependencies.Audit == nil {
		dependencies.Audit = observability.NewAuditLogger(nil)
	}
	if dependencies.LiveQueueSize <= 0 {
		dependencies.LiveQueueSize = 256
	}
	if dependencies.LoginPerPeer <= 0 {
		dependencies.LoginPerPeer = defaultLoginPerPeer
	}
	if dependencies.LoginGlobal <= 0 {
		dependencies.LoginGlobal = defaultLoginGlobal
	}
	r := &Router{
		deps: dependencies, mux: http.NewServeMux(), csrf: make(map[string]csrfRecord),
		now: time.Now, maxCSRF: maxCSRFSessions,
		loginAttempts: make(map[string]loginAttemptWindow),
		loginPerPeer:  dependencies.LoginPerPeer, loginGlobal: dependencies.LoginGlobal,
		exports:          exportBudget{maxConcurrent: dependencies.ExportConcurrency, totalLimit: dependencies.ExportTotalSpoolBytes},
		exportSpoolLimit: dependencies.ExportSpoolBytes, exportTempDir: dependencies.ExportTempDir,
	}
	if hub, ok := dependencies.Hub.(interface {
		SetQueueDepthCallback(func(string, int))
	}); ok {
		hub.SetQueueDepthCallback(func(sessionID string, depth int) {
			r.deps.Metrics.SetWebSocketQueue(sessionID, float64(depth))
		})
	}
	r.routes()
	return r
}

func (r *Router) routes() {
	r.mux.Handle("GET /healthz", http.HandlerFunc(r.health))
	r.mux.Handle("GET /readyz", http.HandlerFunc(r.ready))
	r.mux.Handle("POST /api/v1/auth/token", http.HandlerFunc(r.login))
	r.mux.Handle("POST /api/v1/logout", r.authenticate(http.HandlerFunc(r.logout)))
	r.mux.Handle("GET /api/v1/workloads", r.authenticate(http.HandlerFunc(r.listWorkloads)))
	r.mux.Handle("GET /api/v1/policies", r.authenticate(http.HandlerFunc(r.listPolicies)))
	r.mux.Handle("POST /api/v1/policies", r.authenticate(http.HandlerFunc(r.createPolicy)))
	r.mux.Handle("PUT /api/v1/policies/{name}", r.authenticate(http.HandlerFunc(r.updatePolicy)))
	r.mux.Handle("DELETE /api/v1/policies/{name}", r.authenticate(http.HandlerFunc(r.deletePolicy)))
	r.mux.Handle("GET /api/v1/sessions", r.authenticate(http.HandlerFunc(r.listSessions)))
	r.mux.Handle("GET /api/v1/packets", r.authenticate(http.HandlerFunc(r.listPackets)))
	r.mux.Handle("GET /api/v1/packets/{id}", r.authenticate(http.HandlerFunc(r.packetDetail)))
	r.mux.Handle("GET /api/v1/protocol-messages", r.authenticate(http.HandlerFunc(r.listMessages)))
	r.mux.Handle("GET /api/v1/export.pcap", r.authenticate(http.HandlerFunc(r.exportPCAP)))
	r.mux.Handle("GET /api/v1/live", r.authenticate(http.HandlerFunc(r.live)))
}

func (r *Router) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	r.mux.ServeHTTP(w, req)
}

func (r *Router) allowLogin(remoteAddress string) bool {
	peer := remoteAddress
	if host, _, err := net.SplitHostPort(remoteAddress); err == nil {
		peer = host
	}
	if peer == "" {
		peer = "unknown"
	}
	now := r.now()
	r.loginMu.Lock()
	defer r.loginMu.Unlock()
	for address, window := range r.loginAttempts {
		if !now.Before(window.started.Add(loginWindow)) {
			delete(r.loginAttempts, address)
		}
	}
	if !now.Before(r.loginTotal.started.Add(loginWindow)) {
		r.loginTotal = loginAttemptWindow{started: now}
	}
	peerWindow, exists := r.loginAttempts[peer]
	if !exists || !now.Before(peerWindow.started.Add(loginWindow)) {
		peerWindow = loginAttemptWindow{started: now}
	}
	if r.loginTotal.count >= r.loginGlobal || peerWindow.count >= r.loginPerPeer || !exists && len(r.loginAttempts) >= maxLoginPeers {
		return false
	}
	peerWindow.count++
	r.loginTotal.count++
	r.loginAttempts[peer] = peerWindow
	return true
}

func (r *Router) sweepCSRFLocked(now time.Time) {
	for id, record := range r.csrf {
		if !now.Before(record.expires) {
			delete(r.csrf, id)
		}
	}
}

func (r *Router) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if r.deps.Authenticator == nil || r.deps.Authenticator.Sessions == nil {
			writeError(w, http.StatusServiceUnavailable, "authentication unavailable")
			return
		}
		cookie, err := req.Cookie(sessionCookieName)
		if err != nil || cookie.Value == "" {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		identity, ok := r.deps.Authenticator.Sessions.Get(cookie.Value)
		if !ok {
			writeError(w, http.StatusUnauthorized, "session expired or invalid")
			return
		}
		p := principal{identity: identity, sessionID: cookie.Value}
		next.ServeHTTP(w, req.WithContext(context.WithValue(req.Context(), contextKey{}, p)))
	})
}

func requestPrincipal(req *http.Request) principal {
	p, _ := req.Context().Value(contextKey{}).(principal)
	return p
}

func (r *Router) authorize(w http.ResponseWriter, req *http.Request, namespace string, verb auth.Verb) bool {
	return r.authorizeResource(w, req, auth.ResourceAccess{Namespace: namespace, Resource: "pods", Verb: string(verb)})
}

func (r *Router) authorizeResource(w http.ResponseWriter, req *http.Request, access auth.ResourceAccess) bool {
	if access.Namespace == "" {
		writeError(w, http.StatusBadRequest, "namespace is required")
		return false
	}
	if r.deps.Authorizer == nil {
		writeError(w, http.StatusServiceUnavailable, "authorization unavailable")
		return false
	}
	allowed, err := r.deps.Authorizer.AllowedResource(req.Context(), requestPrincipal(req).identity, access)
	if err != nil {
		r.deps.Metrics.SARDenied()
		writeError(w, http.StatusServiceUnavailable, "authorization check unavailable")
		return false
	}
	if !allowed {
		r.deps.Metrics.SARDenied()
		writeError(w, http.StatusForbidden, "namespace access denied")
		return false
	}
	return true
}

func (r *Router) requireMutation(w http.ResponseWriter, req *http.Request) bool {
	if !r.originAllowed(req, req.Header.Get("Origin")) || req.Header.Get("Origin") == "" {
		writeError(w, http.StatusForbidden, "origin is not allowed")
		return false
	}
	return r.requireCSRF(w, req)
}

// requireExport allows browser GET fetch requests, which normally omit Origin,
// only when both fetch metadata signals independently prove a same-origin request.
// Every other mutation continues to require an explicit allowed Origin.
func (r *Router) requireExport(w http.ResponseWriter, req *http.Request) bool {
	if req.Header.Get("Origin") != "" {
		return r.requireMutation(w, req)
	}
	referer, err := url.Parse(req.Header.Get("Referer"))
	validMetadata := err == nil && referer.Scheme != "" && referer.Host != "" && referer.User == nil &&
		req.Header.Get("Sec-Fetch-Site") == "same-origin" &&
		r.originAllowed(req, referer.Scheme+"://"+referer.Host)
	if !validMetadata {
		writeError(w, http.StatusForbidden, "origin is not allowed")
		return false
	}
	return r.requireCSRF(w, req)
}

func (r *Router) requireCSRF(w http.ResponseWriter, req *http.Request) bool {
	cookie, err := req.Cookie(csrfCookieName)
	header := req.Header.Get(csrfHeaderName)
	if err != nil || header == "" || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(header)) != 1 {
		writeError(w, http.StatusForbidden, "CSRF token is required")
		return false
	}
	p := requestPrincipal(req)
	r.csrfMu.Lock()
	now := r.now()
	r.sweepCSRFLocked(now)
	record, ok := r.csrf[p.sessionID]
	valid := ok && subtle.ConstantTimeCompare([]byte(record.token), []byte(header)) == 1
	r.csrfMu.Unlock()
	if !valid {
		writeError(w, http.StatusForbidden, "CSRF token is invalid")
		return false
	}
	return true
}

func (r *Router) originAllowed(req *http.Request, origin string) bool {
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.User != nil {
		return false
	}
	normalized := strings.ToLower(parsed.Scheme) + "://" + strings.ToLower(parsed.Host)
	for _, allowed := range r.deps.AllowedOrigins {
		candidate, err := url.Parse(allowed)
		if err == nil && candidate.Scheme != "" && candidate.Host != "" && normalized == strings.ToLower(candidate.Scheme)+"://"+strings.ToLower(candidate.Host) {
			return true
		}
	}
	scheme := "http"
	if req.TLS != nil {
		scheme = "https"
	}
	return normalized == scheme+"://"+strings.ToLower(req.Host)
}

func randomToken() (string, error) {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"message": message}})
}
