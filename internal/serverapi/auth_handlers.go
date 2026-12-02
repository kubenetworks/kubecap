package serverapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	kubecapv1 "github.com/kubenetworks/kubecap/api/kubecap/v1alpha1"
	"github.com/kubenetworks/kubecap/internal/auth"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"
)

const maxLoginBody = 16 << 10

func (r *Router) login(w http.ResponseWriter, req *http.Request) {
	if origin := req.Header.Get("Origin"); origin == "" || !r.originAllowed(req, origin) {
		writeError(w, http.StatusForbidden, "origin is required and must be allowed")
		return
	}
	if r.deps.Authenticator == nil {
		writeError(w, http.StatusServiceUnavailable, "authentication unavailable")
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, req.Body, maxLoginBody))
	decoder.DisallowUnknownFields()
	var input struct {
		Token string `json:"token"`
	}
	if err := decoder.Decode(&input); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusBadRequest, "login body exceeds 16KiB")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid login JSON")
		return
	}
	if err := requireJSONEOF(decoder); err != nil {
		writeError(w, http.StatusBadRequest, "login body must contain one JSON object")
		return
	}
	if !r.allowLogin(req.RemoteAddr) {
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusTooManyRequests, "too many login attempts; retry later")
		return
	}
	session, identity, err := r.deps.Authenticator.Login(req.Context(), input.Token)
	if err != nil {
		if errors.Is(err, auth.ErrSessionCapacity) {
			w.Header().Set("Retry-After", "60")
			writeError(w, http.StatusTooManyRequests, "session capacity reached; retry later")
			return
		}
		r.deps.Metrics.TokenReviewDenied()
		r.deps.Audit.LoginFailure("", "")
		writeError(w, http.StatusUnauthorized, "token authentication failed")
		return
	}
	csrf, err := randomToken()
	if err != nil {
		r.deps.Authenticator.Sessions.Delete(session)
		writeError(w, http.StatusInternalServerError, "could not initialize session")
		return
	}
	r.csrfMu.Lock()
	r.sweepCSRFLocked(r.now())
	if len(r.csrf) >= r.maxCSRF {
		r.csrfMu.Unlock()
		r.deps.Authenticator.Sessions.Delete(session)
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusTooManyRequests, "session capacity reached; retry later")
		return
	}
	r.csrf[session] = csrfRecord{token: csrf, expires: identity.Expires}
	r.csrfMu.Unlock()

	secure := req.TLS != nil || r.deps.SecureCookies
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName, Value: session, Path: "/", HttpOnly: true,
		Secure: secure, SameSite: http.SameSiteStrictMode, Expires: identity.Expires,
	})
	http.SetCookie(w, &http.Cookie{
		Name: csrfCookieName, Value: csrf, Path: "/", Secure: secure,
		SameSite: http.SameSiteStrictMode, Expires: identity.Expires,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"identity": identity.Username, "groups": identity.Groups,
		"expires": identity.Expires, "csrfToken": csrf,
	})
}

func (r *Router) logout(w http.ResponseWriter, req *http.Request) {
	if !r.requireMutation(w, req) {
		return
	}
	p := requestPrincipal(req)
	r.deps.Authenticator.Sessions.Delete(p.sessionID)
	r.csrfMu.Lock()
	delete(r.csrf, p.sessionID)
	r.csrfMu.Unlock()
	secure := req.TLS != nil || r.deps.SecureCookies
	for _, name := range []string{sessionCookieName, csrfCookieName} {
		http.SetCookie(w, &http.Cookie{
			Name: name, Value: "", Path: "/", HttpOnly: name == sessionCookieName,
			Secure: secure, SameSite: http.SameSiteStrictMode, MaxAge: -1, Expires: time.Unix(1, 0),
		})
	}
	w.WriteHeader(http.StatusNoContent)
}

func (r *Router) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (r *Router) ready(w http.ResponseWriter, req *http.Request) {
	ctx, cancel := context.WithTimeout(req.Context(), 3*time.Second)
	defer cancel()
	kubernetesReady := false
	if r.deps.KubernetesReadiness != nil {
		kubernetesReady = r.deps.KubernetesReadiness(ctx) == nil
	} else if r.deps.Kubernetes != nil {
		var sessions kubecapv1.CaptureSessionList
		kubernetesReady = r.deps.Kubernetes.List(ctx, &sessions, ctrlclient.Limit(1)) == nil
	}
	clickHouseReady := false
	if r.deps.ClickHouseReadiness != nil {
		clickHouseReady = r.deps.ClickHouseReadiness(ctx) == nil
	} else if pinger, ok := r.deps.Store.(interface{ Ping(context.Context) error }); ok {
		clickHouseReady = pinger.Ping(ctx) == nil
	}
	if !kubernetesReady || !clickHouseReady {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"status": "unavailable", "kubernetes": kubernetesReady, "clickhouse": clickHouseReady,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ready", "kubernetes": true, "clickhouse": true,
	})
}
