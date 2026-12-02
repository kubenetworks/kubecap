package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"k8s.io/cli-runtime/pkg/genericclioptions"
)

func TestPolicyTokenFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readToken(path, "")
	if err != nil || got != "secret" {
		t.Fatalf("token=%q err=%v", got, err)
	}
	if _, err := readToken("", ""); err == nil {
		t.Fatal("expected missing token error")
	}
}

func TestPolicyTokenEnvironment(t *testing.T) {
	got, err := readToken("", " environment-token\n")
	if err != nil || got != "environment-token" {
		t.Fatalf("token=%q err=%v", got, err)
	}
}

func TestPolicyPortForwardUsesPlatformNamespaceNotTargetNamespace(t *testing.T) {
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"apiVersion":"v1","kind":"Service","metadata":{"name":"kubecap-server","namespace":"kubecap-system"},"spec":{"ports":[]}}`)
	}))
	defer server.Close()
	targetNamespace := "shop"
	host := server.URL
	options := &rootOptions{
		configFlags: &genericclioptions.ConfigFlags{APIServer: &host, Namespace: &targetNamespace},
		release:     "kubecap", platformNamespace: "kubecap-system",
	}
	_, err := startServerPortForward(context.Background(), options, 0)
	if err == nil || !strings.Contains(err.Error(), "no ports") {
		t.Fatalf("port-forward error=%v, want bounded Service validation failure", err)
	}
	if len(paths) != 1 || paths[0] != "/api/v1/namespaces/kubecap-system/services/kubecap-server" {
		t.Fatalf("discovery paths=%v, want platform Service only", paths)
	}
	command := NewRootCommand("kubecap")
	flag := command.PersistentFlags().Lookup("platform-namespace")
	if flag == nil || flag.DefValue != "kubecap-system" {
		t.Fatalf("platform namespace flag=%#v", flag)
	}
}

func TestPolicyListUsesLoginSessionWithoutLoggingToken(t *testing.T) {
	const token = "super-secret-token"
	tokenPath := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenPath, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	loginCount := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/token":
			mu.Lock()
			loginCount++
			mu.Unlock()
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["token"] != token {
				t.Errorf("invalid login body: %#v, %v", body, err)
			}
			http.SetCookie(w, &http.Cookie{Name: "kubecap_session", Value: "opaque", Path: "/"})
			_ = json.NewEncoder(w).Encode(map[string]any{"identity": "alice", "csrfToken": "csrf"})
		case "/api/v1/policies":
			if r.URL.Query().Get("namespace") != "shop" {
				t.Errorf("namespace query = %q", r.URL.RawQuery)
			}
			cookie, err := r.Cookie("kubecap_session")
			if err != nil || cookie.Value != "opaque" {
				t.Errorf("missing opaque session cookie: %v", err)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"policies": []any{map[string]any{"metadata": map[string]any{"name": "payments"}}}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	command := NewRootCommand("kubecap")
	var stdout, stderr bytes.Buffer
	command.SetOut(&stdout)
	command.SetErr(&stderr)
	command.SetArgs([]string{"policy", "list", "--namespace", "shop", "--server", server.URL, "--token-file", tokenPath})
	if err := command.Execute(); err != nil {
		t.Fatalf("policy list: %v; stderr=%s", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), "payments") {
		t.Fatalf("output does not contain policy: %s", stdout.String())
	}
	if strings.Contains(stdout.String(), token) || strings.Contains(stderr.String(), token) {
		t.Fatal("policy command logged the bearer token")
	}
	mu.Lock()
	defer mu.Unlock()
	if loginCount != 1 {
		t.Fatalf("login count = %d, want 1", loginCount)
	}
}

type legacySecureCookieJar struct {
	delegate http.CookieJar
	secure   map[string]bool
}

func (j *legacySecureCookieJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	if j.secure == nil {
		j.secure = map[string]bool{}
	}
	for _, cookie := range cookies {
		j.secure[cookie.Name] = cookie.Secure
	}
	j.delegate.SetCookies(u, cookies)
}

func (j *legacySecureCookieJar) Cookies(u *url.URL) []*http.Cookie {
	cookies := j.delegate.Cookies(u)
	if u.Scheme != "http" {
		return cookies
	}
	filtered := cookies[:0]
	for _, cookie := range cookies {
		if !j.secure[cookie.Name] {
			filtered = append(filtered, cookie)
		}
	}
	return filtered
}

func TestPolicyClientForwardsSecureCookiesWithGo124Jar(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/token":
			http.SetCookie(w, &http.Cookie{Name: "kubecap_session", Value: "legacy-session", Path: "/", Secure: true})
			http.SetCookie(w, &http.Cookie{Name: "kubecap_csrf", Value: "legacy-csrf", Path: "/", Secure: true})
			_ = json.NewEncoder(w).Encode(map[string]any{"identity": "alice", "csrfToken": "legacy-csrf"})
		case "/api/v1/policies/payments":
			session, sessionErr := r.Cookie("kubecap_session")
			csrf, csrfErr := r.Cookie("kubecap_csrf")
			if sessionErr != nil || session.Value != "legacy-session" || csrfErr != nil || csrf.Value != "legacy-csrf" || r.Header.Get("X-CSRF-Token") != "legacy-csrf" {
				http.Error(w, "missing secure cookies", http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	base, _ := url.Parse(server.URL)
	jar, _ := cookiejar.New(nil)
	client := &policyClient{base: base, client: &http.Client{Jar: &legacySecureCookieJar{delegate: jar}}}
	if err := client.login(t.Context(), "token"); err != nil {
		t.Fatal(err)
	}
	response, err := client.request(t.Context(), http.MethodDelete, "/api/v1/policies/payments", "shop", nil)
	if err != nil {
		t.Fatal(err)
	}
	if response.status != http.StatusNoContent {
		t.Fatalf("Go 1.24 jar lost Secure session/CSRF cookies: status=%d body=%s", response.status, response.body)
	}
}

func TestPolicyDeleteForwardsSecureCookiesOverNumericLoopback(t *testing.T) {
	const token = "loopback-secret"
	authenticated := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/token":
			http.SetCookie(w, &http.Cookie{Name: "kubecap_session", Value: "secure-session", Path: "/", Secure: true})
			http.SetCookie(w, &http.Cookie{Name: "kubecap_csrf", Value: "secure-csrf", Path: "/", Secure: true})
			_ = json.NewEncoder(w).Encode(map[string]any{"identity": "alice", "csrfToken": "secure-csrf"})
		case "/api/v1/policies/payments":
			session, sessionErr := r.Cookie("kubecap_session")
			csrf, csrfErr := r.Cookie("kubecap_csrf")
			if sessionErr != nil || session.Value != "secure-session" || csrfErr != nil || csrf.Value != "secure-csrf" || r.Header.Get("X-CSRF-Token") != "secure-csrf" {
				http.Error(w, "missing secure session", http.StatusUnauthorized)
				return
			}
			authenticated = true
			w.WriteHeader(http.StatusNoContent)
		case "/api/v1/logout":
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	command := NewRootCommand("kubecap")
	command.SetOut(io.Discard)
	command.SetErr(io.Discard)
	command.SetArgs([]string{"policy", "delete", "payments", "--namespace", "shop", "--server", server.URL})
	t.Setenv("KUBECAP_TOKEN", token)
	if err := command.Execute(); err != nil {
		t.Fatalf("loopback policy delete lost Secure cookies: %v", err)
	}
	if !authenticated {
		t.Fatal("authenticated policy mutation was not received")
	}
}

func TestPolicyServerUsesConfiguredCertificateAuthority(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/token":
			http.SetCookie(w, &http.Cookie{Name: "kubecap_session", Value: "opaque", Path: "/", Secure: true})
			_ = json.NewEncoder(w).Encode(map[string]any{"identity": "alice", "csrfToken": "csrf"})
		case "/api/v1/policies":
			_ = json.NewEncoder(w).Encode(map[string]any{"policies": []any{}})
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer server.Close()
	caPath := filepath.Join(t.TempDir(), "server-ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenPath, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	command := NewRootCommand("kubecap")
	command.SetOut(io.Discard)
	command.SetErr(io.Discard)
	command.SetArgs([]string{"policy", "list", "--server", server.URL, "--certificate-authority", caPath, "--token-file", tokenPath})
	if err := command.Execute(); err != nil {
		t.Fatalf("policy list with custom Server CA: %v", err)
	}
}

func TestPolicyApplyAndDeleteSendCSRFAndOrigin(t *testing.T) {
	const token = "another-secret"
	policyPath := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(policyPath, []byte("apiVersion: kubecap.io/v1alpha1\nkind: CapturePolicy\nmetadata:\n  name: payments\n  namespace: shop\nspec:\n  workloadRef:\n    kind: Deployment\n    name: api\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var mutations []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/auth/token" {
			if r.Header.Get("Origin") != serverURL(r) {
				t.Errorf("CLI login Origin=%q, want %q", r.Header.Get("Origin"), serverURL(r))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"identity": "alice", "csrfToken": "csrf-value"})
			return
		}
		if r.Header.Get("X-CSRF-Token") != "csrf-value" || r.Header.Get("Origin") != serverURL(r) {
			t.Errorf("mutation missing CSRF or Origin: headers=%v", r.Header)
		}
		if r.URL.Path == "/api/v1/logout" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		mutations = append(mutations, fmt.Sprintf("%s %s?%s", r.Method, r.URL.Path, r.URL.RawQuery))
		if r.Method == http.MethodPost {
			body, _ := io.ReadAll(r.Body)
			if !bytes.Contains(body, []byte(`"name":"payments"`)) {
				t.Errorf("apply body = %s", body)
			}
			decoder := json.NewDecoder(bytes.NewReader(body))
			decoder.DisallowUnknownFields()
			var payload struct {
				Metadata json.RawMessage `json:"metadata"`
				Spec     json.RawMessage `json:"spec"`
			}
			if err := decoder.Decode(&payload); err != nil {
				t.Errorf("apply body rejected by production policy DTO: %v; body=%s", err, body)
			}
			w.WriteHeader(http.StatusCreated)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	for _, args := range [][]string{
		{"policy", "apply", "--filename", policyPath, "--server", server.URL},
		{"policy", "delete", "payments", "--namespace", "shop", "--server", server.URL},
	} {
		command := NewRootCommand("kubecap")
		command.SetOut(io.Discard)
		command.SetErr(io.Discard)
		command.SetArgs(args)
		t.Setenv("KUBECAP_TOKEN", token)
		if err := command.Execute(); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	if len(mutations) != 2 || !strings.HasPrefix(mutations[0], "POST /api/v1/policies?") || !strings.HasPrefix(mutations[1], "DELETE /api/v1/policies/payments?") {
		t.Fatalf("mutations = %#v", mutations)
	}
}

func serverURL(r *http.Request) string {
	return "http://" + r.Host
}

func TestUninstallRequiresConfirmation(t *testing.T) {
	command := NewRootCommand("kubecap")
	command.SetArgs([]string{"uninstall"})
	command.SetOut(io.Discard)
	command.SetErr(io.Discard)
	if err := command.Execute(); err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("uninstall error = %v, want --yes confirmation error", err)
	}
}

func TestPrivilegedInstallWarning(t *testing.T) {
	var output bytes.Buffer
	printInstallWarnings(&output, map[string]any{
		"agent":      map[string]any{"privileged": true},
		"clickhouse": map[string]any{"embedded": map[string]any{"enabled": true}},
	})
	for _, warning := range []string{"privileged", "single-replica", "not highly available"} {
		if !strings.Contains(output.String(), warning) {
			t.Errorf("warning %q missing from %q", warning, output.String())
		}
	}
}
