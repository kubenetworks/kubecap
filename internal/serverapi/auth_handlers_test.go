package serverapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	kubecapv1 "github.com/kubenetworks/kubecap/api/kubecap/v1alpha1"
	"github.com/kubenetworks/kubecap/internal/auth"
	"github.com/kubenetworks/kubecap/internal/observability"
	"github.com/kubenetworks/kubecap/internal/storage/clickhouse"
	"github.com/kubenetworks/kubecap/internal/traffic"
	"github.com/prometheus/client_golang/prometheus"
	appsv1 "k8s.io/api/apps/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	"k8s.io/apimachinery/pkg/types"
	kubernetesfake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"
	crtfake "sigs.k8s.io/controller-runtime/pkg/client/fake"
)

const testOrigin = "https://kubecap.test"

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

type fakeStore struct {
	mu sync.Mutex

	packets  []traffic.PacketRecord
	messages []traffic.ProtocolMessage
	raw      []traffic.RawPacket
	coverage ExportCoverage

	packetFilter  clickhouse.PacketFilter
	messageFilter MessageFilter
	exportFilter  clickhouse.PacketFilter
	coverageCalls int
	streamCalls   int
	pingErr       error
	rawErr        error

	exportRows      []clickhouse.ExportRecord
	exportFailure   error
	exportFailureAt int
	exportStarted   chan struct{}
	exportRelease   chan struct{}
	exportHoldAfter int
}

func (s *fakeStore) QueryPackets(_ context.Context, filter clickhouse.PacketFilter) ([]traffic.PacketRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.packetFilter = filter
	packets := append([]traffic.PacketRecord(nil), s.packets...)
	if filter.Summary != "" {
		matching := packets[:0]
		for _, packet := range packets {
			if strings.Contains(strings.ToLower(packet.Summary), strings.ToLower(filter.Summary)) {
				matching = append(matching, packet)
			}
		}
		packets = matching
	}
	if filter.Limit > 0 && len(packets) > filter.Limit {
		packets = packets[:filter.Limit]
	}
	return packets, nil
}

func (s *fakeStore) QueryMessages(_ context.Context, filter MessageFilter) ([]traffic.ProtocolMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.messageFilter = filter
	return append([]traffic.ProtocolMessage(nil), s.messages...), nil
}

func (s *fakeStore) WriteBatch(_ context.Context, packets []traffic.PacketRecord, raw []traffic.RawPacket, messages []traffic.ProtocolMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.packets = append(s.packets, packets...)
	s.raw = append(s.raw, raw...)
	s.messages = append(s.messages, messages...)
	return nil
}

func (s *fakeStore) ReadRawPacket(_ context.Context, key traffic.PacketKey) (traffic.RawPacket, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rawErr != nil {
		return traffic.RawPacket{}, s.rawErr
	}
	for _, packet := range s.raw {
		if packet.Key == key {
			packet.Data = append([]byte(nil), packet.Data...)
			return packet, nil
		}
	}
	return traffic.RawPacket{}, clickhouse.ErrRawPacketNotFound
}

func (s *fakeStore) ExportCoverage(_ context.Context, filter clickhouse.PacketFilter) (ExportCoverage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.coverageCalls++
	s.exportFilter = filter
	coverage := s.coverage
	coverage.LinkTypes = append([]uint16(nil), coverage.LinkTypes...)
	return coverage, nil
}

func (s *fakeStore) StreamRaw(_ context.Context, filter clickhouse.PacketFilter, emit func(traffic.RawPacket) error) error {
	s.mu.Lock()
	s.streamCalls++
	s.exportFilter = filter
	packets := append([]traffic.RawPacket(nil), s.raw...)
	s.mu.Unlock()
	for _, packet := range packets {
		packet.Data = append([]byte(nil), packet.Data...)
		if err := emit(packet); err != nil {
			return err
		}
	}
	return nil
}

func (s *fakeStore) StreamExport(ctx context.Context, filter clickhouse.PacketFilter, emit func(clickhouse.ExportRecord) error) error {
	s.mu.Lock()
	s.coverageCalls++
	s.exportFilter = filter
	explicit := append([]clickhouse.ExportRecord(nil), s.exportRows...)
	failure := s.exportFailure
	failureAt := s.exportFailureAt
	coverage := s.coverage
	rawPackets := append([]traffic.RawPacket(nil), s.raw...)
	started := s.exportStarted
	release := s.exportRelease
	holdAfter := s.exportHoldAfter
	s.mu.Unlock()
	if failure != nil && failureAt == 0 {
		return failure
	}
	rows := explicit
	if rows == nil {
		rows = synthesizeExportRows(filter, coverage, rawPackets)
	}
	for index, row := range rows {
		if err := emit(row); err != nil {
			return err
		}
		if holdAfter == index+1 {
			started <- struct{}{}
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		if failure != nil && failureAt == index+1 {
			return failure
		}
	}
	return nil
}

func synthesizeExportRows(filter clickhouse.PacketFilter, coverage ExportCoverage, raw []traffic.RawPacket) []clickhouse.ExportRecord {
	total := int(coverage.Total)
	available := total - int(coverage.Missing)
	links := coverage.LinkTypes
	if len(links) == 0 && total > 0 {
		links = []uint16{1}
	}
	rows := make([]clickhouse.ExportRecord, 0, total)
	var previous traffic.PacketKey
	for index := 0; index < total; index++ {
		key := traffic.PacketKey{SessionID: filter.SessionID, Generation: 1, Sequence: uint64(index + 1)}
		if index > 0 && previous.SessionID != "" {
			key = traffic.PacketKey{SessionID: previous.SessionID, Generation: previous.Generation, Sequence: previous.Sequence + 1}
		}
		record := clickhouse.ExportRecord{Packet: traffic.PacketRecord{
			Key: key, Timestamp: time.Unix(int64(index), 0), LinkType: links[min(index, len(links)-1)],
			OriginalLength: 100, CapturedLength: 100,
		}}
		if coverage.Truncated && index == 0 {
			record.Packet.CapturedLength = 50
		}
		if index < available {
			rawPacket := traffic.RawPacket{Key: key, Timestamp: record.Packet.Timestamp, LinkType: record.Packet.LinkType, OriginalLength: 100}
			if index < len(raw) {
				rawPacket = raw[index]
				record.Packet.Key = rawPacket.Key
				record.Packet.Timestamp = rawPacket.Timestamp
				record.Packet.LinkType = rawPacket.LinkType
				record.Packet.OriginalLength = rawPacket.OriginalLength
				record.Packet.CapturedLength = uint32(len(rawPacket.Data))
			}
			rawCopy := rawPacket
			record.Raw = &rawCopy
		}
		previous = record.Packet.Key
		rows = append(rows, record)
	}
	return rows
}

func (s *fakeStore) Ping(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pingErr
}

type fakeHub struct {
	events chan traffic.LiveEvent
}

func newFakeHub() *fakeHub { return &fakeHub{events: make(chan traffic.LiveEvent, 512)} }

func (h *fakeHub) Subscribe(string, int) (<-chan traffic.LiveEvent, func()) {
	var once sync.Once
	return h.events, func() { once.Do(func() { close(h.events) }) }
}

type failingListClient struct{ ctrlclient.Client }

func (failingListClient) List(context.Context, ctrlclient.ObjectList, ...ctrlclient.ListOption) error {
	return errors.New("Kubernetes unavailable")
}

type countingListClient struct {
	ctrlclient.Client
	lists atomic.Int64
}

func (c *countingListClient) List(ctx context.Context, list ctrlclient.ObjectList, opts ...ctrlclient.ListOption) error {
	c.lists.Add(1)
	return c.Client.List(ctx, list, opts...)
}

type apiTest struct {
	handler       http.Handler
	router        *Router
	authenticator *auth.Authenticator
	authorizer    *auth.Authorizer
	sessions      *auth.SessionStore
	store         *fakeStore
	hub           *fakeHub
	kube          ctrlclient.Client
	policyWrites  *policyWriteRecorder
	metrics       *prometheus.Registry
	audit         *syncBuffer
	allowed       map[string]bool
	tokenReviews  atomic.Int64
	kubeReady     func(context.Context) error
	clickReady    func(context.Context) error
}

func newAPITest(t *testing.T, secureCookies ...bool) *apiTest {
	t.Helper()
	at := &apiTest{
		store:     &fakeStore{},
		hub:       newFakeHub(),
		metrics:   prometheus.NewPedanticRegistry(),
		audit:     &syncBuffer{},
		allowed:   map[string]bool{},
		kubeReady: func(context.Context) error { return nil },
	}
	at.store.coverage = ExportCoverage{Total: 1, LinkTypes: []uint16{1}}
	at.clickReady = func(context.Context) error {
		at.store.mu.Lock()
		defer at.store.mu.Unlock()
		return at.store.pingErr
	}

	tokenClient := kubernetesfake.NewSimpleClientset()
	tokenClient.Fake.PrependReactor("create", "tokenreviews", func(action k8stesting.Action) (bool, runtime.Object, error) {
		at.tokenReviews.Add(1)
		review := action.(k8stesting.CreateAction).GetObject().(*authenticationv1.TokenReview)
		review.Status.Authenticated = review.Spec.Token == "valid-token"
		if review.Status.Authenticated {
			review.Status.User.Username = "alice"
			review.Status.User.Groups = []string{"developers"}
		}
		return true, review, nil
	})
	at.sessions = auth.NewSessionStore(8 * time.Hour)
	at.authenticator = auth.NewAuthenticator(tokenClient.AuthenticationV1().TokenReviews(), at.sessions)

	sarClient := kubernetesfake.NewSimpleClientset()
	sarClient.Fake.PrependReactor("create", "subjectaccessreviews", func(action k8stesting.Action) (bool, runtime.Object, error) {
		review := action.(k8stesting.CreateAction).GetObject().(*authorizationv1.SubjectAccessReview)
		attributes := review.Spec.ResourceAttributes
		key := attributes.Namespace + "/" + attributes.Verb
		if attributes.Group == "apps" {
			key += "/apps/" + attributes.Resource
		}
		review.Status.Allowed = at.allowed[key]
		return true, review, nil
	})
	for _, verb := range []string{"capture", "viewtraffic", "viewpayload"} {
		at.allowed["shop/"+verb] = true
	}
	for _, resource := range []string{"deployments", "statefulsets"} {
		for _, verb := range []string{"get", "list"} {
			at.allowed["shop/"+verb+"/apps/"+resource] = true
		}
	}
	at.authorizer = auth.NewAuthorizer(sarClient.AuthorizationV1().SubjectAccessReviews())

	scheme := runtime.NewScheme()
	if err := kubecapv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := appsv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	tracker := k8stesting.NewObjectTracker(scheme, serializer.NewCodecFactory(scheme).UniversalDecoder())
	at.policyWrites = &policyWriteRecorder{}
	at.kube = &policyWriteRecordingClient{
		Client: crtfake.NewClientBuilder().WithScheme(scheme).WithObjectTracker(tracker).
			WithStatusSubresource(&kubecapv1.CapturePolicy{}, &kubecapv1.CaptureSession{}).WithObjects(
			&kubecapv1.CaptureSession{
				ObjectMeta: metav1.ObjectMeta{Name: "capture-s", Namespace: "shop"},
				Status:     kubecapv1.CaptureSessionStatus{SessionID: "s"},
			},
			&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "shop"}},
		).Build(),
		recorder: at.policyWrites,
	}

	at.router = newRouter(Dependencies{
		Authenticator:       at.authenticator,
		Authorizer:          at.authorizer,
		Store:               at.store,
		Hub:                 at.hub,
		Kubernetes:          at.kube,
		KubernetesReadiness: func(ctx context.Context) error { return at.kubeReady(ctx) },
		ClickHouseReadiness: at.clickReady,
		Metrics:             observability.NewMetrics(at.metrics),
		Audit:               observability.NewAuditLogger(at.audit),
		AllowedOrigins:      []string{testOrigin},
		SecureCookies:       len(secureCookies) != 0 && secureCookies[0],
		LiveQueueSize:       16,
	})
	at.handler = withStatic(at.router)
	return at
}

func (at *apiTest) cookie(t *testing.T, username string) *http.Cookie {
	t.Helper()
	id, err := at.sessions.Put(auth.Identity{Username: username, Groups: []string{"developers"}})
	if err != nil {
		t.Fatal(err)
	}
	return &http.Cookie{Name: sessionCookieName, Value: id}
}

type loginResult struct {
	session *http.Cookie
	csrf    *http.Cookie
	body    map[string]any
}

func (at *apiTest) login(t *testing.T, token string, secure bool) (loginResult, *httptest.ResponseRecorder) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/token", strings.NewReader(`{"token":`+strconvQuote(token)+`}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", testOrigin)
	if secure {
		req.TLS = &tls.ConnectionState{}
	}
	rr := httptest.NewRecorder()
	at.handler.ServeHTTP(rr, req)
	result := loginResult{body: make(map[string]any)}
	_ = json.Unmarshal(rr.Body.Bytes(), &result.body)
	for _, cookie := range rr.Result().Cookies() {
		switch cookie.Name {
		case sessionCookieName:
			result.session = cookie
		case csrfCookieName:
			result.csrf = cookie
		}
	}
	return result, rr
}

func strconvQuote(value string) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}

func (at *apiTest) request(t *testing.T, method, target string, body io.Reader) *http.Request {
	t.Helper()
	req := httptest.NewRequest(method, target, body)
	login, rr := at.login(t, "valid-token", false)
	if rr.Code != http.StatusOK {
		t.Fatalf("login status=%d body=%s", rr.Code, rr.Body.String())
	}
	req.AddCookie(login.session)
	req.Header.Set("Origin", testOrigin)
	req.Header.Set("X-CSRF-Token", login.csrf.Value)
	req.AddCookie(login.csrf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return req
}

func (at *apiTest) serve(req *http.Request) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	at.handler.ServeHTTP(rr, req)
	return rr
}

func TestLoginRequiresExplicitAllowedOrigin(t *testing.T) {
	at := newAPITest(t)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/token", strings.NewReader(`{"token":"valid-token"}`))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	at.handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("absent-Origin login status=%d body=%s", rr.Code, rr.Body.String())
	}
	if got := at.tokenReviews.Load(); got != 0 {
		t.Fatalf("absent Origin caused %d TokenReviews", got)
	}
}

func TestLoginThrottlesPeerBeforeTokenReview(t *testing.T) {
	at := newAPITest(t)
	at.router.loginPerPeer = 2
	for attempt := 1; attempt <= 2; attempt++ {
		if _, rr := at.login(t, "valid-token", false); rr.Code != http.StatusOK {
			t.Fatalf("login %d status=%d", attempt, rr.Code)
		}
	}
	_, rr := at.login(t, "valid-token", false)
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("throttled login status=%d headers=%v", rr.Code, rr.Header())
	}
	if got := at.tokenReviews.Load(); got != 2 {
		t.Fatalf("TokenReviews=%d, want throttled request rejected before API call", got)
	}
}

func TestLoginReclaimsNeverRevisitedCSRFAndBoundsCapacity(t *testing.T) {
	at := newAPITest(t)
	now := time.Now()
	at.router.now = func() time.Time { return now }
	first, rr := at.login(t, "valid-token", false)
	if rr.Code != http.StatusOK {
		t.Fatal(rr.Code)
	}
	now = now.Add(9 * time.Hour)
	_, rr = at.login(t, "valid-token", false)
	if rr.Code != http.StatusOK {
		t.Fatal(rr.Code)
	}
	at.router.csrfMu.Lock()
	_, retained := at.router.csrf[first.session.Value]
	count := len(at.router.csrf)
	at.router.csrfMu.Unlock()
	if retained || count != 1 {
		t.Fatalf("expired CSRF retained=%v count=%d", retained, count)
	}

	at.router.maxCSRF = 1
	now = time.Now()
	at.router.csrfMu.Lock()
	at.router.csrf = make(map[string]csrfRecord)
	at.router.csrfMu.Unlock()
	first, _ = at.login(t, "valid-token", false)
	_, rr = at.login(t, "valid-token", false)
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("CSRF-cap login status=%d, want 429", rr.Code)
	}
	if _, ok := at.sessions.Get(first.session.Value); !ok {
		t.Fatal("capacity rejection evicted the existing session")
	}
	at.router.csrfMu.Lock()
	count = len(at.router.csrf)
	at.router.csrfMu.Unlock()
	if count != 1 {
		t.Fatalf("CSRF capacity count=%d, want 1", count)
	}
}

func TestLoginSetsSecureOpaqueCookiesAndDoesNotEchoToken(t *testing.T) {
	at := newAPITest(t)
	first, rr := at.login(t, "valid-token", true)
	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	if first.session == nil || first.csrf == nil {
		t.Fatalf("missing cookies: %#v", rr.Result().Cookies())
	}
	if !first.session.HttpOnly || first.session.SameSite != http.SameSiteStrictMode || first.session.Path != "/" || !first.session.Secure {
		t.Fatalf("unsafe session cookie: %#v", first.session)
	}
	if first.csrf.HttpOnly || first.csrf.SameSite != http.SameSiteStrictMode || first.csrf.Path != "/" || !first.csrf.Secure {
		t.Fatalf("unsafe CSRF cookie: %#v", first.csrf)
	}
	if len(first.session.Value) != 43 || len(first.csrf.Value) != 43 {
		t.Fatalf("session/CSRF values are not random 32-byte base64url tokens")
	}
	if strings.Contains(rr.Body.String(), "valid-token") || first.body["csrfToken"] != first.csrf.Value {
		t.Fatalf("unexpected login response: %s", rr.Body.String())
	}
	second, _ := at.login(t, "valid-token", false)
	if second.session.Value == first.session.Value || second.csrf.Value == first.csrf.Value {
		t.Fatal("login did not generate fresh random session and CSRF tokens")
	}
	if second.session.Secure || second.csrf.Secure {
		t.Fatal("plain HTTP localhost login must not force Secure cookies")
	}
}

func TestTLSTerminatingProxySetsSecureLoginAndLogoutCookies(t *testing.T) {
	at := newAPITest(t, true)
	login, rr := at.login(t, "valid-token", false) // proxy-terminated TLS: req.TLS is nil
	if rr.Code != http.StatusOK {
		t.Fatalf("login status=%d body=%s", rr.Code, rr.Body.String())
	}
	if login.session == nil || !login.session.Secure || login.csrf == nil || !login.csrf.Secure {
		t.Fatalf("proxy login cookies are not Secure: session=%v csrf=%v", login.session, login.csrf)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/logout", nil)
	req.Header.Set("Origin", testOrigin)
	req.Header.Set("X-CSRF-Token", login.csrf.Value)
	req.AddCookie(login.session)
	req.AddCookie(login.csrf)
	req.TLS = nil
	logout := at.serve(req)
	if logout.Code != http.StatusNoContent {
		t.Fatalf("logout status=%d body=%s", logout.Code, logout.Body.String())
	}
	cookies := logout.Result().Cookies()
	if len(cookies) != 2 {
		t.Fatalf("logout returned %d cookies, want 2", len(cookies))
	}
	for _, cookie := range cookies {
		if !cookie.Secure || cookie.MaxAge >= 0 {
			t.Errorf("logout cookie %s is not a Secure deletion cookie: %+v", cookie.Name, cookie)
		}
	}
}

func TestLoginBoundsBodyAndAuditsFailureWithoutToken(t *testing.T) {
	at := newAPITest(t)
	_, rr := at.login(t, "invalid-secret-token", false)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("invalid login status=%d", rr.Code)
	}
	if strings.Contains(at.audit.String(), "invalid-secret-token") || !strings.Contains(at.audit.String(), "login_failure") {
		t.Fatalf("unsafe or missing login audit: %s", at.audit.String())
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/token", strings.NewReader(`{"token":"`+strings.Repeat("x", 17*1024)+`"}`))
	req.Header.Set("Origin", testOrigin)
	if got := at.serve(req).Code; got != http.StatusBadRequest {
		t.Fatalf("oversized login status=%d, want 400", got)
	}
}

func TestMutationsRequireSameOriginAndRandomCSRFToken(t *testing.T) {
	at := newAPITest(t)
	body := `{"metadata":{"name":"web","namespace":"shop"},"spec":{"workloadRef":{"kind":"Deployment","name":"web"}}}`
	req := at.request(t, http.MethodPost, "/api/v1/policies?namespace=shop", strings.NewReader(body))
	req.Header.Del("Origin")
	if rr := at.serve(req); rr.Code != http.StatusForbidden {
		t.Fatalf("missing Origin status=%d body=%s", rr.Code, rr.Body.String())
	}
	req = at.request(t, http.MethodPost, "/api/v1/policies?namespace=shop", strings.NewReader(body))
	req.Header.Del("X-CSRF-Token")
	if rr := at.serve(req); rr.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF status=%d body=%s", rr.Code, rr.Body.String())
	}
	req = at.request(t, http.MethodPost, "/api/v1/policies?namespace=shop", strings.NewReader(body))
	req.Header.Set("X-CSRF-Token", "wrong")
	if rr := at.serve(req); rr.Code != http.StatusForbidden {
		t.Fatalf("wrong CSRF status=%d body=%s", rr.Code, rr.Body.String())
	}
	req = at.request(t, http.MethodPost, "/api/v1/policies?namespace=shop", strings.NewReader(body))
	if rr := at.serve(req); rr.Code != http.StatusCreated {
		t.Fatalf("valid mutation status=%d body=%s", rr.Code, rr.Body.String())
	}
}

func TestLogoutDeletesOnlyCurrentOpaqueSession(t *testing.T) {
	at := newAPITest(t)
	first, _ := at.login(t, "valid-token", false)
	second, _ := at.login(t, "valid-token", false)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/logout", nil)
	req.AddCookie(first.session)
	req.AddCookie(first.csrf)
	req.Header.Set("Origin", testOrigin)
	req.Header.Set("X-CSRF-Token", first.csrf.Value)
	rr := at.serve(req)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("logout status=%d body=%s", rr.Code, rr.Body.String())
	}
	deleted := false
	for _, cookie := range rr.Result().Cookies() {
		if cookie.Name == sessionCookieName && cookie.MaxAge < 0 && cookie.Path == "/" {
			deleted = true
		}
	}
	if !deleted {
		t.Fatal("logout did not expire the session cookie")
	}
	if _, ok := at.sessions.Get(first.session.Value); ok {
		t.Fatal("current session remains valid")
	}
	if _, ok := at.sessions.Get(second.session.Value); !ok {
		t.Fatal("logout deleted another session")
	}
}

func TestPolicyCreationAppliesPointerDefaultsAndCaptureAuthorization(t *testing.T) {
	at := newAPITest(t)
	body := `{"metadata":{"name":"web","namespace":"shop","labels":{"ignored":"no"}},"spec":{"workloadRef":{"kind":"Deployment","name":"web"},"storeRaw":false,"snapLen":0}}`
	req := at.request(t, http.MethodPost, "/api/v1/policies?namespace=shop", strings.NewReader(body))
	if rr := at.serve(req); rr.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", rr.Code, rr.Body.String())
	}
	var policy kubecapv1.CapturePolicy
	if err := at.kube.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: "web"}, &policy); err != nil {
		t.Fatal(err)
	}
	if policy.Spec.StoreRaw == nil || *policy.Spec.StoreRaw || policy.Spec.SnapLen == nil || *policy.Spec.SnapLen != 0 {
		t.Fatalf("explicit zero/false overwritten: %#v", policy.Spec)
	}
	if policy.Spec.CaptureMode != "auto" || policy.Spec.Interface != "any" || policy.Spec.MaxPacketsPerSecond != 1000 || policy.Spec.MaxBytesPerSecond != 1048576 {
		t.Fatalf("defaults missing: %#v", policy.Spec)
	}
	if policy.Labels["ignored"] != "" {
		t.Fatal("client metadata other than name/namespace was accepted")
	}
	if !strings.Contains(at.audit.String(), "policy_change") || strings.Contains(at.audit.String(), "valid-token") {
		t.Fatalf("unsafe policy audit: %s", at.audit.String())
	}

	other := newAPITest(t)
	delete(other.allowed, "other/capture")
	other.allowed["other/viewtraffic"] = true
	otherBody := strings.ReplaceAll(body, `"namespace":"shop"`, `"namespace":"other"`)
	req = other.request(t, http.MethodPost, "/api/v1/policies?namespace=other", strings.NewReader(otherBody))
	if rr := other.serve(req); rr.Code != http.StatusForbidden {
		t.Fatalf("capture denial status=%d body=%s", rr.Code, rr.Body.String())
	}
}

func TestPolicyUpdatePreservesMetadataAndRejectsWorkloadRefChanges(t *testing.T) {
	at := newAPITest(t)
	original := &kubecapv1.CapturePolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "shop", Labels: map[string]string{"keep": "yes"}},
		Spec:       kubecapv1.CapturePolicySpec{WorkloadRef: kubecapv1.WorkloadRef{Kind: "Deployment", Name: "web"}},
	}
	if err := at.kube.Create(context.Background(), original); err != nil {
		t.Fatal(err)
	}
	body := `{"metadata":{"name":"renamed","namespace":"other"},"spec":{"workloadRef":{"kind":"Deployment","name":"web"},"storeRaw":false}}`
	req := at.request(t, http.MethodPut, "/api/v1/policies/web?namespace=shop", strings.NewReader(body))
	if rr := at.serve(req); rr.Code != http.StatusOK {
		t.Fatalf("update status=%d body=%s", rr.Code, rr.Body.String())
	}
	var policy kubecapv1.CapturePolicy
	if err := at.kube.Get(context.Background(), types.NamespacedName{Namespace: "shop", Name: "web"}, &policy); err != nil {
		t.Fatal(err)
	}
	if policy.Name != "web" || policy.Namespace != "shop" || policy.Labels["keep"] != "yes" || policy.Spec.StoreRaw == nil || *policy.Spec.StoreRaw {
		t.Fatalf("update did not preserve metadata/pointer value: %#v", policy)
	}

	body = `{"spec":{"workloadRef":{"kind":"StatefulSet","name":"database"}}}`
	req = at.request(t, http.MethodPut, "/api/v1/policies/web?namespace=shop", strings.NewReader(body))
	if rr := at.serve(req); rr.Code != http.StatusBadRequest {
		t.Fatalf("immutable update status=%d body=%s", rr.Code, rr.Body.String())
	}
}

func TestPolicyDeleteRequiresCaptureAndRemovesResource(t *testing.T) {
	at := newAPITest(t)
	policy := &kubecapv1.CapturePolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "shop"},
		Spec:       kubecapv1.CapturePolicySpec{WorkloadRef: kubecapv1.WorkloadRef{Kind: "Deployment", Name: "web"}},
	}
	if err := at.kube.Create(t.Context(), policy); err != nil {
		t.Fatal(err)
	}
	req := at.request(t, http.MethodDelete, "/api/v1/policies/web?namespace=shop", nil)
	if rr := at.serve(req); rr.Code != http.StatusNoContent {
		t.Fatalf("delete status=%d body=%s", rr.Code, rr.Body.String())
	}
	if err := at.kube.Get(t.Context(), types.NamespacedName{Namespace: "shop", Name: "web"}, &kubecapv1.CapturePolicy{}); err == nil {
		t.Fatal("policy still exists after DELETE")
	}
}

func TestReadinessPingsClickHouseByDefault(t *testing.T) {
	at := newAPITest(t)
	at.store.pingErr = errors.New("ClickHouse unavailable")
	handler := NewRouter(Dependencies{Kubernetes: at.kube, Store: at.store})
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("default ClickHouse readiness status=%d body=%s", rr.Code, rr.Body.String())
	}
}

func TestReadinessChecksKubernetesByDefault(t *testing.T) {
	at := newAPITest(t)
	handler := NewRouter(Dependencies{Kubernetes: failingListClient{Client: at.kube}, Store: &fakeStore{}})
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("default Kubernetes readiness status=%d body=%s", rr.Code, rr.Body.String())
	}
}

func TestHealthAndReadinessAreUnauthenticatedAndFailClosed(t *testing.T) {
	at := newAPITest(t)
	for _, path := range []string{"/healthz", "/readyz"} {
		if rr := at.serve(httptest.NewRequest(http.MethodGet, path, nil)); rr.Code != http.StatusOK {
			t.Fatalf("%s status=%d body=%s", path, rr.Code, rr.Body.String())
		}
	}
	at.kubeReady = func(context.Context) error { return errors.New("Kubernetes unavailable") }
	if rr := at.serve(httptest.NewRequest(http.MethodGet, "/readyz", nil)); rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("Kubernetes readiness status=%d", rr.Code)
	}
	at.kubeReady = func(context.Context) error { return nil }
	at.store.pingErr = errors.New("ClickHouse unavailable")
	if rr := at.serve(httptest.NewRequest(http.MethodGet, "/readyz", nil)); rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("ClickHouse readiness status=%d", rr.Code)
	}
}
