package serverapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/gorilla/websocket"
	kubecapv1 "github.com/kubenetworks/kubecap/api/kubecap/v1alpha1"
	"github.com/kubenetworks/kubecap/internal/capture"
	"github.com/kubenetworks/kubecap/internal/ingest"
	"github.com/kubenetworks/kubecap/internal/observability"
	"github.com/kubenetworks/kubecap/internal/traffic"
	"github.com/prometheus/client_golang/prometheus"
	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestCapturedFrameIngestionProducesAuthorizedProtocolTree(t *testing.T) {
	at := newAPITest(t)
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: []byte{10, 0, 0, 1}, DstIP: []byte{8, 8, 8, 8}}
	udp := &layers.UDP{SrcPort: 53000, DstPort: 53}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	buffer := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		&layers.Ethernet{SrcMAC: []byte{0, 1, 2, 3, 4, 5}, DstMAC: []byte{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4},
		ip, udp, gopacket.Payload{1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	data := append([]byte(nil), buffer.Bytes()...)
	input := make(chan capture.Packet, 1)
	input <- capture.Packet{SessionID: "s", Generation: 7, Sequence: 9, Timestamp: time.Now().UTC(), LinkType: 1, OriginalLength: uint32(len(data)), Data: data}
	close(input)
	ingester := ingest.NewIngester(at.store, nil, ingest.Config{QueueSize: 1, BatchSize: 1, BatchInterval: time.Hour})
	if err := ingester.RunSession(context.Background(), traffic.SessionMetadata{SessionID: "s", Namespace: "shop"}, input); err != nil {
		t.Fatal(err)
	}
	req := at.request(t, http.MethodGet, "/api/v1/packets?namespace=shop&session=s", nil)
	rr := at.serve(req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	var response struct {
		Packets []struct {
			Details map[string]any `json:"details"`
		} `json:"packets"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Packets) != 1 || len(response.Packets[0].Details["layers"].([]any)) != 4 {
		t.Fatalf("captured protocol tree = %s", rr.Body.String())
	}
	network := response.Packets[0].Details["network"].(map[string]any)
	source := network["source"].(map[string]any)
	if source["value"] != "10.0.0.1" || source["offset"] != 26.0 {
		t.Fatalf("captured absolute source field = %#v", source)
	}
}

func TestPacketsRejectUnauthorizedNamespace(t *testing.T) {
	at := newAPITest(t)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/packets?namespace=other", nil)
	req.AddCookie(at.cookie(t, "alice"))
	rr := at.serve(req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	if at.store.packetFilter.Namespace != "" {
		t.Fatal("unauthorized request reached the store")
	}
}

func TestPacketQueriesApplyAuthorizedNamespaceFiltersAndDefaults(t *testing.T) {
	at := newAPITest(t)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/packets?namespace=shop&session=s&generation=7&workloadKind=Deployment&workloadName=web&pod=web-0&protocol=TCP&srcIP=10.0.0.1&dstPort=443&limit=5000&from=100&to=200", nil)
	req.AddCookie(at.cookie(t, "alice"))
	if rr := at.serve(req); rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	filter := at.store.packetFilter
	if filter.Namespace != "shop" || filter.SessionID != "s" || filter.Generation == nil || *filter.Generation != 7 || filter.WorkloadName != "web" || filter.PodName != "web-0" || filter.Protocol != "TCP" || filter.SrcIP != "10.0.0.1" || filter.DstPort == nil || *filter.DstPort != 443 {
		t.Fatalf("filter not propagated: %#v", filter)
	}
	if filter.Limit != 1000 || !filter.From.Equal(time.Unix(100, 0)) || !filter.To.Equal(time.Unix(200, 0)) {
		t.Fatalf("time/limit normalization incorrect: %#v", filter)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/packets?namespace=shop", nil)
	req.AddCookie(at.cookie(t, "alice"))
	if rr := at.serve(req); rr.Code != http.StatusOK {
		t.Fatalf("default query status=%d", rr.Code)
	}
	filter = at.store.packetFilter
	if filter.Limit != 200 || filter.From.IsZero() || filter.To.IsZero() || filter.To.Sub(filter.From) != 15*time.Minute {
		t.Fatalf("default query window/limit incorrect: %#v", filter)
	}
}

func TestPacketSummaryFilterRunsBeforeStoreLimit(t *testing.T) {
	at := newAPITest(t)
	at.store.packets = []traffic.PacketRecord{
		{Key: traffic.PacketKey{SessionID: "s", Generation: 1, Sequence: 1}, Metadata: traffic.SessionMetadata{Namespace: "shop"}, Summary: "unrelated first row"},
		{Key: traffic.PacketKey{SessionID: "s", Generation: 1, Sequence: 2}, Metadata: traffic.SessionMetadata{Namespace: "shop"}, Summary: "later row contains Needle"},
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/packets?namespace=shop&q=needle&limit=1", nil)
	req.AddCookie(at.cookie(t, "alice"))
	rr := at.serve(req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	var response struct {
		Packets []packetDTO `json:"packets"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Packets) != 1 || response.Packets[0].Sequence != 2 {
		t.Fatalf("summary filter was not applied before limit: %s", rr.Body.String())
	}
	if at.store.packetFilter.Summary != "needle" {
		t.Fatalf("summary filter not propagated: %#v", at.store.packetFilter)
	}
}

func TestPacketCursorRoundTripsThroughAuthorizedStoreFilter(t *testing.T) {
	at := newAPITest(t)
	at.store.packets = []traffic.PacketRecord{
		{Key: traffic.PacketKey{SessionID: "s", Generation: 1, Sequence: 1}, Timestamp: time.Unix(10, 0)},
		{Key: traffic.PacketKey{SessionID: "s", Generation: 1, Sequence: 2}, Timestamp: time.Unix(11, 0)},
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/packets?namespace=shop&limit=2", nil)
	req.AddCookie(at.cookie(t, "alice"))
	rr := at.serve(req)
	var page struct {
		NextCursor string `json:"nextCursor"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &page); err != nil || page.NextCursor == "" {
		t.Fatalf("missing next cursor: %s err=%v", rr.Body.String(), err)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/packets?namespace=shop&limit=2&cursor="+url.QueryEscape(page.NextCursor), nil)
	req.AddCookie(at.cookie(t, "alice"))
	if rr := at.serve(req); rr.Code != http.StatusOK {
		t.Fatalf("cursor query status=%d body=%s", rr.Code, rr.Body.String())
	}
	cursor := at.store.packetFilter.Cursor
	if cursor == nil || cursor.SessionID != "s" || cursor.Generation != 1 || cursor.Sequence != 2 || !cursor.EventTime.Equal(time.Unix(11, 0)) {
		t.Fatalf("cursor filter=%#v", cursor)
	}
}

func TestPacketAndMessageDetailsAreRedactedWithoutViewPayload(t *testing.T) {
	at := newAPITest(t)
	delete(at.allowed, "shop/viewpayload")
	details := `{"target":"/login?token=query-secret","headers":{"Authorization":"Bearer header-secret","X-Safe":"visible"},"body":"body-secret","nested":{"payload":"nested-secret"}}`
	at.store.packets = []traffic.PacketRecord{{
		Key: traffic.PacketKey{SessionID: "s", Generation: 7, Sequence: 9}, Summary: "TCP 10.0.0.1 -> 10.0.0.2", DetailsJSON: details,
	}}
	at.store.messages = []traffic.ProtocolMessage{{
		Key: traffic.PacketKey{SessionID: "s", Generation: 7, Sequence: 9}, Method: "GET", Target: "/login?token=query-secret", DetailsJSON: details,
	}}
	for _, path := range []string{"/api/v1/packets?namespace=shop", "/api/v1/protocol-messages?namespace=shop"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.AddCookie(at.cookie(t, "alice"))
		rr := at.serve(req)
		if rr.Code != http.StatusOK {
			t.Fatalf("%s status=%d body=%s", path, rr.Code, rr.Body.String())
		}
		body := rr.Body.String()
		for _, secret := range []string{"query-secret", "header-secret", "body-secret", "nested-secret", "Authorization"} {
			if strings.Contains(body, secret) {
				t.Fatalf("%s leaked %q: %s", path, secret, body)
			}
		}
		if !strings.Contains(body, "visible") || !strings.Contains(body, "/login") {
			t.Fatalf("%s removed safe metadata: %s", path, body)
		}
	}
	if at.store.messageFilter.Namespace != "shop" {
		t.Fatalf("message namespace was not authorized: %#v", at.store.messageFilter)
	}
	metrics := httptest.NewRecorder()
	observability.NewAdminHandler(at.metrics).ServeHTTP(metrics, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(metrics.Body.String(), "kubecap_sar_denials_total 2") {
		t.Fatalf("viewpayload SAR denials were not counted: %s", metrics.Body.String())
	}
}

func TestPacketDetailSeparatesViewTrafficAndViewPayload(t *testing.T) {
	at := newAPITest(t)
	at.store.packets = []traffic.PacketRecord{{
		Key: traffic.PacketKey{SessionID: "s", Generation: 7, Sequence: 9}, Metadata: traffic.SessionMetadata{Namespace: "shop", SessionID: "s"},
		DetailsJSON: `{"headers":{"Authorization":"Bearer header-secret"},"target":"/private?token=query-secret"}`,
	}}
	at.store.raw = []traffic.RawPacket{{Key: traffic.PacketKey{SessionID: "s", Generation: 7, Sequence: 9}, Data: []byte{0, 1, 2, 255}}}
	id := base64.RawURLEncoding.EncodeToString([]byte("s:7:9"))

	delete(at.allowed, "shop/viewpayload")
	req := httptest.NewRequest(http.MethodGet, "/api/v1/packets/"+id+"?namespace=shop", nil)
	req.AddCookie(at.cookie(t, "alice"))
	rr := at.serve(req)
	if rr.Code != http.StatusOK || strings.Contains(rr.Body.String(), "rawBase64") || strings.Contains(rr.Body.String(), "header-secret") || strings.Contains(rr.Body.String(), "query-secret") {
		t.Fatalf("viewtraffic detail leaked payload: status=%d body=%s", rr.Code, rr.Body.String())
	}
	if at.store.packetFilter.Sequence == nil || *at.store.packetFilter.Sequence != 9 || at.store.packetFilter.Limit != 1 {
		t.Fatalf("detail did not query exact packet key: %#v", at.store.packetFilter)
	}

	full := newAPITest(t)
	full.store.packets = at.store.packets
	full.store.raw = at.store.raw
	req = httptest.NewRequest(http.MethodGet, "/api/v1/packets/"+id+"?namespace=shop", nil)
	req.AddCookie(full.cookie(t, "alice"))
	rr = full.serve(req)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "rawBase64") || !strings.Contains(rr.Body.String(), "AAEC/w==") || !strings.Contains(rr.Body.String(), "header-secret") || !strings.Contains(rr.Body.String(), "query-secret") {
		t.Fatalf("viewpayload detail incomplete: status=%d body=%s", rr.Code, rr.Body.String())
	}
}

func TestPacketDetailRawStorageFailureReturnsGeneric500(t *testing.T) {
	at := newAPITest(t)
	key := traffic.PacketKey{SessionID: "s", Generation: 7, Sequence: 9}
	at.store.packets = []traffic.PacketRecord{{Key: key, Metadata: traffic.SessionMetadata{Namespace: "shop", SessionID: "s"}}}
	at.store.rawErr = errors.New("ClickHouse secret storage internals")
	req := httptest.NewRequest(http.MethodGet, "/api/v1/packets/"+encodePacketID(key)+"?namespace=shop", nil)
	req.AddCookie(at.cookie(t, "alice"))
	rr := at.serve(req)
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), "secret storage internals") || strings.Contains(rr.Body.String(), "rawBase64") {
		t.Fatalf("raw storage failure leaked details or payload: %s", rr.Body.String())
	}
}

func TestPacketDetailWithoutRawBytesStillReturnsMetadata(t *testing.T) {
	at := newAPITest(t)
	key := traffic.PacketKey{SessionID: "s", Generation: 7, Sequence: 9}
	at.store.packets = []traffic.PacketRecord{{Key: key, Metadata: traffic.SessionMetadata{Namespace: "shop", SessionID: "s"}, Summary: "metadata only"}}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/packets/"+encodePacketID(key)+"?namespace=shop", nil)
	req.AddCookie(at.cookie(t, "alice"))
	rr := at.serve(req)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "metadata only") || strings.Contains(rr.Body.String(), "rawBase64") {
		t.Fatalf("metadata-only detail status=%d body=%s", rr.Code, rr.Body.String())
	}
}

func TestWorkloadsAndSessionsRequireNamespaceAuthorization(t *testing.T) {
	at := newAPITest(t)
	for _, path := range []string{"/api/v1/workloads?namespace=shop", "/api/v1/sessions?namespace=shop", "/api/v1/policies?namespace=shop"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.AddCookie(at.cookie(t, "alice"))
		rr := at.serve(req)
		if rr.Code != http.StatusOK {
			t.Fatalf("%s status=%d body=%s", path, rr.Code, rr.Body.String())
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/sessions?namespace=other", nil)
	req.AddCookie(at.cookie(t, "alice"))
	if rr := at.serve(req); rr.Code != http.StatusForbidden {
		t.Fatalf("cross-namespace sessions status=%d", rr.Code)
	}

	var sessions struct {
		Sessions []kubecapv1.CaptureSession `json:"sessions"`
	}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/sessions?namespace=shop", nil)
	req.AddCookie(at.cookie(t, "alice"))
	rr := at.serve(req)
	if err := json.Unmarshal(rr.Body.Bytes(), &sessions); err != nil || len(sessions.Sessions) != 1 || sessions.Sessions[0].Status.SessionID != "s" {
		t.Fatalf("unexpected sessions: %s err=%v", rr.Body.String(), err)
	}

	if err := at.kube.Create(t.Context(), &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "db", Namespace: "shop"}}); err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/workloads?namespace=shop", nil)
	req.AddCookie(at.cookie(t, "alice"))
	rr = at.serve(req)
	if !strings.Contains(rr.Body.String(), `"name":"web"`) || !strings.Contains(rr.Body.String(), `"name":"db"`) {
		t.Fatalf("workloads missing Deployment/StatefulSet: %s", rr.Body.String())
	}
}

func TestWorkloadListingFailsClosedBeforeBackendOnAppsDenial(t *testing.T) {
	for _, test := range []struct {
		name string
		key  string
	}{
		{name: "deployment list", key: "shop/list/apps/deployments"},
		{name: "deployment get", key: "shop/get/apps/deployments"},
		{name: "statefulset list", key: "shop/list/apps/statefulsets"},
		{name: "statefulset get", key: "shop/get/apps/statefulsets"},
	} {
		t.Run(test.name, func(t *testing.T) {
			at := newAPITest(t)
			delete(at.allowed, test.key)
			kube := &countingListClient{Client: at.kube}
			at.handler = NewRouter(Dependencies{
				Authenticator:  at.authenticator,
				Authorizer:     at.authorizer,
				Kubernetes:     kube,
				Metrics:        observability.NewMetrics(prometheus.NewRegistry()),
				AllowedOrigins: []string{testOrigin},
			})
			req := httptest.NewRequest(http.MethodGet, "/api/v1/workloads?namespace=shop", nil)
			req.AddCookie(at.cookie(t, "alice"))
			rr := at.serve(req)
			if rr.Code != http.StatusForbidden {
				t.Fatalf("status=%d body=%s, want 403", rr.Code, rr.Body.String())
			}
			if kube.lists.Load() != 0 {
				t.Fatalf("denied apps access reached %d backend lists", kube.lists.Load())
			}
		})
	}
}

func TestWebSocketQueueMetricTracksRealHubBacklog(t *testing.T) {
	registry := prometheus.NewPedanticRegistry()
	hub := ingest.NewHub(1)
	_ = NewRouter(Dependencies{Hub: hub, Metrics: observability.NewMetrics(registry)})
	const sessionID = "25d60e0d-d6cb-49cd-9939-57d27837b0ee"
	events, cancel := hub.Subscribe(sessionID, 2)
	defer cancel()
	assertDepth := func(expected string) {
		t.Helper()
		rr := httptest.NewRecorder()
		observability.NewAdminHandler(registry).ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		want := `kubecap_websocket_client_queue{session="` + sessionID + `"} ` + expected
		if !strings.Contains(rr.Body.String(), want) {
			t.Fatalf("queue metric missing %q:\n%s", want, rr.Body.String())
		}
	}
	hub.Publish(traffic.PacketRecord{Key: traffic.PacketKey{SessionID: sessionID, Generation: 1, Sequence: 1}})
	assertDepth("1")
	hub.Publish(traffic.PacketRecord{Key: traffic.PacketKey{SessionID: sessionID, Generation: 1, Sequence: 2}})
	assertDepth("2")
	hub.Publish(traffic.PacketRecord{Key: traffic.PacketKey{SessionID: sessionID, Generation: 1, Sequence: 3}})
	assertDepth("1")
	if event := <-events; event.Gap == nil {
		t.Fatalf("full queue did not compact to gap: %#v", event)
	}
	cancel()
	assertDepth("0")
}

func TestWebSocketRequiresOriginNamespaceAndSessionMembership(t *testing.T) {
	for _, test := range []struct {
		name       string
		target     string
		origin     string
		cookie     bool
		wantStatus int
	}{
		{name: "no cookie", target: "/api/v1/live?namespace=shop&session=s", origin: testOrigin, wantStatus: http.StatusUnauthorized},
		{name: "cross namespace", target: "/api/v1/live?namespace=other&session=s", origin: testOrigin, cookie: true, wantStatus: http.StatusForbidden},
		{name: "wrong origin", target: "/api/v1/live?namespace=shop&session=s", origin: "https://attacker.test", cookie: true, wantStatus: http.StatusForbidden},
		{name: "missing session membership", target: "/api/v1/live?namespace=shop&session=missing", origin: testOrigin, cookie: true, wantStatus: http.StatusNotFound},
	} {
		t.Run(test.name, func(t *testing.T) {
			at := newAPITest(t)
			server := httptest.NewServer(at.handler)
			defer server.Close()
			target := "ws" + strings.TrimPrefix(server.URL, "http") + test.target
			header := http.Header{"Origin": []string{test.origin}}
			if test.cookie {
				header.Set("Cookie", at.cookie(t, "alice").String())
			}
			conn, response, err := websocket.DefaultDialer.Dial(target, header)
			if conn != nil {
				conn.Close()
			}
			if err == nil || response == nil || response.StatusCode != test.wantStatus {
				status := 0
				if response != nil {
					status = response.StatusCode
				}
				t.Fatalf("WebSocket err=%v status=%d, want %d", err, status, test.wantStatus)
			}
		})
	}
}

func TestWebSocketSendsRedactedPacketsAndJSONGaps(t *testing.T) {
	at := newAPITest(t)
	at.hub.events <- traffic.LiveEvent{Packet: &traffic.PacketRecord{
		Key: traffic.PacketKey{SessionID: "s", Generation: 1, Sequence: 2}, SrcIP: "10.0.0.1", DstIP: "10.0.0.2",
		DetailsJSON: `{"body":"websocket-body-secret","headers":{"Authorization":"Bearer websocket-header-secret"}}`,
	}}
	at.hub.events <- traffic.LiveEvent{Gap: &traffic.Gap{SessionID: "s", Generation: 7, FirstSequence: 6, ThroughSequence: 8, LastSequence: 8}}
	server := httptest.NewServer(at.handler)
	defer server.Close()
	target := "ws" + strings.TrimPrefix(server.URL, "http") + "/api/v1/live?namespace=shop&session=s"
	header := http.Header{"Origin": []string{testOrigin}, "Cookie": []string{at.cookie(t, "alice").String()}}
	conn, _, err := websocket.DefaultDialer.Dial(target, header)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	_, packetJSON, err := conn.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(packetJSON), `"type":"packet"`) || strings.Contains(string(packetJSON), "websocket-body-secret") || strings.Contains(string(packetJSON), "websocket-header-secret") {
		t.Fatalf("unsafe packet event: %s", packetJSON)
	}
	_, gapJSON, err := conn.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	var gap struct {
		Type            string `json:"type"`
		SessionID       string `json:"sessionID"`
		Generation      uint64 `json:"generation"`
		FirstSequence   uint64 `json:"fromSequence"`
		ThroughSequence uint64 `json:"throughSequence"`
		LastSequence    uint64 `json:"lastSequence"`
	}
	if err := json.Unmarshal(gapJSON, &gap); err != nil || gap.Type != "gap" || gap.SessionID != "s" || gap.Generation != 7 || gap.FirstSequence != 6 || gap.ThroughSequence != 8 || gap.LastSequence != 8 {
		t.Fatalf("gap event=%s err=%v", gapJSON, err)
	}
}

func TestWebSocketBatchesQueuedPacketsWithoutHidingGapOrSecrets(t *testing.T) {
	at := newAPITest(t)
	for sequence := uint64(1); sequence <= 3; sequence++ {
		at.hub.events <- traffic.LiveEvent{Packet: &traffic.PacketRecord{
			Key:         traffic.PacketKey{SessionID: "s", Generation: 1, Sequence: sequence},
			DetailsJSON: `{"body":"batch-secret"}`,
		}}
	}
	at.hub.events <- traffic.LiveEvent{Gap: &traffic.Gap{SessionID: "s", LastSequence: 3}}
	server := httptest.NewServer(at.handler)
	defer server.Close()
	target := "ws" + strings.TrimPrefix(server.URL, "http") + "/api/v1/live?namespace=shop&session=s"
	header := http.Header{"Origin": []string{testOrigin}, "Cookie": []string{at.cookie(t, "alice").String()}}
	conn, _, err := websocket.DefaultDialer.Dial(target, header)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	_, batchJSON, err := conn.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	var batch struct {
		Type    string `json:"type"`
		Packets []struct {
			Sequence uint64 `json:"sequence"`
		} `json:"packets"`
	}
	if err := json.Unmarshal(batchJSON, &batch); err != nil {
		t.Fatal(err)
	}
	if batch.Type != "batch" || len(batch.Packets) != 3 || strings.Contains(string(batchJSON), "batch-secret") {
		t.Fatalf("bounded redacted batch=%s", batchJSON)
	}
	for index, packet := range batch.Packets {
		if packet.Sequence != uint64(index+1) {
			t.Fatalf("batch sequence order=%s", batchJSON)
		}
	}
	_, gapJSON, err := conn.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gapJSON), `"type":"gap"`) || !strings.Contains(string(gapJSON), `"lastSequence":3`) {
		t.Fatalf("gap did not follow complete batch: %s", gapJSON)
	}
}

func TestCollectLivePacketBatchIsBounded(t *testing.T) {
	events := make(chan traffic.LiveEvent, 128)
	for sequence := uint64(1); sequence <= 100; sequence++ {
		events <- traffic.LiveEvent{Packet: &traffic.PacketRecord{Key: traffic.PacketKey{SessionID: "s", Generation: 1, Sequence: sequence}}}
	}
	first := <-events
	packets, gap, closed := collectLivePacketBatch(events, first)
	if len(packets) != webSocketBatchSize || gap != nil || closed {
		t.Fatalf("batch len=%d gap=%v closed=%t", len(packets), gap, closed)
	}
	if packets[0].Key.Sequence != 1 || packets[len(packets)-1].Key.Sequence != webSocketBatchSize || len(events) != 36 {
		t.Fatalf("batch order/bounds first=%d last=%d remaining=%d", packets[0].Key.Sequence, packets[len(packets)-1].Key.Sequence, len(events))
	}
}

func TestQueryParametersRejectMalformedValues(t *testing.T) {
	at := newAPITest(t)
	for _, target := range []string{
		"/api/v1/packets",
		"/api/v1/packets?namespace=shop&from=not-a-time",
		"/api/v1/packets?namespace=shop&generation=-1",
		"/api/v1/packets?namespace=shop&srcPort=70000",
		"/api/v1/protocol-messages?namespace=shop&limit=nope",
	} {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.AddCookie(at.cookie(t, "alice"))
		if rr := at.serve(req); rr.Code != http.StatusBadRequest {
			t.Errorf("%s status=%d body=%s", target, rr.Code, rr.Body.String())
		}
	}
}
