// Command testserver provides deterministic dependencies for production-Router browser tests.
package main

import (
	"context"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	kubecapv1 "github.com/kubenetworks/kubecap/api/kubecap/v1alpha1"
	"github.com/kubenetworks/kubecap/internal/auth"
	"github.com/kubenetworks/kubecap/internal/serverapi"
	"github.com/kubenetworks/kubecap/internal/storage/clickhouse"
	"github.com/kubenetworks/kubecap/internal/traffic"
	appsv1 "k8s.io/api/apps/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	kubernetesfake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"
	ctrlfake "sigs.k8s.io/controller-runtime/pkg/client/fake"
)

const (
	namespace = "shop"
	sessionID = "11111111-1111-1111-1111-111111111111"
)

type fixtureStore struct {
	mu      sync.Mutex
	packets []traffic.PacketRecord
	raw     []traffic.RawPacket
}

func port(value int) *uint16 {
	converted := uint16(value)
	return &converted
}

func fixturePacket(sequence uint64, summary string) (traffic.PacketRecord, traffic.RawPacket) {
	key := traffic.PacketKey{SessionID: sessionID, Generation: 1, Sequence: sequence}
	payload := []byte("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n")
	record := traffic.PacketRecord{
		Key:       key,
		Metadata:  traffic.SessionMetadata{SessionID: sessionID, Namespace: namespace, WorkloadKind: "Deployment", WorkloadName: "web", PodName: "web-0"},
		Timestamp: time.Now().UTC(), LinkType: 1, OriginalLength: uint32(len(payload)), CapturedLength: uint32(len(payload)),
		SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: port(12345), DstPort: port(80),
		TransportProtocol: "TCP", Layers: []string{"Ethernet", "IPv4", "TCP", "HTTP"}, Summary: summary,
		DetailsJSON: `{"method":{"value":"GET","offset":0,"length":3},"target":"/","headers":{"Host":"example.test"}}`,
	}
	return record, traffic.RawPacket{Key: key, Timestamp: record.Timestamp, LinkType: 1, OriginalLength: uint32(len(payload)), Data: payload}
}

func (s *fixtureStore) add(record traffic.PacketRecord, raw traffic.RawPacket) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for index := range s.packets {
		if s.packets[index].Key == record.Key {
			s.packets[index], s.raw[index] = record, raw
			return
		}
	}
	s.packets = append(s.packets, record)
	s.raw = append(s.raw, raw)
}

func matches(record traffic.PacketRecord, filter clickhouse.PacketFilter) bool {
	if filter.Namespace != "" && record.Metadata.Namespace != filter.Namespace || filter.SessionID != "" && record.Key.SessionID != filter.SessionID ||
		filter.Generation != nil && record.Key.Generation != *filter.Generation || filter.Sequence != nil && record.Key.Sequence != *filter.Sequence ||
		filter.Protocol != "" && record.TransportProtocol != filter.Protocol || filter.Summary != "" && !strings.Contains(strings.ToLower(record.Summary), strings.ToLower(filter.Summary)) ||
		filter.WorkloadKind != "" && record.Metadata.WorkloadKind != filter.WorkloadKind || filter.WorkloadName != "" && record.Metadata.WorkloadName != filter.WorkloadName ||
		filter.PodName != "" && record.Metadata.PodName != filter.PodName || !filter.From.IsZero() && record.Timestamp.Before(filter.From) ||
		!filter.To.IsZero() && !record.Timestamp.Before(filter.To) {
		return false
	}
	return true
}

func (s *fixtureStore) selected(filter clickhouse.PacketFilter) []traffic.PacketRecord {
	var result []traffic.PacketRecord
	for _, record := range s.packets {
		if matches(record, filter) {
			result = append(result, record)
		}
	}
	if filter.Limit > 0 && len(result) > filter.Limit {
		result = result[:filter.Limit]
	}
	return result
}

func (s *fixtureStore) QueryPackets(_ context.Context, filter clickhouse.PacketFilter) ([]traffic.PacketRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]traffic.PacketRecord(nil), s.selected(filter)...), nil
}

func (s *fixtureStore) QueryMessages(context.Context, serverapi.MessageFilter) ([]traffic.ProtocolMessage, error) {
	return []traffic.ProtocolMessage{}, nil
}

func (s *fixtureStore) ReadRawPacket(_ context.Context, key traffic.PacketKey) (traffic.RawPacket, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, raw := range s.raw {
		if raw.Key == key {
			raw.Data = append([]byte(nil), raw.Data...)
			return raw, nil
		}
	}
	return traffic.RawPacket{}, clickhouse.ErrRawPacketNotFound
}

func (s *fixtureStore) ExportCoverage(_ context.Context, filter clickhouse.PacketFilter) (serverapi.ExportCoverage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	selected := s.selected(clickhouse.PacketFilter{Namespace: filter.Namespace, SessionID: filter.SessionID, Generation: filter.Generation, From: filter.From, To: filter.To})
	coverage := serverapi.ExportCoverage{Total: uint64(len(selected)), LinkTypes: []uint16{1}}
	for _, record := range selected {
		found := false
		for _, raw := range s.raw {
			if raw.Key == record.Key {
				found = true
				break
			}
		}
		if !found {
			coverage.Missing++
		}
		if record.CapturedLength < record.OriginalLength {
			coverage.Truncated = true
		}
	}
	if coverage.Total == 0 {
		coverage.LinkTypes = nil
	}
	return coverage, nil
}

func (s *fixtureStore) StreamRaw(_ context.Context, filter clickhouse.PacketFilter, emit func(traffic.RawPacket) error) error {
	s.mu.Lock()
	selected := s.selected(clickhouse.PacketFilter{Namespace: filter.Namespace, SessionID: filter.SessionID, Generation: filter.Generation, From: filter.From, To: filter.To})
	keys := make(map[traffic.PacketKey]bool, len(selected))
	for _, record := range selected {
		keys[record.Key] = true
	}
	rawPackets := append([]traffic.RawPacket(nil), s.raw...)
	s.mu.Unlock()
	for _, raw := range rawPackets {
		if keys[raw.Key] {
			raw.Data = append([]byte(nil), raw.Data...)
			if err := emit(raw); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *fixtureStore) StreamExport(_ context.Context, filter clickhouse.PacketFilter, emit func(clickhouse.ExportRecord) error) error {
	s.mu.Lock()
	selected := s.selected(clickhouse.PacketFilter{Namespace: filter.Namespace, SessionID: filter.SessionID, Generation: filter.Generation, From: filter.From, To: filter.To})
	rawByKey := make(map[traffic.PacketKey]traffic.RawPacket, len(s.raw))
	for _, raw := range s.raw {
		rawByKey[raw.Key] = raw
	}
	s.mu.Unlock()
	for _, record := range selected {
		record := clickhouse.ExportRecord{Packet: record}
		if raw, exists := rawByKey[record.Packet.Key]; exists {
			raw.Data = append([]byte(nil), raw.Data...)
			record.Raw = &raw
		}
		if err := emit(record); err != nil {
			return err
		}
	}
	return nil
}

type browserHub struct {
	mu          sync.Mutex
	subscribers map[int]chan traffic.LiveEvent
	nextID      int
}

func newBrowserHub() *browserHub {
	return &browserHub{subscribers: make(map[int]chan traffic.LiveEvent)}
}

func (h *browserHub) Subscribe(id string, size int) (<-chan traffic.LiveEvent, func()) {
	if size <= 0 {
		size = 16
	}
	channel := make(chan traffic.LiveEvent, size)
	h.mu.Lock()
	subscriberID := h.nextID
	h.nextID++
	h.subscribers[subscriberID] = channel
	h.mu.Unlock()
	var once sync.Once
	return channel, func() {
		once.Do(func() {
			h.mu.Lock()
			delete(h.subscribers, subscriberID)
			close(channel)
			h.mu.Unlock()
		})
	}
}

func (h *browserHub) publish(event traffic.LiveEvent) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, channel := range h.subscribers {
		channel <- event
	}
}

func kubernetesClient() (ctrlclient.Client, *auth.Authenticator, *auth.Authorizer, error) {
	tokens := kubernetesfake.NewSimpleClientset()
	tokens.Fake.PrependReactor("create", "tokenreviews", func(action k8stesting.Action) (bool, runtime.Object, error) {
		review := action.(k8stesting.CreateAction).GetObject().(*authenticationv1.TokenReview)
		review.Status.Authenticated = review.Spec.Token == "valid-token" || review.Spec.Token == "viewer-token"
		if review.Status.Authenticated {
			review.Status.User.Username = "alice"
			if review.Spec.Token == "viewer-token" {
				review.Status.User.Username = "viewer"
			}
		}
		return true, review, nil
	})
	sessions := auth.NewSessionStore(time.Hour)
	authenticator := auth.NewAuthenticator(tokens.AuthenticationV1().TokenReviews(), sessions)

	access := kubernetesfake.NewSimpleClientset()
	access.Fake.PrependReactor("create", "subjectaccessreviews", func(action k8stesting.Action) (bool, runtime.Object, error) {
		review := action.(k8stesting.CreateAction).GetObject().(*authorizationv1.SubjectAccessReview)
		attributes := review.Spec.ResourceAttributes
		review.Status.Allowed = attributes.Namespace == namespace && (attributes.Verb == "viewtraffic" || review.Spec.User == "alice")
		return true, review, nil
	})
	authorizer := auth.NewAuthorizer(access.AuthorizationV1().SubjectAccessReviews())

	scheme := runtime.NewScheme()
	if err := kubecapv1.AddToScheme(scheme); err != nil {
		return nil, nil, nil, err
	}
	if err := appsv1.AddToScheme(scheme); err != nil {
		return nil, nil, nil, err
	}
	tracker := k8stesting.NewObjectTracker(scheme, serializer.NewCodecFactory(scheme).UniversalDecoder())
	client := ctrlfake.NewClientBuilder().WithScheme(scheme).WithObjectTracker(tracker).
		WithStatusSubresource(&kubecapv1.CapturePolicy{}, &kubecapv1.CaptureSession{}).WithObjects(
		&kubecapv1.CaptureSession{ObjectMeta: metav1.ObjectMeta{Name: "capture-web", Namespace: namespace}, Status: kubecapv1.CaptureSessionStatus{SessionID: sessionID, Generation: 1, Phase: "Running"}},
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: namespace}},
	).Build()
	return client, authenticator, authorizer, nil
}

func main() {
	store := &fixtureStore{}
	record, raw := fixturePacket(8, "GET /initial/8 HTTP/1.1")
	store.add(record, raw)
	hub := newBrowserHub()
	kubernetes, authenticator, authorizer, err := kubernetesClient()
	if err != nil {
		log.Fatal(err)
	}
	router := serverapi.NewRouter(serverapi.Dependencies{
		Authenticator: authenticator, Authorizer: authorizer, Store: store, Hub: hub, Kubernetes: kubernetes, LiveQueueSize: 32,
		KubernetesReadiness: func(context.Context) error { return nil }, ClickHouseReadiness: func(context.Context) error { return nil },
	})
	mux := http.NewServeMux()
	mux.HandleFunc("POST /__test/publish", func(w http.ResponseWriter, req *http.Request) {
		sequence, parseErr := strconv.ParseUint(req.URL.Query().Get("sequence"), 10, 64)
		if parseErr != nil {
			http.Error(w, "invalid sequence", http.StatusBadRequest)
			return
		}
		if req.URL.Query().Get("type") == "gap" {
			missed, missedRaw := fixturePacket(11, "GET /recovered/11 HTTP/1.1")
			store.add(missed, missedRaw)
			hub.publish(traffic.LiveEvent{Gap: &traffic.Gap{SessionID: sessionID, LastSequence: sequence}})
		} else {
			live, liveRaw := fixturePacket(sequence, "GET /live/"+strconv.FormatUint(sequence, 10)+" HTTP/1.1")
			store.add(live, liveRaw)
			hub.publish(traffic.LiveEvent{Packet: &live})
		}
		w.WriteHeader(http.StatusAccepted)
	})
	mux.Handle("/", router)
	log.Print("production Router browser fixture listening on 127.0.0.1:4173")
	if err := http.ListenAndServe("127.0.0.1:4173", mux); err != nil {
		log.Fatal(err)
	}
}
