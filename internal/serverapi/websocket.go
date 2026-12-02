package serverapi

import (
	"net/http"
	"time"

	"github.com/gorilla/websocket"
	kubecapv1 "github.com/kubenetworks/kubecap/api/kubecap/v1alpha1"
	"github.com/kubenetworks/kubecap/internal/auth"
	"github.com/kubenetworks/kubecap/internal/traffic"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	webSocketWriteWait  = 10 * time.Second
	webSocketPongWait   = 60 * time.Second
	webSocketPingPeriod = 50 * time.Second
	webSocketBatchSize  = traffic.LiveBatchSize
)

func (r *Router) live(w http.ResponseWriter, req *http.Request) {
	namespace := req.URL.Query().Get("namespace")
	sessionID := req.URL.Query().Get("session")
	if sessionID == "" {
		writeError(w, http.StatusBadRequest, "session is required")
		return
	}
	if origin := req.Header.Get("Origin"); origin == "" || !r.originAllowed(req, origin) {
		writeError(w, http.StatusForbidden, "origin is not allowed")
		return
	}
	if !r.authorize(w, req, namespace, auth.VerbViewTraffic) || !r.kubernetesAvailable(w) {
		return
	}
	var sessions kubecapv1.CaptureSessionList
	if err := r.deps.Kubernetes.List(req.Context(), &sessions, ctrlclient.InNamespace(namespace)); err != nil {
		writeError(w, http.StatusServiceUnavailable, "could not validate capture session")
		return
	}
	member := false
	for _, session := range sessions.Items {
		if session.Status.SessionID == sessionID {
			member = true
			break
		}
	}
	if !member {
		writeError(w, http.StatusNotFound, "capture session not found")
		return
	}
	if r.deps.Hub == nil {
		writeError(w, http.StatusServiceUnavailable, "live delivery unavailable")
		return
	}
	upgrader := websocket.Upgrader{
		ReadBufferSize: 4096, WriteBufferSize: 4096,
		CheckOrigin: func(req *http.Request) bool { return r.originAllowed(req, req.Header.Get("Origin")) },
	}
	connection, err := upgrader.Upgrade(w, req, nil)
	if err != nil {
		return
	}
	defer connection.Close()
	events, unsubscribe := r.deps.Hub.Subscribe(sessionID, r.deps.LiveQueueSize)
	defer unsubscribe()

	connection.SetReadLimit(1024)
	_ = connection.SetReadDeadline(time.Now().Add(webSocketPongWait))
	connection.SetPongHandler(func(string) error {
		return connection.SetReadDeadline(time.Now().Add(webSocketPongWait))
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			if _, _, err := connection.NextReader(); err != nil {
				return
			}
		}
	}()
	pings := time.NewTicker(webSocketPingPeriod)
	defer pings.Stop()

	for {
		select {
		case <-req.Context().Done():
			return
		case <-done:
			return
		case event, ok := <-events:
			if !ok {
				return
			}
			packets, pending, closed := collectLivePacketBatch(events, event)
			if len(packets) != 0 {
				if err := writeLivePackets(connection, packets); err != nil {
					return
				}
			}
			if pending != nil {
				if err := writeLiveEvent(connection, *pending); err != nil {
					return
				}
				if pending.Gap != nil {
					r.deps.Metrics.WebSocketGap(pending.Gap.SessionID)
				}
			}
			if hub, ok := r.deps.Hub.(interface{ QueueDepth(string) int }); ok {
				r.deps.Metrics.SetWebSocketQueue(sessionID, float64(hub.QueueDepth(sessionID)))
			} else {
				r.deps.Metrics.SetWebSocketQueue(sessionID, float64(len(events)))
			}
			if closed {
				return
			}
		case <-pings.C:
			_ = connection.SetWriteDeadline(time.Now().Add(webSocketWriteWait))
			if err := connection.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}

// collectLivePacketBatch drains only already-queued single-packet events and
// never waits for more traffic. A gap or pre-batched event is written afterward,
// preserving its exact position in the ordered stream.
func collectLivePacketBatch(events <-chan traffic.LiveEvent, first traffic.LiveEvent) (packets []traffic.PacketRecord, pending *traffic.LiveEvent, closed bool) {
	if first.Gap != nil || len(first.Batch) != 0 {
		return nil, &first, false
	}
	if first.Packet == nil {
		return nil, nil, false
	}
	packets = append(packets, *first.Packet)
	for len(packets) < webSocketBatchSize {
		select {
		case event, ok := <-events:
			if !ok {
				return packets, nil, true
			}
			if event.Gap != nil || len(event.Batch) != 0 {
				return packets, &event, false
			}
			if event.Packet != nil {
				packets = append(packets, *event.Packet)
			}
		default:
			return packets, nil, false
		}
	}
	return packets, nil, false
}

func writeLivePackets(connection *websocket.Conn, packets []traffic.PacketRecord) error {
	_ = connection.SetWriteDeadline(time.Now().Add(webSocketWriteWait))
	if len(packets) == 1 {
		return connection.WriteJSON(map[string]any{
			"type": "packet", "packet": makePacketDTO(packets[0], false),
		})
	}
	dtos := make([]packetDTO, 0, len(packets))
	for _, packet := range packets {
		dtos = append(dtos, makePacketDTO(packet, false))
	}
	return connection.WriteJSON(map[string]any{"type": "batch", "packets": dtos})
}

func writeLiveEvent(connection *websocket.Conn, event traffic.LiveEvent) error {
	_ = connection.SetWriteDeadline(time.Now().Add(webSocketWriteWait))
	if event.Gap != nil {
		return connection.WriteJSON(map[string]any{
			"type": "gap", "sessionID": event.Gap.SessionID, "generation": event.Gap.Generation,
			"fromSequence": event.Gap.FirstSequence, "throughSequence": event.Gap.ThroughSequence,
			"lastSequence": event.Gap.LastSequence, "ranges": event.Gap.Ranges,
		})
	}
	if len(event.Batch) != 0 {
		return writeLivePackets(connection, event.Batch)
	}
	if event.Packet != nil {
		return writeLivePackets(connection, []traffic.PacketRecord{*event.Packet})
	}
	return nil
}
