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
	r.deps.Metrics.SetWebSocketQueue(sessionID, 0)
	defer r.deps.Metrics.SetWebSocketQueue(sessionID, 0)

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
			if err := writeLiveEvent(connection, event); err != nil {
				return
			}
			if hub, ok := r.deps.Hub.(interface{ QueueDepth(string) int }); ok {
				r.deps.Metrics.SetWebSocketQueue(sessionID, float64(hub.QueueDepth(sessionID)))
			} else {
				r.deps.Metrics.SetWebSocketQueue(sessionID, float64(len(events)))
			}
			if event.Gap != nil {
				r.deps.Metrics.WebSocketGap(event.Gap.SessionID)
			}
		case <-pings.C:
			_ = connection.SetWriteDeadline(time.Now().Add(webSocketWriteWait))
			if err := connection.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}

func writeLiveEvent(connection *websocket.Conn, event traffic.LiveEvent) error {
	_ = connection.SetWriteDeadline(time.Now().Add(webSocketWriteWait))
	if event.Gap != nil {
		return connection.WriteJSON(map[string]any{
			"type": "gap", "sessionID": event.Gap.SessionID, "lastSequence": event.Gap.LastSequence,
		})
	}
	if event.Packet != nil {
		return connection.WriteJSON(map[string]any{
			"type": "packet", "packet": makePacketDTO(*event.Packet, false),
		})
	}
	return nil
}
