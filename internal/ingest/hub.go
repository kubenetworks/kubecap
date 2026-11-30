package ingest

import (
	"sync"

	"github.com/kubenetworks/kubecap/internal/traffic"
)

type Hub struct {
	mu            sync.Mutex
	maxClients    int
	clients       map[*subscriber]struct{}
	depthCallback func(string, int)
}

type subscriber struct {
	sessionID string
	events    chan traffic.LiveEvent
}

func NewHub(maxClients int) *Hub {
	if maxClients < 0 {
		maxClients = 0
	}
	return &Hub{maxClients: maxClients, clients: make(map[*subscriber]struct{})}
}

// SetQueueDepthCallback observes the aggregate queued event count for a Session
// after Hub enqueue, compaction, and unsubscribe transitions.
func (h *Hub) SetQueueDepthCallback(callback func(string, int)) {
	h.mu.Lock()
	h.depthCallback = callback
	h.mu.Unlock()
}

func (h *Hub) QueueDepth(sessionID string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.queueDepthLocked(sessionID)
}

func (h *Hub) queueDepthLocked(sessionID string) int {
	depth := 0
	for client := range h.clients {
		if client.sessionID == sessionID {
			depth += len(client.events)
		}
	}
	return depth
}

// Subscribe registers one bounded session stream. If the client limit has been
// reached, it returns an already-closed channel and a no-op cancellation.
func (h *Hub) Subscribe(sessionID string, size int) (<-chan traffic.LiveEvent, func()) {
	if size <= 0 {
		size = 1
	}
	client := &subscriber{sessionID: sessionID, events: make(chan traffic.LiveEvent, size)}

	h.mu.Lock()
	if len(h.clients) >= h.maxClients {
		close(client.events)
		h.mu.Unlock()
		return client.events, func() {}
	}
	h.clients[client] = struct{}{}
	h.mu.Unlock()

	var once sync.Once
	return client.events, func() {
		once.Do(func() {
			h.mu.Lock()
			if _, exists := h.clients[client]; exists {
				delete(h.clients, client)
				close(client.events)
			}
			callback, depth := h.depthCallback, h.queueDepthLocked(sessionID)
			h.mu.Unlock()
			if callback != nil {
				callback(sessionID, depth)
			}
		})
	}
}

// Publish never waits for a client. A full stream is compacted into one gap
// covering every event through the packet that could not be delivered.
func (h *Hub) Publish(packet traffic.PacketRecord) {
	h.mu.Lock()

	for client := range h.clients {
		if client.sessionID != packet.Key.SessionID {
			continue
		}
		select {
		case client.events <- traffic.LiveEvent{Packet: &packet}:
			continue
		default:
		}

	drain:
		for {
			select {
			case <-client.events:
			default:
				break drain
			}
		}
		gap := traffic.LiveEvent{Gap: &traffic.Gap{
			SessionID: packet.Key.SessionID, LastSequence: packet.Key.Sequence,
		}}
		select {
		case client.events <- gap:
		default:
		}
	}
	callback, depth := h.depthCallback, h.queueDepthLocked(packet.Key.SessionID)
	h.mu.Unlock()
	if callback != nil {
		callback(packet.Key.SessionID, depth)
	}
}
