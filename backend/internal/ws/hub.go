package ws

import (
	"encoding/json"
	"log"
	"net/http"
	"sync"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
)

// Event is the wire-format every message uses. Type is a discriminator the
// frontend switches on; Data carries the payload (any JSON-serialisable type).
type Event struct {
	Type string      `json:"type"`
	Data interface{} `json:"data"`
}

// Hub fans messages out to every connected WebSocket client. Demo-grade —
// dropped writes evict the client; no per-client buffering beyond the socket.
type Hub struct {
	mu       sync.RWMutex
	clients  map[*websocket.Conn]struct{}
	upgrader websocket.Upgrader
}

func NewHub() *Hub {
	return &Hub{
		clients: map[*websocket.Conn]struct{}{},
		upgrader: websocket.Upgrader{
			CheckOrigin: func(_ *http.Request) bool { return true }, // dev mode — tighten before prod
		},
	}
}

// Broadcast sends ev to every connected client. Failed writes are best-effort
// dropped so a single dead client can't stall the stream.
func (h *Hub) Broadcast(ev Event) {
	raw, err := json.Marshal(ev)
	if err != nil {
		log.Printf("ws: marshal event %s: %v", ev.Type, err)
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.clients {
		if err := c.WriteMessage(websocket.TextMessage, raw); err != nil {
			log.Printf("ws: write to client: %v", err)
			_ = c.Close()
			delete(h.clients, c)
		}
	}
}

// Upgrade is the Gin handler that promotes a request to a WebSocket connection.
func (h *Hub) Upgrade(c *gin.Context) {
	conn, err := h.upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		log.Printf("ws: upgrade: %v", err)
		return
	}
	h.add(conn)
	go h.readLoop(conn)
}

// Count returns the live client count (used by /healthz and tests).
func (h *Hub) Count() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.clients)
}

func (h *Hub) add(c *websocket.Conn) {
	h.mu.Lock()
	h.clients[c] = struct{}{}
	h.mu.Unlock()
}

func (h *Hub) remove(c *websocket.Conn) {
	h.mu.Lock()
	delete(h.clients, c)
	h.mu.Unlock()
	_ = c.Close()
}

// readLoop drains incoming frames so the connection stays alive; we don't act
// on inbound payloads in MVP — the server is push-only via Broadcast.
func (h *Hub) readLoop(c *websocket.Conn) {
	defer h.remove(c)
	for {
		if _, _, err := c.NextReader(); err != nil {
			return
		}
	}
}
