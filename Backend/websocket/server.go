package websocket

import (
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/gorilla/websocket"

	"OP-Sniffer/capture"
	"OP-Sniffer/model"
)

var Upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return true },
}

var Clients = make(map[*websocket.Conn]bool)

// ✅ RWMutex instead of Mutex:
// Broadcast (read of client map) happens thousands of times/sec.
// Connect/disconnect (write to client map) happens rarely.
// RWMutex lets concurrent reads proceed without contention.
var mu sync.RWMutex

func HandleConnections(w http.ResponseWriter, r *http.Request) {
	conn, err := Upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Println(err)
		return
	}

	mu.Lock()
	Clients[conn] = true
	mu.Unlock()

	log.Println("Client connected")

	go func() {
		defer func() {
			mu.Lock()
			delete(Clients, conn)
			mu.Unlock()
			conn.Close()
		}()

		for {
			var filter model.Filter
			err := conn.ReadJSON(&filter)
			if err != nil {
				log.Println("Client disconnected:", err)
				return
			}

			log.Println("Received filter:", filter)

			bpf := buildBPF(filter)
			log.Println("Applying BPF:", bpf)

			capture.UpdateFilter(bpf)
		}
	}()
}

func Broadcast(data []byte) {
	// ✅ Snapshot the client list under a read lock, then release it.
	// Writing to each WebSocket happens OUTSIDE the lock so a single
	// slow client cannot block all other clients or the capture pipeline.
	mu.RLock()
	clients := make([]*websocket.Conn, 0, len(Clients))
	for c := range Clients {
		clients = append(clients, c)
	}
	mu.RUnlock()

	// Write to each client; remove any that have errored.
	var failed []*websocket.Conn
	for _, c := range clients {
		if err := c.WriteMessage(websocket.TextMessage, data); err != nil {
			c.Close()
			failed = append(failed, c)
		}
	}

	if len(failed) > 0 {
		mu.Lock()
		for _, c := range failed {
			delete(Clients, c)
		}
		mu.Unlock()
	}
}

func buildBPF(f model.Filter) string {
	var parts []string

	if f.Protocol != "" {
		parts = append(parts, strings.ToLower(f.Protocol))
	}

	if f.Port != 0 {
		// ✅ strconv.Itoa instead of fmt.Sprint — no reflection, no allocation
		parts = append(parts, "port "+strconv.Itoa(f.Port))
	}

	return strings.Join(parts, " and ")
}
