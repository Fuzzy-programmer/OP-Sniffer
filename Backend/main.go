package main

import (
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/gopacket"

	"OP-Sniffer/capture"
	"OP-Sniffer/model"
	"OP-Sniffer/parser"
	"OP-Sniffer/websocket"
)

// Set to true only during local development — logs every packet to stdout.
// Leave false in production; fmt.Println on every packet is a CPU bottleneck.
const debug = false

func main() {

	packetChan := make(chan gopacket.Packet, 1000)

	// Start WebSocket server
	go func() {
		http.HandleFunc("/ws", websocket.HandleConnections)
		log.Println("WebSocket running on :8080")
		if err := http.ListenAndServe(":8080", nil); err != nil {
			log.Fatal(err)
		}
	}()

	// Periodically log dropped packet count so you can tune channel size.
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for range t.C {
			dropped := atomic.LoadUint64(&capture.DroppedPackets)
			if dropped > 0 {
				log.Printf("⚠️  Dropped packets (channel full): %d", dropped)
			}
		}
	}()

	// Start packet capture
	iface := "wlp1s0"
	go capture.StartCapture(iface, packetChan)

	for packet := range packetChan {

		info := parser.ParsePacket(packet)
		if info == nil {
			continue
		}

		// ✅ Software-level filter: packets already queued in the channel
		// before a BPF update was applied must be dropped here, otherwise
		// they bleed through to the frontend after the user sets a filter.
		if f := capture.GetCurrentFilter(); !matchesFilter(info, f) {
			continue
		}

		// ✅ json.Marshal instead of json.MarshalIndent:
		// Indentation adds CPU cost + unnecessary bytes over WebSocket.
		// The frontend can pretty-print on its side if needed.
		jsonData, err := json.Marshal(info)
		if err != nil {
			continue
		}

		if debug {
			log.Println(string(jsonData))
			log.Println("------------------------------------------------")
		}

		websocket.Broadcast(jsonData)
	}
}

// matchesFilter mirrors the logic of websocket.buildBPF so that buffered
// packets are filtered consistently with the kernel BPF.
//
// If you extend buildBPF (e.g. add "host" or "net" clauses), extend this too.
func matchesFilter(info *model.PacketInfo, bpf string) bool {
	if bpf == "" {
		return true
	}

	for _, part := range strings.Split(bpf, " and ") {
		part = strings.TrimSpace(part)
		switch {
		case part == "tcp":
			if info.Protocol != "TCP" && info.Protocol != "HTTP" {
				return false
			}
		case part == "udp":
			if info.Protocol != "UDP" && info.Protocol != "DNS" {
				return false
			}
		case strings.HasPrefix(part, "port "):
			portStr := strings.TrimPrefix(part, "port ")
			port, err := strconv.Atoi(portStr)
			if err != nil {
				continue
			}
			if info.SrcPort != uint16(port) && info.DstPort != uint16(port) {
				return false
			}
		}
	}

	return true
}
