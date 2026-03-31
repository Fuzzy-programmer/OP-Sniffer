package main

import (
	"encoding/json"
	"fmt"
	"log" 
	"net/http"

	"github.com/google/gopacket"

	"OP-Sniffer/capture"
	"OP-Sniffer/parser"
	"OP-Sniffer/websocket"
)

func main() {

	packetChan := make(chan gopacket.Packet)

	// Start WebSocket server
	go func() {
		http.HandleFunc("/ws", websocket.HandleConnections)
		log.Println("WebSocket running on :8080")
		err := http.ListenAndServe(":8080", nil)
		if err != nil {
			log.Fatal(err)
		}
	}()

	// Start packet capture
	go capture.StartCapture("wlp1s0", packetChan)

	for packet := range packetChan {

		info := parser.ParsePacket(packet)
		if info == nil {
			continue
		}

		jsonData, err := json.MarshalIndent(info, "", "  ")
		if err != nil {
			continue
		} 
		//fmt.Println(string(jsonData))
		// fmt.Println("------------------------------------------------")
		websocket.Broadcast(jsonData)
	}
}
