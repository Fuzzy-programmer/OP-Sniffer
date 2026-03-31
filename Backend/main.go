package main

import (
	"encoding/json"
	"fmt"

	"github.com/google/gopacket"

	"OP-Sniffer/capture"
	"OP-Sniffer/parser"
)

func main() {

	packetChan := make(chan gopacket.Packet)

	go capture.StartCapture("wlp1s0", packetChan)

	for packet := range packetChan {

		info := parser.ParsePacket(packet)
		if info == nil {
			continue
		}

		jsonData, _ := json.MarshalIndent(info, "", "  ")
		fmt.Println(string(jsonData))
		fmt.Println("--------------------------------------------------")
	}
}
