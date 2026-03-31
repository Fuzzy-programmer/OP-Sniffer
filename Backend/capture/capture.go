package capture

import (
	"log"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcap"
)

func StartCapture(interfaceName string, packetChan chan gopacket.Packet) {

	handle, err := pcap.OpenLive(interfaceName, 65535, true, pcap.BlockForever)
	if err != nil {
		log.Fatal(err)
	}

/*	err = handle.SetBPFFilter("tcp")
	if err != nil {
		log.Fatal(err)
	}
*/ 
	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())

	for packet := range packetSource.Packets() {
		packetChan <- packet
	}
}
