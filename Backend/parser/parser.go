package parser

import (
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"OP-Sniffer/model"
)

func ParsePacket(packet gopacket.Packet) *model.PacketInfo {

	ipLayer := packet.Layer(layers.LayerTypeIPv4)
	if ipLayer == nil {
		return nil
	}

	ip := ipLayer.(*layers.IPv4)

	// 🔹 Try TCP
	if tcpLayer := packet.Layer(layers.LayerTypeTCP); tcpLayer != nil {
		tcp := tcpLayer.(*layers.TCP)

		return &model.PacketInfo{
			SrcIP:    ip.SrcIP.String(),
			DstIP:    ip.DstIP.String(),
			SrcPort:  uint16(tcp.SrcPort),
			DstPort:  uint16(tcp.DstPort),
			Protocol: "TCP",
			TTL:      ip.TTL,
			Length:   len(packet.Data()),
			SYN:      tcp.SYN,
			ACK:      tcp.ACK,
			FIN:      tcp.FIN,
			Timestamp: packet.Metadata().Timestamp.String(),
		}
	}

	// 🔹 Try UDP
	if udpLayer := packet.Layer(layers.LayerTypeUDP); udpLayer != nil {
		udp := udpLayer.(*layers.UDP)

		return &model.PacketInfo{
			SrcIP:    ip.SrcIP.String(),
			DstIP:    ip.DstIP.String(),
			SrcPort:  uint16(udp.SrcPort),
			DstPort:  uint16(udp.DstPort),
			Protocol: "UDP",
			TTL:      ip.TTL,
			Length:   len(packet.Data()),
			Timestamp: packet.Metadata().Timestamp.String(),
		}
	}

	return nil
}
