package parser

import (
	"fmt"
	"strings"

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

	pkt := &model.PacketInfo{
		SrcIP:     ip.SrcIP.String(),
		DstIP:     ip.DstIP.String(), 
		TTL:       ip.TTL,
		Length:    len(packet.Data()),
		Timestamp: packet.Metadata().Timestamp.String(),
	}

	// 🔹 TCP
	if tcpLayer := packet.Layer(layers.LayerTypeTCP); tcpLayer != nil {
		tcp := tcpLayer.(*layers.TCP)

		pkt.Protocol = "TCP"
		pkt.SrcPort = uint16(tcp.SrcPort)
		pkt.DstPort = uint16(tcp.DstPort)
		pkt.SYN = tcp.SYN
		pkt.ACK = tcp.ACK
		pkt.FIN = tcp.FIN

		// Default Info (ports)
		pkt.Info = fmt.Sprintf("%d → %d", pkt.SrcPort, pkt.DstPort)

		// Step 3a: Check if this TCP packet carries HTTP data
		// BUG FIX: guard len > 0 — SYN/ACK packets have no payload,
		// no need to do string work on them.
		if len(tcp.Payload) > 0 {
			payload := string(tcp.Payload)

			// HTTP requests start with a method word followed by a space.
			// The space is important — it prevents matching binary garbage
			// that happens to start with the letters "GET".
			isRequest := strings.HasPrefix(payload, "GET ") ||
			strings.HasPrefix(payload, "POST ") ||
			strings.HasPrefix(payload, "PUT ") ||
			strings.HasPrefix(payload, "DELETE ") ||
			strings.HasPrefix(payload, "PATCH ") ||   // BUG FIX: was missing
			strings.HasPrefix(payload, "HEAD ") ||    // BUG FIX: was missing
			strings.HasPrefix(payload, "OPTIONS ")    // BUG FIX: was missing

			// HTTP responses start with "HTTP/1.1 200 OK" etc.
			isResponse := strings.HasPrefix(payload, "HTTP/1.") ||
			strings.HasPrefix(payload, "HTTP/2")

			if isRequest || isResponse {
				pkt.Protocol = "HTTP"
				// The first line of HTTP is the most useful part
				// e.g. "GET /index.html HTTP/1.1"
				firstLine := strings.SplitN(payload, "\r\n", 2)[0]
				pkt.Info = firstLine
			}
		}

		// Step 3b: If it is still TCP (not HTTP), append flag info
		if pkt.Protocol == "TCP" {
			var flags []string
			if pkt.SYN { flags = append(flags, "SYN") }
			if pkt.ACK { flags = append(flags, "ACK") }
			if pkt.FIN { flags = append(flags, "FIN") }
			if len(flags) > 0 {
				pkt.Info += " [" + strings.Join(flags, " ") + "]"
			}
		}

		return pkt
	}

	// 🔹 UDP
	if udpLayer := packet.Layer(layers.LayerTypeUDP); udpLayer != nil {
		udp := udpLayer.(*layers.UDP)

		pkt.Protocol = "UDP"
		pkt.SrcPort = uint16(udp.SrcPort)
		pkt.DstPort = uint16(udp.DstPort)
		pkt.Info     = fmt.Sprintf("%d → %d", pkt.SrcPort, pkt.DstPort)

		// Check if this UDP packet carries DNS data
		// DNS runs on UDP port 53
		if dnsLayer := packet.Layer(layers.LayerTypeDNS); dnsLayer != nil {
			dns := dnsLayer.(*layers.DNS)

			pkt.Protocol = "DNS"

			// BUG FIX: dns.QR tells us query vs response.
			// QR = false → query (the computer is asking "what is google.com?")
			// QR = true  → response (the DNS server is answering)
			if dns.QR {
				// This is a DNS response
				if len(dns.Answers) > 0 {
					pkt.Info = "Response: " + string(dns.Answers[0].Name)
				} else {
					pkt.Info = "Response (empty)"
				}
			} else {
				// This is a DNS query
				if len(dns.Questions) > 0 {
					pkt.DNSQuery = string(dns.Questions[0].Name)
					pkt.Info    = "Query: " + pkt.DNSQuery
				} else {
					pkt.Info = "Query (empty)"
				}
			}
		}
 
		return pkt
	}

	return nil
}
