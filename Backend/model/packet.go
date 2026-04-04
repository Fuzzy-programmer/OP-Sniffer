package model

type PacketInfo struct {
	SrcIP    string `json:"src_ip"`
	DstIP    string `json:"dst_ip"`
	SrcPort  uint16 `json:"src_port"`
	DstPort  uint16 `json:"dst_port"`
	Protocol string `json:"protocol"`
	TTL      uint8  `json:"ttl"`
	Length   int    `json:"length"`
	SYN      bool   `json:"syn"`
	ACK      bool   `json:"ack"`
	FIN      bool   `json:"fin"`
	Timestamp string `json:"timestamp"`

	// DPI
	Info      string `json:"info"`
	DNSQuery  string `json:"dns_query"`
}


