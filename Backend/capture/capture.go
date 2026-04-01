package capture

import (
	"log"
	"sync"
	"sync/atomic"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcap"
)

var handle *pcap.Handle
var currentFilter string
var mutex = &sync.Mutex{}

// DroppedPackets counts packets dropped due to a full packetChan.
// Read with atomic to inspect live from other goroutines if needed.
var DroppedPackets uint64

func StartCapture(interfaceName string, packetChan chan gopacket.Packet) {

	h, err := pcap.OpenLive(interfaceName, 65535, true, pcap.BlockForever)
	if err != nil {
		log.Fatal(err)
	}

	// ✅ Protect handle write with the same mutex UpdateFilter uses.
	mutex.Lock()
	handle = h
	mutex.Unlock()

	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())

	// ✅ NoCopy avoids an extra allocation per packet when reading from the source.
	packetSource.NoCopy = true

	for packet := range packetSource.Packets() {
		// ✅ Non-blocking send: if the channel is full, drop and count it
		// rather than blocking the capture goroutine (which would cause
		// libpcap's kernel ring buffer to overflow silently).
		select {
		case packetChan <- packet:
		default:
			atomic.AddUint64(&DroppedPackets, 1)
		}
	}
}

func UpdateFilter(filter string) {
	mutex.Lock()
	defer mutex.Unlock()

	if handle == nil {
		return
	}

	err := handle.SetBPFFilter(filter)
	if err != nil {
		log.Println("Filter update error:", err)
	} else {
		currentFilter = filter
		log.Println("Updated BPF filter:", filter)
	}
}

// GetCurrentFilter returns the last successfully applied BPF filter string.
// Used by main.go to drop already-buffered packets that predate the filter update.
func GetCurrentFilter() string {
	mutex.Lock()
	defer mutex.Unlock()
	return currentFilter
}
