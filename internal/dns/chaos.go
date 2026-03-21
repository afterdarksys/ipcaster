package dns

import (
	"crypto/rand"
	"net"
	"strings"
	"time"
)

// CheckAnycastCHAOS sends a CHAOS TXT query for id.server to determine if a DNS server is Anycast
func CheckAnycastCHAOS(targetIP string) (bool, string) {
	// 1. Craft DNS Packet
	txid := make([]byte, 2)
	rand.Read(txid)

	// Header
	packet := []byte{
		txid[0], txid[1], // Transaction ID
		0x01, 0x00,       // Flags: Standard query
		0x00, 0x01,       // Questions: 1
		0x00, 0x00,       // Answer RRs: 0
		0x00, 0x00,       // Authority RRs: 0
		0x00, 0x00,       // Additional RRs: 0
	}

	// Question: id.server
	packet = append(packet, []byte{
		0x02, 'i', 'd',
		0x06, 's', 'e', 'r', 'v', 'e', 'r',
		0x00,       // Root
		0x00, 0x10, // Type TXT (16)
		0x00, 0x03, // Class CHAOS (3)
	}...)

	// 2. Send over UDP
	conn, err := net.DialTimeout("udp", net.JoinHostPort(targetIP, "53"), 2*time.Second)
	if err != nil {
		return false, ""
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, err = conn.Write(packet)
	if err != nil {
		return false, ""
	}

	// 3. Read response
	resp := make([]byte, 512)
	n, err := conn.Read(resp)
	if err != nil || n < 12 {
		return false, ""
	}

	// Check if it has answers
	ansCount := int(resp[6])<<8 | int(resp[7])
	if ansCount == 0 {
		return false, ""
	}

	// Parse answers (naive parsing, looking for TXT record length and string)
	// Skip header (12) + question (16 bytes for id.server) = 28 bytes
	if n < 28 {
		return false, ""
	}

	offset := 28
	for i := 0; i < ansCount; i++ {
		// Answer format: Name (maybe pointer), Type, Class, TTL, RDLENGTH, RDATA
		if offset >= n {
			break
		}

		// Handle name pointer
		if resp[offset]&0xC0 == 0xC0 {
			offset += 2
		} else {
			// Skip actual name
			for offset < n && resp[offset] != 0 {
				offset += int(resp[offset]) + 1
			}
			offset++
		}

		if offset+10 > n {
			break
		}

		qtype := int(resp[offset])<<8 | int(resp[offset+1])
		offset += 8 // skip type, class, ttl

		rdlen := int(resp[offset])<<8 | int(resp[offset+1])
		offset += 2

		if qtype == 16 && offset+rdlen <= n { // TXT record
			// TXT data contains length byte then string
			if rdlen > 0 {
				txtLen := int(resp[offset])
				if offset+1+txtLen <= n {
					txt := string(resp[offset+1 : offset+1+txtLen])
					txt = strings.TrimSpace(txt)
					if txt != "" {
						return true, txt
					}
				}
			}
		}
		offset += rdlen
	}

	return false, ""
}
