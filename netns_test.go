package main

import (
	"encoding/binary"
	"testing"
)

func TestBuildAndParseDNSQueryA(t *testing.T) {
	q, err := buildDNSQueryA(0x1234, "api.ipify.org")
	if err != nil {
		t.Fatalf("buildDNSQueryA failed: %v", err)
	}
	if binary.BigEndian.Uint16(q[0:2]) != 0x1234 {
		t.Fatalf("unexpected txid")
	}

	// Build simulated DNS response with compressed name pointer 0xC00C
	resp := make([]byte, len(q))
	copy(resp, q)
	resp[2] = 0x81 // QR=1, RD=1
	resp[3] = 0x80 // RA=1, RCODE=0
	binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT=1
	// Answer: pointer 0xC00C, TYPE A (1), CLASS IN (1), TTL 60, RDLEN 4, IP 104.26.13.205
	resp = append(resp,
		0xC0, 0x0C,
		0x00, 0x01,
		0x00, 0x01,
		0x00, 0x00, 0x00, 0x3C,
		0x00, 0x04,
		104, 26, 13, 205,
	)

	ip, err := parseDNSResponseA(0x1234, resp)
	if err != nil {
		t.Fatalf("parseDNSResponseA failed: %v", err)
	}
	if ip != "104.26.13.205" {
		t.Fatalf("got %q, want 104.26.13.205", ip)
	}
}
