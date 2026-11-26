package main

import (
	"bytes"
	"net"
	"testing"
)

func TestUDPHeaderParseAndBuild(t *testing.T) {
	// IPv4 packet
	pkt := []byte{0, 0, 0, atypIPv4, 8, 8, 8, 8, 0x00, 0x35, 'p', 'i', 'n', 'g'}
	atyp, addrBytes, host, port, payload, ok := parseUDPReqHeader(pkt)
	if !ok {
		t.Fatalf("parseUDPReqHeader IPv4 failed")
	}
	if atyp != atypIPv4 || host != "8.8.8.8" || port != 53 || string(payload) != "ping" {
		t.Fatalf("unexpected parse result: atyp=%d host=%s port=%d payload=%q", atyp, host, port, payload)
	}
	resp := buildUDPRespHeader(atyp, addrBytes, port, []byte("pong"))
	want := []byte{0, 0, 0, atypIPv4, 8, 8, 8, 8, 0x00, 0x35, 'p', 'o', 'n', 'g'}
	if !bytes.Equal(resp, want) {
		t.Fatalf("buildUDPRespHeader IPv4 = %v, want %v", resp, want)
	}

	// Domain packet
	dom := "example.com"
	pktDom := append([]byte{0, 0, 0, atypDomain, byte(len(dom))}, []byte(dom)...)
	pktDom = append(pktDom, 0x01, 0xbb, 'h', 'i')
	atyp, addrBytes, host, port, payload, ok = parseUDPReqHeader(pktDom)
	if !ok {
		t.Fatalf("parseUDPReqHeader Domain failed")
	}
	if atyp != atypDomain || host != dom || port != 443 || string(payload) != "hi" {
		t.Fatalf("unexpected domain parse: atyp=%d host=%s port=%d payload=%q", atyp, host, port, payload)
	}
	respDom := buildUDPRespHeader(atyp, addrBytes, port, []byte("ok"))
	wantDom := append([]byte{0, 0, 0, atypDomain, byte(len(dom))}, []byte(dom)...)
	wantDom = append(wantDom, 0x01, 0xbb, 'o', 'k')
	if !bytes.Equal(respDom, wantDom) {
		t.Fatalf("buildUDPRespHeader Domain mismatch: %v != %v", respDom, wantDom)
	}

	// IPv6 rejected
	pkt6 := make([]byte, 22)
	pkt6[3] = atypIPv6
	if _, _, _, _, _, ok := parseUDPReqHeader(pkt6); ok {
		t.Fatalf("expected IPv6 UDP packet to be rejected")
	}
}

func TestUDPAssociateRelay(t *testing.T) {
	// Start local UDP echo server
	echoUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echoUDP.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := echoUDP.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echoUDP.WriteToUDP(buf[:n], addr)
		}
	}()

	socksAddr := startTestSocksServer(t, nil)
	ctrl, err := net.Dial("tcp", socksAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()

	_, _ = ctrl.Write([]byte{socksVer5, 1, authNone})
	m := make([]byte, 2)
	_, _ = ctrl.Read(m)

	_, _ = ctrl.Write([]byte{socksVer5, cmdUDPAssociate, 0, atypIPv4, 0, 0, 0, 0, 0, 0})
	rep := make([]byte, 10)
	if _, err := ctrl.Read(rep); err != nil {
		t.Fatal(err)
	}
	if rep[1] != repSuccess {
		t.Fatalf("UDP associate reply = %d, want 0", rep[1])
	}
	bndPort := int(rep[8])<<8 | int(rep[9])

	clientUDP, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: bndPort})
	if err != nil {
		t.Fatal(err)
	}
	defer clientUDP.Close()

	echoPort := echoUDP.LocalAddr().(*net.UDPAddr).Port
	req := []byte{0, 0, 0, atypIPv4, 127, 0, 0, 1, byte(echoPort >> 8), byte(echoPort), 'u', 'd', 'p', '1'}
	if _, err := clientUDP.Write(req); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	n, err := clientUDP.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf[:n], req) {
		t.Fatalf("UDP echo got %v, want %v", buf[:n], req)
	}
}
