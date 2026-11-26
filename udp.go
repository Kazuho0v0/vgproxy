package main

import (
	"encoding/binary"
	"net"
	"strconv"
	"sync"
	"time"
)

const udpIdleTimeout = 60 * time.Second

type udpSession struct {
	conn   net.Conn
	client *net.UDPAddr
	atyp   byte
	addr   []byte
	port   uint16
}

func serveUDPAssociate(client net.Conn, dial func(network, addr string) (net.Conn, error)) {
	relayConn, err := listenUDPInMainNetns("udp4", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		_ = socksReply(client, repGenFail)
		return
	}
	defer relayConn.Close()

	bndIP := net.IPv4zero
	if la, ok := client.LocalAddr().(*net.TCPAddr); ok && la.IP != nil && !la.IP.IsUnspecified() {
		bndIP = la.IP
	}
	bndPort := relayConn.LocalAddr().(*net.UDPAddr).Port
	if err := socksReplyWith(client, repSuccess, bndIP, bndPort); err != nil {
		return
	}

	go func() {
		_, _ = client.Read(make([]byte, 1))
		_ = relayConn.Close()
	}()

	var mu sync.Mutex
	sessions := make(map[string]*udpSession)
	defer func() {
		mu.Lock()
		for k, s := range sessions {
			_ = s.conn.Close()
			delete(sessions, k)
		}
		mu.Unlock()
	}()

	buf := make([]byte, 65535)
	for {
		_ = relayConn.SetReadDeadline(time.Now().Add(udpIdleTimeout))
		n, src, err := relayConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		atyp, addrBytes, host, port, payload, ok := parseUDPReqHeader(buf[:n])
		if !ok {
			continue
		}
		dest := net.JoinHostPort(host, strconv.Itoa(int(port)))
		key := src.String() + "|" + dest

		mu.Lock()
		s := sessions[key]
		if s == nil {
			mu.Unlock()
			conn, derr := dial("udp", dest)
			if derr != nil {
				continue
			}
			mu.Lock()
			if s2 := sessions[key]; s2 != nil {
				_ = conn.Close()
				s = s2
			} else {
				s = &udpSession{conn: conn, client: src, atyp: atyp, addr: addrBytes, port: port}
				sessions[key] = s
				go relayUDP(s, relayConn, &mu, sessions, key)
			}
		}
		mu.Unlock()

		_, _ = s.conn.Write(payload)
	}
}

func relayUDP(s *udpSession, relayConn *net.UDPConn, mu *sync.Mutex, sessions map[string]*udpSession, key string) {
	buf := make([]byte, 65535)
	for {
		_ = s.conn.SetReadDeadline(time.Now().Add(udpIdleTimeout))
		n, err := s.conn.Read(buf)
		if err != nil {
			break
		}
		pkt := buildUDPRespHeader(s.atyp, s.addr, s.port, buf[:n])
		if _, err := relayConn.WriteToUDP(pkt, s.client); err != nil {
			break
		}
	}
	mu.Lock()
	_ = s.conn.Close()
	delete(sessions, key)
	mu.Unlock()
}

func parseUDPReqHeader(b []byte) (atyp byte, addrBytes []byte, host string, port uint16, payload []byte, ok bool) {
	if len(b) < 4 || b[0] != 0 || b[1] != 0 || b[2] != 0 {
		return 0, nil, "", 0, nil, false
	}
	atyp = b[3]
	pos := 4
	switch atyp {
	case atypIPv4:
		if len(b) < pos+4+2 {
			return 0, nil, "", 0, nil, false
		}
		addrBytes = append([]byte(nil), b[pos:pos+4]...)
		host = net.IP(b[pos : pos+4]).String()
		pos += 4
	case atypDomain:
		if len(b) < pos+1 {
			return 0, nil, "", 0, nil, false
		}
		l := int(b[pos])
		pos++
		if len(b) < pos+l+2 {
			return 0, nil, "", 0, nil, false
		}
		addrBytes = append([]byte(nil), b[pos:pos+l]...)
		host = string(b[pos : pos+l])
		pos += l
	case atypIPv6:
		return 0, nil, "", 0, nil, false
	default:
		return 0, nil, "", 0, nil, false
	}
	if len(b) < pos+2 {
		return 0, nil, "", 0, nil, false
	}
	port = binary.BigEndian.Uint16(b[pos : pos+2])
	pos += 2
	return atyp, addrBytes, host, port, b[pos:], true
}

func buildUDPRespHeader(atyp byte, addrBytes []byte, port uint16, data []byte) []byte {
	head := make([]byte, 0, 4+len(addrBytes)+2+len(data))
	head = append(head, 0, 0, 0, atyp)
	if atyp == atypDomain {
		head = append(head, byte(len(addrBytes)))
	}
	head = append(head, addrBytes...)
	head = append(head, byte(port>>8), byte(port))
	return append(head, data...)
}
