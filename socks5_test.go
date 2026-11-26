package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"testing"
)

func startEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func startTestSocksServer(t *testing.T, cred *SocksCred) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveSocks(c, func() *SocksCred { return cred }, net.Dial)
		}
	}()
	return ln.Addr().String()
}

func socksConnectRequest(host string, port int) []byte {
	buf := []byte{socksVer5, cmdConnect, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			buf = append(buf, atypIPv4)
			buf = append(buf, v4...)
		} else {
			buf = append(buf, atypIPv6)
			buf = append(buf, ip.To16()...)
		}
	} else {
		buf = append(buf, atypDomain, byte(len(host)))
		buf = append(buf, []byte(host)...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	buf = append(buf, pb[:]...)
	return buf
}

func TestSocks5NoAuthConnectAndRelay(t *testing.T) {
	echoAddr := startEchoServer(t)
	socksAddr := startTestSocksServer(t, nil)

	c, err := net.Dial("tcp", socksAddr)
	if err != nil {
		t.Fatalf("dial socks: %v", err)
	}
	defer c.Close()

	// Method negotiation: no-auth
	if _, err := c.Write([]byte{socksVer5, 1, authNone}); err != nil {
		t.Fatal(err)
	}
	mresp := make([]byte, 2)
	if _, err := io.ReadFull(c, mresp); err != nil {
		t.Fatal(err)
	}
	if mresp[0] != socksVer5 || mresp[1] != authNone {
		t.Fatalf("unexpected method reply: %v", mresp)
	}

	h, pStr, _ := net.SplitHostPort(echoAddr)
	p, _ := strconv.Atoi(pStr)
	if _, err := c.Write(socksConnectRequest(h, p)); err != nil {
		t.Fatal(err)
	}
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil {
		t.Fatal(err)
	}
	if rep[1] != repSuccess {
		t.Fatalf("connect reply = %d, want 0", rep[1])
	}

	msg := []byte("hello-vgproxy")
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("echo got %q, want %q", got, msg)
	}
}

func TestSocks5AuthValidAndInvalid(t *testing.T) {
	echoAddr := startEchoServer(t)
	cred := &SocksCred{User: "alice", Pass: "s3cr3t"}
	socksAddr := startTestSocksServer(t, cred)

	// 1. Client only offers no-auth -> rejected
	c1, err := net.Dial("tcp", socksAddr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c1.Write([]byte{socksVer5, 1, authNone})
	r1 := make([]byte, 2)
	_, _ = io.ReadFull(c1, r1)
	c1.Close()
	if r1[1] != authNoAccept {
		t.Fatalf("expected 0xff for no-auth when cred set, got %x", r1[1])
	}

	// 2. Client offers wrong password -> auth fails
	c2, err := net.Dial("tcp", socksAddr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c2.Write([]byte{socksVer5, 1, authUserPass})
	r2 := make([]byte, 2)
	_, _ = io.ReadFull(c2, r2)
	if r2[1] != authUserPass {
		t.Fatalf("expected authUserPass, got %x", r2[1])
	}
	_, _ = c2.Write([]byte{0x01, 5, 'a', 'l', 'i', 'c', 'e', 3, 'b', 'a', 'd'})
	ar2 := make([]byte, 2)
	_, _ = io.ReadFull(c2, ar2)
	c2.Close()
	if ar2[1] == 0x00 {
		t.Fatalf("expected auth failure for wrong password")
	}

	// 3. Valid credentials -> succeeds
	c3, err := net.Dial("tcp", socksAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	_, _ = c3.Write([]byte{socksVer5, 2, authNone, authUserPass})
	r3 := make([]byte, 2)
	_, _ = io.ReadFull(c3, r3)
	if r3[1] != authUserPass {
		t.Fatalf("expected authUserPass, got %x", r3[1])
	}
	authPkt := append([]byte{0x01, byte(len(cred.User))}, []byte(cred.User)...)
	authPkt = append(authPkt, byte(len(cred.Pass)))
	authPkt = append(authPkt, []byte(cred.Pass)...)
	_, _ = c3.Write(authPkt)
	ar3 := make([]byte, 2)
	_, _ = io.ReadFull(c3, ar3)
	if ar3[1] != 0x00 {
		t.Fatalf("expected auth success, got %x", ar3[1])
	}

	h, pStr, _ := net.SplitHostPort(echoAddr)
	p, _ := strconv.Atoi(pStr)
	_, _ = c3.Write(socksConnectRequest(h, p))
	rep := make([]byte, 10)
	_, _ = io.ReadFull(c3, rep)
	if rep[1] != repSuccess {
		t.Fatalf("expected repSuccess, got %d", rep[1])
	}
}

func TestSocks5RejectIPv6Target(t *testing.T) {
	socksAddr := startTestSocksServer(t, nil)
	c, err := net.Dial("tcp", socksAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	_, _ = c.Write([]byte{socksVer5, 1, authNone})
	r := make([]byte, 2)
	_, _ = io.ReadFull(c, r)

	_, _ = c.Write(socksConnectRequest("::1", 80))
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil {
		t.Fatal(err)
	}
	if rep[1] != repAddrNotSupp {
		t.Fatalf("expected repAddrNotSupp (8) for IPv6, got %d", rep[1])
	}
}
