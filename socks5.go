package main

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

const (
	socksVer5       = 0x05
	authNone        = 0x00
	authUserPass    = 0x02
	authNoAccept    = 0xff
	authSubVer      = 0x01
	cmdConnect      = 0x01
	cmdUDPAssociate = 0x03
	atypIPv4        = 0x01
	atypDomain      = 0x03
	atypIPv6        = 0x04
	repSuccess      = 0x00
	repGenFail      = 0x01
	repHostUnre     = 0x04
	repCmdNotSupp   = 0x07
	repAddrNotSupp  = 0x08
)

var (
	errCmdNotSupported  = errors.New("仅支持 CONNECT 与 UDP ASSOCIATE")
	errIPv6NotSupported = errors.New("隧道内不支持 IPv6")
)

// serveSocks handles a single SOCKS5 client connection (TCP CONNECT or UDP ASSOCIATE).
func serveSocks(client net.Conn, credFn func() *SocksCred, dial func(network, addr string) (net.Conn, error)) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(30 * time.Second))

	var cred *SocksCred
	if credFn != nil {
		cred = credFn()
	}
	if err := socksHandshake(client, cred); err != nil {
		return
	}

	cmd, addr, err := socksReadRequestWithCmd(client)
	if err != nil {
		switch {
		case errors.Is(err, errCmdNotSupported):
			_ = socksReply(client, repCmdNotSupp)
		case errors.Is(err, errIPv6NotSupported):
			_ = socksReply(client, repAddrNotSupp)
		default:
			_ = socksReply(client, repGenFail)
		}
		return
	}

	if cmd == cmdUDPAssociate {
		_ = client.SetDeadline(time.Time{})
		serveUDPAssociate(client, dial)
		return
	}

	remote, err := dial("tcp", addr)
	if err != nil {
		_ = socksReply(client, repHostUnre)
		return
	}
	defer remote.Close()

	if err := socksReply(client, repSuccess); err != nil {
		return
	}

	_ = client.SetDeadline(time.Time{})
	_ = remote.SetDeadline(time.Time{})
	relay(client, remote)
}

func socksHandshake(c net.Conn, cred *SocksCred) error {
	head := make([]byte, 2)
	if _, err := io.ReadFull(c, head); err != nil {
		return err
	}
	if head[0] != socksVer5 {
		return errors.New("不是 socks5")
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return err
	}

	if cred == nil || cred.User == "" {
		if bytes.IndexByte(methods, authNone) < 0 {
			_, _ = c.Write([]byte{socksVer5, authNoAccept})
			return errors.New("客户端不支持无认证模式")
		}
		_, err := c.Write([]byte{socksVer5, authNone})
		return err
	}

	if bytes.IndexByte(methods, authUserPass) < 0 {
		_, _ = c.Write([]byte{socksVer5, authNoAccept})
		return errors.New("客户端不支持用户名口令认证")
	}
	if _, err := c.Write([]byte{socksVer5, authUserPass}); err != nil {
		return err
	}
	return socksAuth(c, cred)
}

func socksAuth(c net.Conn, cred *SocksCred) error {
	ver := make([]byte, 1)
	if _, err := io.ReadFull(c, ver); err != nil {
		return err
	}
	if ver[0] != authSubVer {
		return errors.New("认证子协议版本不对")
	}
	user, err := readLenPrefixed(c)
	if err != nil {
		return err
	}
	pass, err := readLenPrefixed(c)
	if err != nil {
		return err
	}

	okUser := subtle.ConstantTimeCompare(user, []byte(cred.User)) == 1
	okPass := subtle.ConstantTimeCompare(pass, []byte(cred.Pass)) == 1
	if !okUser || !okPass {
		_, _ = c.Write([]byte{authSubVer, 0x01})
		return errors.New("用户名或口令不对")
	}
	_, err = c.Write([]byte{authSubVer, 0x00})
	return err
}

func readLenPrefixed(c net.Conn) ([]byte, error) {
	l := make([]byte, 1)
	if _, err := io.ReadFull(c, l); err != nil {
		return nil, err
	}
	b := make([]byte, int(l[0]))
	if _, err := io.ReadFull(c, b); err != nil {
		return nil, err
	}
	return b, nil
}

func socksReadRequestWithCmd(c net.Conn) (byte, string, error) {
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		return 0, "", err
	}
	if head[0] != socksVer5 {
		return 0, "", errors.New("协议版本错误")
	}
	switch head[1] {
	case cmdConnect, cmdUDPAssociate:
	default:
		return 0, "", errCmdNotSupported
	}

	var host string
	switch head[3] {
	case atypIPv4:
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err != nil {
			return 0, "", err
		}
		host = net.IP(b).String()
	case atypIPv6:
		b := make([]byte, 16)
		if _, err := io.ReadFull(c, b); err != nil {
			return 0, "", err
		}
		pb := make([]byte, 2)
		_, _ = io.ReadFull(c, pb)
		return 0, "", errIPv6NotSupported
	case atypDomain:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return 0, "", err
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(c, b); err != nil {
			return 0, "", err
		}
		host = string(b)
	default:
		return 0, "", fmt.Errorf("不支持的地址类型 %d", head[3])
	}

	pb := make([]byte, 2)
	if _, err := io.ReadFull(c, pb); err != nil {
		return 0, "", err
	}
	return head[1], net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(pb)))), nil
}

func socksReply(c net.Conn, code byte) error {
	_, err := c.Write([]byte{socksVer5, code, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	return err
}

func socksReplyWith(c net.Conn, code byte, ip net.IP, port int) error {
	if ip == nil || ip.To4() == nil {
		ip = net.IPv4zero
	}
	b := make([]byte, 0, 10)
	b = append(b, socksVer5, code, 0x00, atypIPv4)
	b = append(b, ip.To4()...)
	b = append(b, byte(port>>8), byte(port))
	_, err := c.Write(b)
	return err
}

func relay(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(a, b); done <- struct{}{} }()
	go func() { _, _ = io.Copy(b, a); done <- struct{}{} }()
	<-done
}
