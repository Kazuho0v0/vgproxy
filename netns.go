package main

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

var tunnelDNSServers = []string{"8.8.8.8:53", "1.1.1.1:53"}

// tunDialer creates a synchronous net.Dialer bound strictly to tun0 inside the active netns.
func tunDialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{
		Timeout: timeout,
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, "tun0")
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
}

// buildDNSQueryA builds a standard RFC 1035 A-record DNS query packet.
func buildDNSQueryA(id uint16, host string) ([]byte, error) {
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if host == "" || len(host) > 253 {
		return nil, fmt.Errorf("无效域名: %q", host)
	}
	pkt := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(pkt[0:2], id)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(pkt[4:6], 1)      // QDCOUNT=1

	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("无效域名标签: %q", label)
		}
		pkt = append(pkt, byte(len(label)))
		pkt = append(pkt, label...)
	}
	pkt = append(pkt, 0x00)
	pkt = append(pkt, 0x00, 0x01) // QTYPE = A
	pkt = append(pkt, 0x00, 0x01) // QCLASS = IN
	return pkt, nil
}

func skipDNSName(pkt []byte, off int) (int, error) {
	for steps := 0; steps < 128; steps++ {
		if off >= len(pkt) {
			return 0, errors.New("DNS 名称越界")
		}
		l := int(pkt[off])
		if l == 0 {
			return off + 1, nil
		}
		if l&0xC0 == 0xC0 {
			if off+1 >= len(pkt) {
				return 0, errors.New("DNS 压缩指针越界")
			}
			return off + 2, nil
		}
		if l&0xC0 != 0 {
			return 0, errors.New("不支持的 DNS 标签类型")
		}
		off += 1 + l
	}
	return 0, errors.New("DNS 名称过长")
}

// parseDNSResponseA extracts the first IPv4 A record from a DNS response packet.
func parseDNSResponseA(id uint16, pkt []byte) (string, error) {
	if len(pkt) < 12 {
		return "", errors.New("DNS 响应过短")
	}
	if binary.BigEndian.Uint16(pkt[0:2]) != id {
		return "", errors.New("DNS 响应 ID 不匹配")
	}
	rcode := pkt[3] & 0x0F
	if rcode != 0 {
		return "", fmt.Errorf("DNS 返回错误码 %d", rcode)
	}
	qd := int(binary.BigEndian.Uint16(pkt[4:6]))
	an := int(binary.BigEndian.Uint16(pkt[6:8]))

	off := 12
	var err error
	for i := 0; i < qd; i++ {
		off, err = skipDNSName(pkt, off)
		if err != nil {
			return "", err
		}
		if off+4 > len(pkt) {
			return "", errors.New("DNS 问题段截断")
		}
		off += 4
	}

	for i := 0; i < an; i++ {
		off, err = skipDNSName(pkt, off)
		if err != nil {
			return "", err
		}
		if off+10 > len(pkt) {
			return "", errors.New("DNS 应答段截断")
		}
		rtype := binary.BigEndian.Uint16(pkt[off : off+2])
		rclass := binary.BigEndian.Uint16(pkt[off+2 : off+4])
		rdlen := int(binary.BigEndian.Uint16(pkt[off+8 : off+10]))
		off += 10
		if off+rdlen > len(pkt) {
			return "", errors.New("DNS RDATA 截断")
		}
		if rtype == 1 && rclass == 1 && rdlen == 4 {
			return net.IP(pkt[off : off+4]).String(), nil
		}
		off += rdlen
	}
	return "", errors.New("未找到 IPv4 A 记录")
}

// resolveIPv4InNetns synchronously resolves host to an IPv4 address over tun0 on the locked OS thread.
func resolveIPv4InNetns(host string) (string, error) {
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4.String(), nil
		}
		return "", errors.New("不支持 IPv6 目标地址")
	}

	var idBytes [2]byte
	_, _ = rand.Read(idBytes[:])
	txID := binary.BigEndian.Uint16(idBytes[:])
	query, err := buildDNSQueryA(txID, host)
	if err != nil {
		return "", err
	}

	var lastErr error
	for _, dnsAddr := range tunnelDNSServers {
		conn, err := tunDialer(0).Dial("udp4", dnsAddr)
		if err != nil {
			lastErr = err
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		_, werr := conn.Write(query)
		if werr != nil {
			_ = conn.Close()
			lastErr = werr
			continue
		}
		buf := make([]byte, 1500)
		n, rerr := conn.Read(buf)
		_ = conn.Close()
		if rerr != nil {
			lastErr = rerr
			continue
		}
		ip, perr := parseDNSResponseA(txID, buf[:n])
		if perr == nil {
			return ip, nil
		}
		lastErr = perr
	}
	return "", fmt.Errorf("隧道内 DNS 解析 %s 失败: %v", host, lastErr)
}

// dialerInNetns returns a dial function that switches into nsName, resolves DNS over tun0,
// and creates an IPv4 socket bound to tun0 so traffic can never leak via the host or veth.
func dialerInNetns(nsName string) func(network, addr string) (net.Conn, error) {
	return func(network, addr string) (net.Conn, error) {
		type result struct {
			conn net.Conn
			err  error
		}
		ch := make(chan result, 1)

		go func() {
			runtime.LockOSThread()

			origin, err := os.Open("/proc/self/ns/net")
			if err != nil {
				runtime.UnlockOSThread()
				ch <- result{nil, err}
				return
			}
			defer origin.Close()

			target, err := os.Open("/var/run/netns/" + nsName)
			if err != nil {
				runtime.UnlockOSThread()
				ch <- result{nil, err}
				return
			}
			defer target.Close()

			if err := unix.Setns(int(target.Fd()), unix.CLONE_NEWNET); err != nil {
				runtime.UnlockOSThread()
				ch <- result{nil, err}
				return
			}

			conn, dialErr := dialBoundTun0(network, addr)

			if restoreErr := unix.Setns(int(origin.Fd()), unix.CLONE_NEWNET); restoreErr != nil {
				if conn != nil {
					conn.Close()
				}
				// Intentionally do NOT UnlockOSThread: let Go exit & discard this thread.
				ch <- result{nil, restoreErr}
				return
			}

			runtime.UnlockOSThread()
			ch <- result{conn, dialErr}
		}()

		r := <-ch
		return r.conn, r.err
	}
}

func dialBoundTun0(network, addr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("无效端口: %s", portStr)
	}

	ipStr, err := resolveIPv4InNetns(host)
	if err != nil {
		return nil, err
	}
	targetAddr := net.JoinHostPort(ipStr, portStr)
	return tunDialer(15*time.Second).Dial(forceIPv4Network(network), targetAddr)
}

func forceIPv4Network(network string) string {
	switch network {
	case "tcp":
		return "tcp4"
	case "udp":
		return "udp4"
	}
	return network
}
