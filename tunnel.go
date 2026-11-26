package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// SocksCred holds optional RFC 1929 SOCKS5 credentials for a tunnel.
type SocksCred struct {
	User string `json:"user,omitempty"`
	Pass string `json:"pass,omitempty"`
}

func (c SocksCred) Enabled() bool {
	return c.User != ""
}

const credAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

func randString(n int) (string, error) {
	b := make([]byte, n)
	max := big.NewInt(int64(len(credAlphabet)))
	for i := range b {
		idx, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		b[i] = credAlphabet[idx.Int64()]
	}
	return string(b), nil
}

func newSocksCred() (SocksCred, error) {
	u, err := randString(8)
	if err != nil {
		return SocksCred{}, err
	}
	p, err := randString(16)
	if err != nil {
		return SocksCred{}, err
	}
	return SocksCred{User: "vg" + u, Pass: p}, nil
}

func isLoopbackAddr(addr string) bool {
	addr = strings.TrimSpace(addr)
	if addr == "" || strings.EqualFold(addr, "localhost") {
		return true
	}
	ip := net.ParseIP(addr)
	return ip != nil && ip.IsLoopback()
}

// Tunnel represents one isolated VPNGate OpenVPN tunnel and its local SOCKS5 listener.
type Tunnel struct {
	Slot        int       `json:"slot"`
	Port        int       `json:"port"`
	ListenAddr  string    `json:"listen_addr"`
	Node        Node      `json:"node"`
	PinNode     bool      `json:"pin_node"`
	Status      string    `json:"status"` // starting | up | reconnecting | failed | stopped
	ExitIP      string    `json:"exit_ip"`
	Err         string    `json:"err,omitempty"`
	Since       time.Time `json:"since"`
	ConnectedAt time.Time `json:"connected_at,omitempty"`
	Cred        SocksCred `json:"cred"`

	listener net.Listener
	ovpn     *exec.Cmd
	ovpnDone chan struct{}
	mu       sync.Mutex
	swapped  []string
}

func (t *Tunnel) nsName() string { return fmt.Sprintf("vg%d", t.Slot) }
func (t *Tunnel) subnet() string { return fmt.Sprintf("10.199.%d", t.Slot) }
func (t *Tunnel) vethNames() (string, string) {
	return fmt.Sprintf("vgv%d", t.Slot), fmt.Sprintf("vgp%d", t.Slot)
}

func (t *Tunnel) logPath(workDir string) string {
	return filepath.Join(workDir, "run", t.nsName()+".log")
}

func runCmd(name string, args ...string) error {
	out, err := cmdCombined(exec.Command(name, args...))
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func runQuiet(name string, args ...string) {
	_ = cmdRun(exec.Command(name, args...))
}

func ensureRule(table, chain string, spec ...string) {
	check := append([]string{"-w", "5", "-t", table, "-C", chain}, spec...)
	if cmdRun(exec.Command("iptables", check...)) == nil {
		return
	}
	add := append([]string{"-w", "5", "-t", table, "-A", chain}, spec...)
	runQuiet("iptables", add...)
}

func ensureRuleInsert(table, chain string, spec ...string) {
	check := append([]string{"-w", "5", "-t", table, "-C", chain}, spec...)
	if cmdRun(exec.Command("iptables", check...)) == nil {
		return
	}
	ins := append([]string{"-w", "5", "-t", table, "-I", chain, "1"}, spec...)
	runQuiet("iptables", ins...)
}

// setupNetns creates the per-slot network namespace, veth link, routing, and NAT rules.
func (t *Tunnel) setupNetns() error {
	ns, sub := t.nsName(), t.subnet()
	veth, peer := t.vethNames()

	t.teardownNetns()

	if err := runCmd("ip", "netns", "add", ns); err != nil {
		return err
	}
	if err := runCmd("ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up"); err != nil {
		return err
	}
	if err := runCmd("ip", "link", "add", veth, "type", "veth", "peer", "name", peer); err != nil {
		return err
	}
	if err := runCmd("ip", "link", "set", peer, "netns", ns); err != nil {
		return err
	}
	if err := runCmd("ip", "addr", "add", sub+".1/30", "dev", veth); err != nil {
		return err
	}
	if err := runCmd("ip", "link", "set", veth, "up"); err != nil {
		return err
	}
	if err := runCmd("ip", "netns", "exec", ns, "ip", "addr", "add", sub+".2/30", "dev", peer); err != nil {
		return err
	}
	if err := runCmd("ip", "netns", "exec", ns, "ip", "link", "set", peer, "up"); err != nil {
		return err
	}
	if err := runCmd("ip", "netns", "exec", ns, "ip", "route", "add", "default", "via", sub+".1"); err != nil {
		return err
	}

	nsDir := filepath.Join("/etc/netns", ns)
	if err := os.MkdirAll(nsDir, 0755); err != nil {
		return fmt.Errorf("创建 %s 失败: %w", nsDir, err)
	}
	if err := os.WriteFile(filepath.Join(nsDir, "resolv.conf"), []byte("nameserver 8.8.8.8\nnameserver 1.1.1.1\n"), 0644); err != nil {
		return fmt.Errorf("写 resolv.conf 失败: %w", err)
	}

	cidr := sub + ".0/30"
	ensureRule("nat", "POSTROUTING", "-s", cidr, "-j", "MASQUERADE")
	ensureRuleInsert("filter", "FORWARD", "-s", cidr, "-j", "ACCEPT")
	ensureRuleInsert("filter", "FORWARD", "-d", cidr, "-j", "ACCEPT")
	return nil
}

func (t *Tunnel) teardownNetns() {
	ns, sub := t.nsName(), t.subnet()
	cidr := sub + ".0/30"
	veth, _ := t.vethNames()
	runQuiet("ip", "netns", "del", ns)
	runQuiet("ip", "link", "del", veth)
	_ = os.RemoveAll(filepath.Join("/etc/netns", ns))
	runQuiet("iptables", "-w", "5", "-t", "nat", "-D", "POSTROUTING", "-s", cidr, "-j", "MASQUERADE")
	runQuiet("iptables", "-w", "5", "-D", "FORWARD", "-s", cidr, "-j", "ACCEPT")
	runQuiet("iptables", "-w", "5", "-D", "FORWARD", "-d", cidr, "-j", "ACCEPT")
}

// startOpenVPN starts OpenVPN inside the slot's netns and waits until tun0 obtains an IPv4 address.
func (t *Tunnel) startOpenVPN(workDir string) error {
	runDir := filepath.Join(workDir, "run")
	if err := os.MkdirAll(runDir, 0700); err != nil {
		return fmt.Errorf("创建运行目录失败: %w", err)
	}
	ns := t.nsName()
	cfgPath := filepath.Join(runDir, ns+".ovpn")
	if err := os.WriteFile(cfgPath, []byte(t.Node.Config), 0600); err != nil {
		return fmt.Errorf("写配置失败: %w", err)
	}
	authPath := filepath.Join(runDir, "auth.txt")
	if err := os.WriteFile(authPath, []byte("vpn\nvpn\n"), 0600); err != nil {
		return fmt.Errorf("写凭据失败: %w", err)
	}

	logPath := t.logPath(workDir)
	_ = os.Remove(logPath)
	cmd := exec.Command("ip", "netns", "exec", ns, "openvpn",
		"--config", cfgPath,
		"--auth-user-pass", authPath,
		"--auth-nocache",
		"--dev", "tun0",
		"--connect-retry-max", "2",
		"--connect-timeout", "15",
		"--data-ciphers", "AES-128-CBC:AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305",
		"--data-ciphers-fallback", "AES-128-CBC",
		"--verb", "3",
		"--log", logPath,
	)
	if err := cmdStart(cmd); err != nil {
		return fmt.Errorf("启动 openvpn 失败: %w", err)
	}
	done := make(chan struct{})
	t.mu.Lock()
	t.ovpn = cmd
	t.ovpnDone = done
	t.mu.Unlock()

	go func() {
		_ = cmd.Wait()
		close(done)
	}()

	deadline := time.Now().Add(35 * time.Second)
	for time.Now().Before(deadline) {
		if t.tun0Ready() {
			return nil
		}
		select {
		case <-done:
			return fmt.Errorf("openvpn 提前退出，详见 %s", logPath)
		case <-time.After(time.Second):
		}
	}
	return fmt.Errorf("等待 tun0 就绪超时，详见 %s", logPath)
}

func (t *Tunnel) tun0Ready() bool {
	out, err := cmdOutput(exec.Command("ip", "netns", "exec", t.nsName(), "ip", "-4", "addr", "show", "tun0"))
	return err == nil && strings.Contains(string(out), "inet ")
}

func (t *Tunnel) ovpnAlive() bool {
	t.mu.Lock()
	done := t.ovpnDone
	cmd := t.ovpn
	t.mu.Unlock()
	if cmd == nil || done == nil {
		return false
	}
	select {
	case <-done:
		return false
	default:
		return true
	}
}

// serve starts the SOCKS5 listener in the host network namespace.
func (t *Tunnel) serve() error {
	addr := net.JoinHostPort(t.bindAddr(), fmt.Sprintf("%d", t.Port))
	var ln net.Listener
	var err error
	for i := 0; i < 6; i++ {
		ln, err = listenInMainNetns("tcp4", addr)
		if err == nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if err != nil {
		return fmt.Errorf("监听 %s 失败: %w", addr, err)
	}

	t.mu.Lock()
	if t.listener != nil {
		_ = t.listener.Close()
	}
	t.listener = ln
	t.mu.Unlock()

	go t.acceptLoop(ln)
	return nil
}

func (t *Tunnel) acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go serveSocks(conn, t.credPtr, t.dialThroughTunnel)
	}
}

func (t *Tunnel) bindAddr() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if strings.TrimSpace(t.ListenAddr) == "" {
		return "127.0.0.1"
	}
	return t.ListenAddr
}

func (t *Tunnel) credPtr() *SocksCred {
	t.mu.Lock()
	c := t.Cred
	t.mu.Unlock()
	if !c.Enabled() {
		return nil
	}
	return &c
}

func (t *Tunnel) dialThroughTunnel(network, addr string) (net.Conn, error) {
	t.mu.Lock()
	st := t.Status
	ns := t.nsName()
	t.mu.Unlock()
	if st != "up" {
		return nil, errors.New("隧道未就绪")
	}
	return dialerInNetns(ns)(network, addr)
}

var exitIPSources = []string{
	"http://api.ipify.org",
	"http://ipv4.icanhazip.com",
	"http://ifconfig.me/ip",
}

// probeExitIP queries the exit IP strictly over tun0 inside the netns and rejects host IP leaks.
func (t *Tunnel) probeExitIP(hostIP string, timeout time.Duration) (string, error) {
	dial := dialerInNetns(t.nsName())
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dial(network, addr)
			},
		},
	}

	var lastErr error
	for _, u := range exitIPSources {
		resp, err := client.Get(u)
		if err != nil {
			lastErr = err
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 128))
		resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			continue
		}
		ip := strings.TrimSpace(string(body))
		parsed := net.ParseIP(ip)
		if parsed == nil || parsed.To4() == nil {
			lastErr = fmt.Errorf("出口 IP 返回异常: %q", ip)
			continue
		}
		if hostIP != "" && ip == hostIP {
			return "", fmt.Errorf("检测到出口 IP (%s) 与母机相同，已阻断", ip)
		}
		return ip, nil
	}
	if lastErr == nil {
		lastErr = errors.New("所有出口 IP 探测接口均无响应")
	}
	return "", fmt.Errorf("查询出口 IP 失败: %w", lastErr)
}

func (t *Tunnel) stopTunnelOnly() {
	t.mu.Lock()
	cmd := t.ovpn
	t.ovpn = nil
	t.mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	t.teardownNetns()
}

func (t *Tunnel) stop() {
	t.mu.Lock()
	ln := t.listener
	t.listener = nil
	cmd := t.ovpn
	t.ovpn = nil
	t.Status = "stopped"
	t.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	t.teardownNetns()
}

func (t *Tunnel) swapAvoid() map[string]bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make(map[string]bool, len(t.swapped)+1)
	for _, h := range t.swapped {
		out[h] = true
	}
	if t.Node.HostName != "" {
		out[t.Node.HostName] = true
	}
	return out
}

func (t *Tunnel) rememberSwap(host string) {
	if host == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, h := range t.swapped {
		if h == host {
			return
		}
	}
	t.swapped = append(t.swapped, host)
	if len(t.swapped) > 16 {
		t.swapped = t.swapped[len(t.swapped)-16:]
	}
}

func (t *Tunnel) forgetSwaps() {
	t.mu.Lock()
	t.swapped = nil
	t.mu.Unlock()
}
