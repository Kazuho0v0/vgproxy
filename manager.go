package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxSlots            = 32
	defaultStartPort    = 1080
	reconnectBackoffMin = 5 * time.Second
	reconnectBackoffMax = 60 * time.Second
	publicIPTTL         = 30 * time.Minute
)

type Manager struct {
	mu       sync.RWMutex
	tunnels  map[int]*Tunnel
	nodes    []Node
	fetched  time.Time
	workDir  string
	settings Settings

	ipMu       sync.Mutex
	hostIP     string
	hostIPAt   time.Time
}

func NewManager(workDir string) *Manager {
	m := &Manager{
		tunnels:  map[int]*Tunnel{},
		workDir:  workDir,
		settings: defaultSettings(),
	}
	m.loadSettings()
	return m
}

func prepareHost() error {
	if err := cmdRun(exec.Command("sysctl", "-qw", "net.ipv4.ip_forward=1")); err != nil {
		return fmt.Errorf("开启 ip_forward 失败: %w", err)
	}
	return nil
}

// CleanupStaleNetns removes leftover vgN netns, vgvN veth interfaces, and 10.199.x.0/30 iptables rules.
func (m *Manager) CleanupStaleNetns() {
	if out, err := cmdOutput(exec.Command("ip", "netns", "list")); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			ns := fields[0]
			if strings.HasPrefix(ns, "vg") && len(ns) > 2 {
				if _, err := strconv.Atoi(ns[2:]); err == nil {
					runQuiet("ip", "netns", "del", ns)
					_ = os.RemoveAll(filepath.Join("/etc/netns", ns))
				}
			}
		}
	}
	if out, err := cmdOutput(exec.Command("ip", "-o", "link", "show")); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			parts := strings.SplitN(line, ":", 3)
			if len(parts) < 2 {
				continue
			}
			name := strings.TrimSpace(strings.SplitN(parts[1], "@", 2)[0])
			if strings.HasPrefix(name, "vgv") && len(name) > 3 {
				if _, err := strconv.Atoi(name[3:]); err == nil {
					runQuiet("ip", "link", "del", name)
				}
			}
		}
	}
	for slot := 1; slot <= maxSlots; slot++ {
		cidr := fmt.Sprintf("10.199.%d.0/30", slot)
		runQuiet("iptables", "-w", "5", "-t", "nat", "-D", "POSTROUTING", "-s", cidr, "-j", "MASQUERADE")
		runQuiet("iptables", "-w", "5", "-D", "FORWARD", "-s", cidr, "-j", "ACCEPT")
		runQuiet("iptables", "-w", "5", "-D", "FORWARD", "-d", cidr, "-j", "ACCEPT")
	}
}

func (m *Manager) hostPublicIP() string {
	m.ipMu.Lock()
	if m.hostIP != "" && time.Since(m.hostIPAt) < publicIPTTL {
		ip := m.hostIP
		m.ipMu.Unlock()
		return ip
	}
	m.ipMu.Unlock()

	var found string
	for _, u := range []string{"https://api.ipify.org", "https://ipv4.icanhazip.com", "https://ifconfig.me/ip"} {
		out, err := cmdOutput(exec.Command("curl", "-4", "-s", "--max-time", "5", u))
		if err != nil {
			continue
		}
		ip := strings.TrimSpace(string(out))
		if p := net.ParseIP(ip); p != nil && p.To4() != nil {
			found = ip
			break
		}
	}
	if found == "" {
		m.ipMu.Lock()
		ip := m.hostIP
		m.ipMu.Unlock()
		return ip
	}
	m.ipMu.Lock()
	m.hostIP = found
	m.hostIPAt = time.Now()
	m.ipMu.Unlock()
	return found
}

func (m *Manager) RefreshNodes() (int, error) {
	nodes, err := fetchNodes(45 * time.Second)
	if err != nil {
		return 0, err
	}
	m.mu.Lock()
	m.nodes = nodes
	m.fetched = time.Now()
	m.mu.Unlock()
	return len(nodes), nil
}

func (m *Manager) ensureNodesLoaded() error {
	m.mu.RLock()
	has := len(m.nodes) > 0
	m.mu.RUnlock()
	if has {
		return nil
	}
	_, err := m.RefreshNodes()
	return err
}

func (m *Manager) Nodes(includeDC bool) ([]Node, time.Time) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []Node
	for _, n := range m.nodes {
		if !includeDC && !n.Residential {
			continue
		}
		out = append(out, n)
	}
	return out, m.fetched
}

func (m *Manager) Settings() Settings {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.settings
}

func (m *Manager) UpdateSettings(s Settings) (Settings, error) {
	s = normalizeSettings(s)
	if net.ParseIP(s.DefaultListenAddr) == nil {
		return Settings{}, fmt.Errorf("无效的默认监听地址: %s", s.DefaultListenAddr)
	}
	m.mu.Lock()
	m.settings = s
	m.mu.Unlock()
	if err := m.saveSettings(); err != nil {
		return Settings{}, err
	}
	return s, nil
}

func (m *Manager) healthInterval() time.Duration {
	m.mu.RLock()
	sec := m.settings.HealthIntervalSec
	m.mu.RUnlock()
	if sec < 5 {
		sec = 15
	}
	return time.Duration(sec) * time.Second
}

func (m *Manager) autoReconnectEnabled() bool {
	m.mu.RLock()
	v := m.settings.AutoReconnect
	m.mu.RUnlock()
	return v
}

func (m *Manager) Tunnels() []*Tunnel {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Tunnel, 0, len(m.tunnels))
	for _, t := range m.tunnels {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Slot < out[j].Slot })
	return out
}

func (m *Manager) freeSlotLocked() (int, error) {
	for i := 1; i <= maxSlots; i++ {
		if _, used := m.tunnels[i]; !used {
			return i, nil
		}
	}
	return 0, fmt.Errorf("出口数量已达上限 (%d)", maxSlots)
}

func (m *Manager) portInUseLocked(port int, exceptSlot int) bool {
	for slot, t := range m.tunnels {
		if slot != exceptSlot && t.Port == port {
			return true
		}
	}
	return false
}

func portAvailableOnHost(listenAddr string, port int) bool {
	ln, err := listenInMainNetns("tcp4", net.JoinHostPort(listenAddr, strconv.Itoa(port)))
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

func (m *Manager) pickFreePortLocked(listenAddr string) (int, error) {
	for p := defaultStartPort; p < defaultStartPort+500; p++ {
		if m.portInUseLocked(p, 0) {
			continue
		}
		if portAvailableOnHost(listenAddr, p) {
			return p, nil
		}
	}
	return 0, errors.New("未找到可用端口")
}

type AddTunnelReq struct {
	CountryCode string    `json:"country_code,omitempty"`
	NodeHost    string    `json:"node_host,omitempty"`
	NodeIP      string    `json:"node_ip,omitempty"`
	Port        int       `json:"port,omitempty"`
	ListenAddr  string    `json:"listen_addr,omitempty"`
	Cred        SocksCred `json:"cred,omitempty"`
	PinNode     bool      `json:"pin_node,omitempty"`
	IncludeDC   bool      `json:"include_dc,omitempty"`
}

func (m *Manager) AddTunnel(req AddTunnelReq) (*Tunnel, error) {
	if err := m.ensureNodesLoaded(); err != nil {
		return nil, err
	}

	m.mu.Lock()
	settings := m.settings
	listenAddr := strings.TrimSpace(req.ListenAddr)
	if listenAddr == "" {
		listenAddr = settings.DefaultListenAddr
	}
	if net.ParseIP(listenAddr) == nil {
		m.mu.Unlock()
		return nil, fmt.Errorf("无效监听地址: %s", listenAddr)
	}

	cred := req.Cred
	if cred.User != "" && cred.Pass == "" {
		m.mu.Unlock()
		return nil, errors.New("设置用户名时密码不能为空")
	}
	if !isLoopbackAddr(listenAddr) && cred.User == "" {
		gen, err := newSocksCred()
		if err != nil {
			m.mu.Unlock()
			return nil, err
		}
		cred = gen
	}

	node, err := m.selectInitialNodeLocked(req, settings.ResidentialOnly)
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}

	slot, err := m.freeSlotLocked()
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}

	port := req.Port
	if port == 0 {
		port, err = m.pickFreePortLocked(listenAddr)
		if err != nil {
			m.mu.Unlock()
			return nil, err
		}
	} else {
		if port < 1 || port > 65535 {
			m.mu.Unlock()
			return nil, fmt.Errorf("无效端口: %d", port)
		}
		if m.portInUseLocked(port, 0) {
			m.mu.Unlock()
			return nil, fmt.Errorf("端口 %d 已被其他出口占用", port)
		}
	}

	t := &Tunnel{
		Slot:       slot,
		Port:       port,
		ListenAddr: listenAddr,
		Node:       node,
		PinNode:    req.PinNode,
		Status:     "starting",
		Since:      time.Now(),
		Cred:       cred,
	}
	if err := t.serve(); err != nil {
		m.mu.Unlock()
		return nil, err
	}
	m.tunnels[slot] = t
	m.mu.Unlock()

	if err := m.saveState(); err != nil {
		log.Printf("保存状态失败: %v", err)
	}
	go m.bringUpPersist(t, true)
	return t, nil
}

func (m *Manager) selectInitialNodeLocked(req AddTunnelReq, residentialOnly bool) (Node, error) {
	if req.NodeHost != "" || req.NodeIP != "" {
		for _, n := range m.nodes {
			if req.NodeHost != "" && strings.EqualFold(n.HostName, req.NodeHost) {
				return n, nil
			}
			if req.NodeIP != "" && n.IP == req.NodeIP {
				return n, nil
			}
		}
		return Node{}, fmt.Errorf("未在当前列表中找到指定节点 (%s %s)", req.NodeHost, req.NodeIP)
	}

	cc := strings.ToUpper(strings.TrimSpace(req.CountryCode))
	used := map[string]bool{}
	for _, t := range m.tunnels {
		used[t.Node.HostName] = true
	}

	allowDC := !residentialOnly || req.IncludeDC
	for _, n := range m.nodes {
		if !allowDC && !n.Residential {
			continue
		}
		if cc != "" && n.CountryCode != cc {
			continue
		}
		if used[n.HostName] {
			continue
		}
		return n, nil
	}
	if cc != "" {
		return Node{}, fmt.Errorf("地区 %s 暂无可用节点（可尝试开启机房节点或刷新列表）", cc)
	}
	return Node{}, errors.New("当前没有可用节点")
}

func (m *Manager) RestoreState() {
	saved, err := m.loadStateFile()
	if err != nil {
		log.Printf("读取状态文件失败: %v", err)
		return
	}
	if len(saved) == 0 {
		return
	}
	if _, err := m.RefreshNodes(); err != nil {
		log.Printf("恢复前刷新节点失败（将使用已保存配置）: %v", err)
	}
	for _, st := range saved {
		if st.Slot < 1 || st.Slot > maxSlots || st.Port < 1 {
			continue
		}
		listenAddr := st.ListenAddr
		if listenAddr == "" {
			listenAddr = "127.0.0.1"
		}
		node := Node{
			HostName:    st.HostName,
			IP:          st.IP,
			Country:     st.Country,
			CountryCode: st.CountryCode,
			Ping:        st.Ping,
			SpeedMbps:   st.SpeedMbps,
			Sessions:    st.Sessions,
			Residential: st.Residential,
			Config:      sanitizeOVPN(st.Config),
		}
		// Refresh config from latest node list if present
		m.mu.RLock()
		for _, latest := range m.nodes {
			if latest.HostName == node.HostName {
				node = latest
				break
			}
		}
		m.mu.RUnlock()

		t := &Tunnel{
			Slot:       st.Slot,
			Port:       st.Port,
			ListenAddr: listenAddr,
			Node:       node,
			PinNode:    st.PinNode,
			Status:     "starting",
			Since:      st.Since,
			Cred:       st.Cred,
		}
		if err := t.serve(); err != nil {
			log.Printf("恢复出口 #%d 监听失败: %v", st.Slot, err)
			continue
		}
		m.mu.Lock()
		m.tunnels[st.Slot] = t
		m.mu.Unlock()
		go m.bringUpPersist(t, true)
	}
}

func (m *Manager) DeleteTunnel(slot int) error {
	m.mu.Lock()
	t, ok := m.tunnels[slot]
	if ok {
		delete(m.tunnels, slot)
	}
	m.mu.Unlock()
	if !ok {
		return fmt.Errorf("出口 #%d 不存在", slot)
	}
	t.stop()
	return m.saveState()
}

func (m *Manager) SwapTunnel(slot int, targetHost, targetCountry string) (*Tunnel, error) {
	if err := m.ensureNodesLoaded(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	t, ok := m.tunnels[slot]
	if !ok {
		m.mu.Unlock()
		return nil, fmt.Errorf("出口 #%d 不存在", slot)
	}
	t.mu.Lock()
	curHost := t.Node.HostName
	curCC := t.Node.CountryCode
	t.mu.Unlock()

	var picked Node
	var found bool
	if targetHost != "" {
		for _, n := range m.nodes {
			if strings.EqualFold(n.HostName, targetHost) || n.IP == targetHost {
				picked = n
				found = true
				break
			}
		}
		if !found {
			m.mu.Unlock()
			return nil, fmt.Errorf("未找到目标节点 %s", targetHost)
		}
	} else {
		cc := strings.ToUpper(strings.TrimSpace(targetCountry))
		if cc == "" {
			cc = curCC
		}
		avoid := t.swapAvoid()
		used := map[string]bool{}
		for _, other := range m.tunnels {
			if other.Slot != slot {
				used[other.Node.HostName] = true
			}
		}
		allowDC := !m.settings.ResidentialOnly
		tryPick := func(avoidMap map[string]bool) (Node, bool) {
			for _, n := range m.nodes {
				if !allowDC && !n.Residential {
					continue
				}
				if cc != "" && n.CountryCode != cc {
					continue
				}
				if used[n.HostName] || avoidMap[n.HostName] {
					continue
				}
				return n, true
			}
			return Node{}, false
		}
		picked, found = tryPick(avoid)
		if !found && len(avoid) > 1 {
			t.forgetSwaps()
			picked, found = tryPick(map[string]bool{curHost: true})
		}
		if !found {
			m.mu.Unlock()
			return nil, fmt.Errorf("地区 %s 暂无其他可用备用节点", cc)
		}
	}

	t.rememberSwap(curHost)
	t.rememberSwap(picked.HostName)
	t.mu.Lock()
	t.Node = picked
	t.Status = "reconnecting"
	t.ExitIP = ""
	t.Err = "正在切换节点"
	t.mu.Unlock()
	m.mu.Unlock()

	t.stopTunnelOnly()
	_ = m.saveState()
	go m.bringUpPersist(t, true)
	return t, nil
}

type UpdateConfigReq struct {
	ListenAddr string `json:"listen_addr,omitempty"`
	Port       int    `json:"port,omitempty"`
	User       string `json:"user,omitempty"`
	Pass       string `json:"pass,omitempty"`
	ClearAuth  bool   `json:"clear_auth,omitempty"`
	RegenAuth  bool   `json:"regen_auth,omitempty"`
}

func (m *Manager) UpdateTunnelConfig(slot int, req UpdateConfigReq) (*Tunnel, error) {
	m.mu.Lock()
	t, ok := m.tunnels[slot]
	if !ok {
		m.mu.Unlock()
		return nil, fmt.Errorf("出口 #%d 不存在", slot)
	}

	t.mu.Lock()
	newListen := t.ListenAddr
	if strings.TrimSpace(req.ListenAddr) != "" {
		newListen = strings.TrimSpace(req.ListenAddr)
	}
	if net.ParseIP(newListen) == nil {
		t.mu.Unlock()
		m.mu.Unlock()
		return nil, fmt.Errorf("无效监听地址: %s", newListen)
	}
	newPort := t.Port
	if req.Port > 0 {
		if req.Port > 65535 {
			t.mu.Unlock()
			m.mu.Unlock()
			return nil, fmt.Errorf("无效端口: %d", req.Port)
		}
		if m.portInUseLocked(req.Port, slot) {
			t.mu.Unlock()
			m.mu.Unlock()
			return nil, fmt.Errorf("端口 %d 已被其他出口占用", req.Port)
		}
		newPort = req.Port
	}

	newCred := t.Cred
	switch {
	case req.RegenAuth:
		gen, err := newSocksCred()
		if err != nil {
			t.mu.Unlock()
			m.mu.Unlock()
			return nil, err
		}
		newCred = gen
	case req.ClearAuth:
		if !isLoopbackAddr(newListen) {
			t.mu.Unlock()
			m.mu.Unlock()
			return nil, errors.New("非本地回环监听地址 (如 0.0.0.0) 必须启用认证")
		}
		newCred = SocksCred{}
	case req.User != "":
		if req.Pass == "" {
			t.mu.Unlock()
			m.mu.Unlock()
			return nil, errors.New("密码不能为空")
		}
		newCred = SocksCred{User: req.User, Pass: req.Pass}
	}
	if !isLoopbackAddr(newListen) && !newCred.Enabled() {
		gen, err := newSocksCred()
		if err != nil {
			t.mu.Unlock()
			m.mu.Unlock()
			return nil, err
		}
		newCred = gen
	}

	needRebind := newListen != t.ListenAddr || newPort != t.Port
	oldListen, oldPort := t.ListenAddr, t.Port
	t.ListenAddr = newListen
	t.Port = newPort
	t.Cred = newCred
	t.mu.Unlock()
	m.mu.Unlock()

	if needRebind {
		if err := t.serve(); err != nil {
			t.mu.Lock()
			t.ListenAddr = oldListen
			t.Port = oldPort
			t.mu.Unlock()
			_ = t.serve()
			return nil, err
		}
	}
	_ = m.saveState()
	return t, nil
}

func (m *Manager) tunnelActive(t *Tunnel) bool {
	m.mu.RLock()
	cur, ok := m.tunnels[t.Slot]
	m.mu.RUnlock()
	if !ok || cur != t {
		return false
	}
	t.mu.Lock()
	st := t.Status
	t.mu.Unlock()
	return st != "stopped"
}

func (m *Manager) reconnect(t *Tunnel) {
	t.mu.Lock()
	t.Status = "reconnecting"
	t.ExitIP = ""
	t.Err = "连接断开，正在重连"
	t.mu.Unlock()

	t.stopTunnelOnly()
	go m.bringUpPersist(t, true)
}

func (m *Manager) bringUpPersist(t *Tunnel, persist bool) {
	backoff := reconnectBackoffMin
	for {
		if m.tryCandidates(t) {
			return
		}
		if !persist || !m.tunnelActive(t) {
			if m.tunnelActive(t) {
				t.mu.Lock()
				t.Status = "failed"
				t.mu.Unlock()
				_ = m.saveState()
			}
			return
		}
		t.mu.Lock()
		t.Status = "reconnecting"
		t.Err = fmt.Sprintf("暂无可用节点，%.0f 秒后重试", backoff.Seconds())
		t.mu.Unlock()
		log.Printf("出口 #%d 一轮候选均失败，%.0f 秒后刷新节点重试", t.Slot, backoff.Seconds())

		time.Sleep(backoff)
		if !m.tunnelActive(t) {
			return
		}
		if _, err := m.RefreshNodes(); err != nil {
			log.Printf("重试前刷新节点失败: %v", err)
		}
		if backoff < reconnectBackoffMax {
			backoff *= 2
			if backoff > reconnectBackoffMax {
				backoff = reconnectBackoffMax
			}
		}
	}
}

func (m *Manager) tryCandidates(t *Tunnel) bool {
	candidates := m.candidatesFor(t)
	hostIP := m.hostPublicIP()

	for i, node := range candidates {
		if !m.tunnelActive(t) {
			return false
		}
		if i > 0 && m.nodeInUse(node.HostName, t.Slot) {
			continue
		}
		t.mu.Lock()
		t.Node = node
		if i == 0 {
			t.Status = "starting"
			t.Err = "正在连接 OpenVPN..."
		} else {
			t.Status = "reconnecting"
			t.Err = fmt.Sprintf("尝试第 %d 个同区节点 (%s)...", i+1, node.HostName)
		}
		t.mu.Unlock()

		exitIP, err := m.tryNode(t, hostIP)
		if err == nil {
			t.mu.Lock()
			t.Status = "up"
			t.ExitIP = exitIP
			t.Err = ""
			t.ConnectedAt = time.Now()
			t.mu.Unlock()
			log.Printf("出口 #%d 已上线: %s -> 出口IP %s (端口 %s:%d)",
				t.Slot, node.HostName, exitIP, t.bindAddr(), t.Port)
			if serr := m.saveState(); serr != nil {
				log.Printf("保存状态失败: %v", serr)
			}
			return true
		}

		log.Printf("出口 #%d 连接节点 %s 失败: %v", t.Slot, node.HostName, err)
		t.mu.Lock()
		t.Err = err.Error()
		t.mu.Unlock()
		t.stopTunnelOnly()
	}
	return false
}

func (m *Manager) tryNode(t *Tunnel, hostIP string) (string, error) {
	if err := t.setupNetns(); err != nil {
		return "", err
	}
	if err := t.startOpenVPN(m.workDir); err != nil {
		return "", err
	}
	return t.probeExitIP(hostIP, 12*time.Second)
}

func (m *Manager) candidatesFor(t *Tunnel) []Node {
	const maxTries = 6
	t.mu.Lock()
	first := t.Node
	pin := t.PinNode
	t.mu.Unlock()

	if pin {
		return []Node{first}
	}

	avoid := t.swapAvoid()
	m.mu.RLock()
	defer m.mu.RUnlock()

	used := map[string]bool{first.HostName: true}
	for _, other := range m.tunnels {
		used[other.Node.HostName] = true
	}

	region := first.CountryCode
	allowDC := !m.settings.ResidentialOnly
	out := []Node{first}
	for _, n := range m.nodes {
		if len(out) >= maxTries {
			break
		}
		if !allowDC && !n.Residential {
			continue
		}
		if used[n.HostName] || avoid[n.HostName] {
			continue
		}
		if region != "" && n.CountryCode != region {
			continue
		}
		out = append(out, n)
	}
	return out
}

func (m *Manager) nodeInUse(host string, exceptSlot int) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for slot, t := range m.tunnels {
		if slot != exceptSlot && t.Node.HostName == host {
			return true
		}
	}
	return false
}

// TestTunnel performs an end-to-end SOCKS5 request through the tunnel's listening port.
func (m *Manager) TestTunnel(slot int) (exitIP string, latencyMs int64, err error) {
	m.mu.RLock()
	t, ok := m.tunnels[slot]
	m.mu.RUnlock()
	if !ok {
		return "", 0, fmt.Errorf("出口 #%d 不存在", slot)
	}
	t.mu.Lock()
	listenAddr := t.ListenAddr
	port := t.Port
	cred := t.Cred
	st := t.Status
	t.mu.Unlock()

	if st != "up" {
		return "", 0, fmt.Errorf("出口 #%d 当前状态为 %s，尚未就绪", slot, st)
	}

	connectHost := listenAddr
	if connectHost == "" || connectHost == "0.0.0.0" {
		connectHost = "127.0.0.1"
	}
	socksAddr := net.JoinHostPort(connectHost, strconv.Itoa(port))

	start := time.Now()
	client := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			Dial: func(network, addr string) (net.Conn, error) {
				return dialViaSocks5(socksAddr, cred, addr, 12*time.Second)
			},
		},
	}

	var lastErr error
	for _, u := range exitIPSources {
		resp, gerr := client.Get(u)
		if gerr != nil {
			lastErr = gerr
			continue
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, 128))
		resp.Body.Close()
		if rerr != nil {
			lastErr = rerr
			continue
		}
		ip := strings.TrimSpace(string(body))
		if p := net.ParseIP(ip); p != nil && p.To4() != nil {
			return ip, time.Since(start).Milliseconds(), nil
		}
		lastErr = fmt.Errorf("异常返回: %q", ip)
	}
	if lastErr == nil {
		lastErr = errors.New("测试失败")
	}
	return "", 0, lastErr
}

func dialViaSocks5(socksAddr string, cred SocksCred, target string, timeout time.Duration) (net.Conn, error) {
	c, err := net.DialTimeout("tcp4", socksAddr, timeout)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(timeout))
	ok := false
	defer func() {
		if !ok {
			c.Close()
		}
	}()

	if cred.Enabled() {
		if _, err := c.Write([]byte{socksVer5, 1, authUserPass}); err != nil {
			return nil, err
		}
	} else {
		if _, err := c.Write([]byte{socksVer5, 1, authNone}); err != nil {
			return nil, err
		}
	}
	mresp := make([]byte, 2)
	if _, err := io.ReadFull(c, mresp); err != nil {
		return nil, err
	}
	if mresp[0] != socksVer5 || mresp[1] == authNoAccept {
		return nil, errors.New("SOCKS5 认证协商失败")
	}
	if mresp[1] == authUserPass {
		pkt := make([]byte, 0, 3+len(cred.User)+len(cred.Pass))
		pkt = append(pkt, authSubVer, byte(len(cred.User)))
		pkt = append(pkt, cred.User...)
		pkt = append(pkt, byte(len(cred.Pass)))
		pkt = append(pkt, cred.Pass...)
		if _, err := c.Write(pkt); err != nil {
			return nil, err
		}
		aresp := make([]byte, 2)
		if _, err := io.ReadFull(c, aresp); err != nil {
			return nil, err
		}
		if aresp[1] != 0x00 {
			return nil, errors.New("SOCKS5 用户名或密码错误")
		}
	}

	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, err
	}
	req := make([]byte, 0, 7+len(host))
	req = append(req, socksVer5, cmdConnect, 0x00)
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		req = append(req, atypIPv4)
		req = append(req, ip.To4()...)
	} else {
		req = append(req, atypDomain, byte(len(host)))
		req = append(req, host...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	req = append(req, pb[:]...)
	if _, err := c.Write(req); err != nil {
		return nil, err
	}

	rhead := make([]byte, 4)
	if _, err := io.ReadFull(c, rhead); err != nil {
		return nil, err
	}
	if rhead[1] != repSuccess {
		return nil, fmt.Errorf("SOCKS5 CONNECT 失败 (code=%d)", rhead[1])
	}
	switch rhead[3] {
	case atypIPv4:
		_, err = io.ReadFull(c, make([]byte, 6))
	case atypIPv6:
		_, err = io.ReadFull(c, make([]byte, 18))
	case atypDomain:
		l := make([]byte, 1)
		if _, err = io.ReadFull(c, l); err == nil {
			_, err = io.ReadFull(c, make([]byte, int(l[0])+2))
		}
	}
	if err != nil {
		return nil, err
	}

	_ = c.SetDeadline(time.Time{})
	ok = true
	return c, nil
}

func (m *Manager) TailSlotLog(slot int, lines int) (string, error) {
	if lines <= 0 {
		lines = 50
	}
	path := (&Tunnel{Slot: slot}).logPath(m.workDir)
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("暂无出口 #%d 日志: %w", slot, err)
	}
	defer f.Close()

	var buf []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		buf = append(buf, sc.Text())
		if len(buf) > lines {
			buf = buf[1:]
		}
	}
	return strings.Join(buf, "\n"), sc.Err()
}

func (m *Manager) Shutdown() {
	for _, t := range m.Tunnels() {
		t.stop()
	}
}
