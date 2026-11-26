package main

import (
	"encoding/base64"
	"encoding/csv"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	vpngateHTTPS = "https://www.vpngate.net/api/iphone/"
	vpngateHTTP  = "http://www.vpngate.net/api/iphone/"
)

// Node represents a VPNGate OpenVPN relay server.
type Node struct {
	HostName    string  `json:"hostname"`
	IP          string  `json:"ip"`
	Country     string  `json:"country"`
	CountryCode string  `json:"country_code"`
	Score       int64   `json:"score"`
	Ping        int     `json:"ping"`
	SpeedMbps   float64 `json:"speed_mbps"`
	Sessions    int     `json:"sessions"`
	UptimeSec   int64   `json:"uptime_sec"`
	Config      string  `json:"-"`
	Residential bool    `json:"residential"`
}

// vpngateOwnNets are data-center / academic ranges used by VPNGate self-hosted servers.
var vpngateOwnNets = []string{"219.100.37.0/24"}

// isResidential returns true for volunteer residential nodes and false for VPNGate's own DC servers.
func isResidential(hostName, ip string) bool {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(hostName)), "public-vpn-") {
		return false
	}
	addr := net.ParseIP(strings.TrimSpace(ip))
	if addr == nil {
		return true
	}
	for _, cidr := range vpngateOwnNets {
		_, block, err := net.ParseCIDR(cidr)
		if err == nil && block.Contains(addr) {
			return false
		}
	}
	return true
}

func mirrorURL() string {
	return strings.TrimSpace(os.Getenv("VGPROXY_VPNGATE_MIRROR"))
}

// fetchNodes retrieves and parses the VPNGate node list, trying HTTPS, HTTP, and optional mirror.
func fetchNodes(timeout time.Duration) ([]Node, error) {
	urls := []string{vpngateHTTPS, vpngateHTTP}
	if m := mirrorURL(); m != "" {
		urls = append(urls, m)
	}
	return fetchNodesWith(urls, timeout)
}

func fetchNodesWith(urls []string, timeout time.Duration) ([]Node, error) {
	var errs []string
	for _, u := range urls {
		if strings.TrimSpace(u) == "" {
			continue
		}
		nodes, err := fetchNodesFrom(u, timeout)
		if err == nil {
			return nodes, nil
		}
		errs = append(errs, fmt.Sprintf("%s: %v", u, err))
	}
	return nil, fmt.Errorf("拉取 VPNGate 节点失败: %s", strings.Join(errs, "; "))
}

func fetchNodesFrom(url string, timeout time.Duration) ([]Node, error) {
	client := &http.Client{Timeout: timeout}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "vgproxy/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	return parseNodeCSV(string(raw))
}

// parseNodeCSV parses VPNGate's CSV format and sorts nodes by speed and score descending.
func parseNodeCSV(body string) ([]Node, error) {
	var kept []string
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, "*") {
			continue
		}
		kept = append(kept, strings.TrimPrefix(line, "#"))
	}
	if len(kept) < 2 {
		return nil, fmt.Errorf("节点列表格式异常: 有效行不足")
	}

	r := csv.NewReader(strings.NewReader(strings.Join(kept, "\n")))
	r.FieldsPerRecord = -1
	records, err := r.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("解析节点 CSV 失败: %w", err)
	}

	header := records[0]
	idx := make(map[string]int, len(header))
	for i, name := range header {
		idx[strings.TrimSpace(name)] = i
	}
	need := []string{"HostName", "IP", "CountryLong", "CountryShort", "Ping", "Speed", "OpenVPN_ConfigData_Base64"}
	for _, k := range need {
		if _, ok := idx[k]; !ok {
			return nil, fmt.Errorf("节点列表缺少字段 %s", k)
		}
	}

	var nodes []Node
	for _, rec := range records[1:] {
		get := func(k string) string {
			i, ok := idx[k]
			if !ok || i >= len(rec) {
				return ""
			}
			return strings.TrimSpace(rec[i])
		}
		cfgB64 := get("OpenVPN_ConfigData_Base64")
		hostName := get("HostName")
		if cfgB64 == "" || hostName == "" {
			continue
		}
		cfg, err := base64.StdEncoding.DecodeString(cfgB64)
		if err != nil {
			continue
		}
		ping, _ := strconv.Atoi(get("Ping"))
		speed, _ := strconv.ParseFloat(get("Speed"), 64)
		score, _ := strconv.ParseInt(get("Score"), 10, 64)
		sessions, _ := strconv.Atoi(get("NumVpnSessions"))
		uptimeMs, _ := strconv.ParseInt(get("Uptime"), 10, 64)

		nodes = append(nodes, Node{
			HostName:    hostName,
			IP:          get("IP"),
			Residential: isResidential(hostName, get("IP")),
			Country:     get("CountryLong"),
			CountryCode: strings.ToUpper(get("CountryShort")),
			Score:       score,
			Ping:        ping,
			SpeedMbps:   speed / 1e6,
			Sessions:    sessions,
			UptimeSec:   uptimeMs / 1000,
			Config:      sanitizeOVPN(string(cfg)),
		})
	}
	if len(nodes) == 0 {
		return nil, fmt.Errorf("节点列表为空")
	}

	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].SpeedMbps != nodes[j].SpeedMbps {
			return nodes[i].SpeedMbps > nodes[j].SpeedMbps
		}
		return nodes[i].Score > nodes[j].Score
	})
	return nodes, nil
}

// dangerousOVPNDirectives lists directives stripped from untrusted public .ovpn configs.
var dangerousOVPNDirectives = map[string]bool{
	"script-security": true,
	"up":              true,
	"down":            true,
	"route-up":        true,
	"route-pre-down":  true,
	"ipchange":        true,
	"client-connect":  true,
	"learn-address":   true,
	"daemon":          true,
	"user":            true,
	"group":           true,
	"chroot":          true,
	"log":             true,
	"log-append":      true,
	"auth-user-pass":  true,
	"management":      true,
	"plugin":          true,
}

// sanitizeOVPN removes dangerous script/privilege/conflicting directives from an .ovpn config.
func sanitizeOVPN(raw string) string {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			out = append(out, line)
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) == 0 {
			continue
		}
		dir := strings.ToLower(strings.TrimPrefix(fields[0], "--"))
		if dangerousOVPNDirectives[dir] {
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}
