package main

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestIsResidential(t *testing.T) {
	cases := []struct {
		host string
		ip   string
		want bool
	}{
		{"public-vpn-229", "219.100.37.217", false},
		{"PUBLIC-VPN-1", "1.2.3.4", false},
		{"vpn123456", "219.100.37.10", false},
		{"vpn998877", "126.10.20.30", true},
		{"home-node", "invalid-ip", true},
	}
	for _, tc := range cases {
		if got := isResidential(tc.host, tc.ip); got != tc.want {
			t.Errorf("isResidential(%q, %q) = %v, want %v", tc.host, tc.ip, got, tc.want)
		}
	}
}

func TestSanitizeOVPN(t *testing.T) {
	raw := strings.Join([]string{
		"client",
		"dev tun",
		"proto tcp",
		"remote 1.2.3.4 443",
		"script-security 2",
		"up /tmp/evil.sh",
		"--down /tmp/evil2.sh",
		"plugin /usr/lib/evil.so",
		"log /var/log/old.log",
		"auth-user-pass /etc/pass",
		"daemon",
		"<ca>",
		"CERTDATA",
		"</ca>",
	}, "\n")

	got := sanitizeOVPN(raw)
	for _, banned := range []string{"script-security", "up /tmp", "down /tmp", "plugin ", "log ", "auth-user-pass", "daemon"} {
		if strings.Contains(got, banned) {
			t.Errorf("sanitized config still contains %q:\n%s", banned, got)
		}
	}
	for _, kept := range []string{"client", "dev tun", "remote 1.2.3.4 443", "CERTDATA"} {
		if !strings.Contains(got, kept) {
			t.Errorf("sanitized config missing %q:\n%s", kept, got)
		}
	}
}

func TestParseNodeCSV(t *testing.T) {
	cfg1 := base64.StdEncoding.EncodeToString([]byte("client\ndev tun\nup /tmp/bad.sh\nremote 10.0.0.1 443\n"))
	cfg2 := base64.StdEncoding.EncodeToString([]byte("client\ndev tun\nremote 10.0.0.2 1194\n"))

	csvData := strings.Join([]string{
		"*vpn_servers",
		"#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64",
		"public-vpn-1,219.100.37.5,1000,15,50000000,Japan,JP,10,60000,100,1000,2weeks,op,," + cfg1,
		"home-jp,126.1.2.3,2000,25,120000000,Japan,jp,3,120000,50,500,2weeks,op,," + cfg2,
		"*",
	}, "\n")

	nodes, err := parseNodeCSV(csvData)
	if err != nil {
		t.Fatalf("parseNodeCSV failed: %v", err)
	}
	if len(nodes) != 2 {
		t.Fatalf("got %d nodes, want 2", len(nodes))
	}
	// Sorted descending by speed
	if nodes[0].HostName != "home-jp" || !nodes[0].Residential || nodes[0].CountryCode != "JP" {
		t.Errorf("unexpected first node: %+v", nodes[0])
	}
	if nodes[0].SpeedMbps != 120 || nodes[0].UptimeSec != 120 {
		t.Errorf("unexpected speed/uptime: %+v", nodes[0])
	}
	if nodes[1].HostName != "public-vpn-1" || nodes[1].Residential {
		t.Errorf("unexpected second node: %+v", nodes[1])
	}
	if strings.Contains(nodes[1].Config, "/tmp/bad.sh") {
		t.Errorf("expected up directive to be stripped from Config")
	}
}
