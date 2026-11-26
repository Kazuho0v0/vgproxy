package main

import (
	"path/filepath"
	"testing"
)

func TestSettingsPersistenceAndDefaults(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(dir)
	s := m.Settings()
	if s.DefaultListenAddr != "127.0.0.1" || !s.ResidentialOnly || !s.AutoReconnect || s.HealthIntervalSec != 15 {
		t.Fatalf("unexpected default settings: %+v", s)
	}

	updated, err := m.UpdateSettings(Settings{
		DefaultListenAddr: "0.0.0.0",
		ResidentialOnly:   false,
		AutoReconnect:     false,
		HealthIntervalSec: 1, // should clamp to 5
	})
	if err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}
	if updated.HealthIntervalSec != 5 {
		t.Fatalf("expected HealthIntervalSec clamped to 5, got %d", updated.HealthIntervalSec)
	}

	m2 := NewManager(dir)
	s2 := m2.Settings()
	if s2.DefaultListenAddr != "0.0.0.0" || s2.ResidentialOnly || s2.AutoReconnect || s2.HealthIntervalSec != 5 {
		t.Fatalf("reloaded settings mismatch: %+v", s2)
	}
	if _, err := m2.UpdateSettings(Settings{DefaultListenAddr: "not-an-ip"}); err == nil {
		t.Fatalf("expected invalid IP error")
	}
}

func TestLoopbackAndAutoAuthPolicy(t *testing.T) {
	if !isLoopbackAddr("127.0.0.1") || !isLoopbackAddr("localhost") || !isLoopbackAddr("") {
		t.Errorf("expected loopback addresses to be detected as loopback")
	}
	if isLoopbackAddr("0.0.0.0") || isLoopbackAddr("108.61.161.55") {
		t.Errorf("expected non-loopback addresses not to be loopback")
	}

	dir := t.TempDir()
	m := NewManager(dir)
	m.nodes = []Node{
		{HostName: "public-vpn-1", IP: "219.100.37.1", CountryCode: "JP", Country: "Japan", Residential: false, Config: "client"},
		{HostName: "home-jp-1", IP: "126.1.1.1", CountryCode: "JP", Country: "Japan", Residential: true, SpeedMbps: 50, Config: "client"},
	}

	node, err := m.selectInitialNodeLocked(AddTunnelReq{CountryCode: "JP"}, true)
	if err != nil {
		t.Fatalf("selectInitialNodeLocked failed: %v", err)
	}
	if node.HostName != "home-jp-1" {
		t.Fatalf("expected residential node home-jp-1, got %s", node.HostName)
	}

	// Non-loopback without explicit cred must fail validation in UpdateTunnelConfig ClearAuth
	m.tunnels[1] = &Tunnel{
		Slot:       1,
		Port:       1080,
		ListenAddr: "0.0.0.0",
		Cred:       SocksCred{User: "u", Pass: "p"},
		Status:     "stopped",
	}
	if _, err := m.UpdateTunnelConfig(1, UpdateConfigReq{ClearAuth: true}); err == nil {
		t.Fatalf("expected error clearing auth on 0.0.0.0")
	}
	if filepath.Base(m.statePath()) != "state.json" {
		t.Fatalf("unexpected state path: %s", m.statePath())
	}
}
