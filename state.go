package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Settings holds persistent global daemon preferences.
type Settings struct {
	DefaultListenAddr string `json:"default_listen_addr"`
	ResidentialOnly   bool   `json:"residential_only"`
	AutoReconnect     bool   `json:"auto_reconnect"`
	HealthIntervalSec int    `json:"health_interval_sec"`
}

func defaultSettings() Settings {
	return Settings{
		DefaultListenAddr: "127.0.0.1",
		ResidentialOnly:   true,
		AutoReconnect:     true,
		HealthIntervalSec: 15,
	}
}

func normalizeSettings(s Settings) Settings {
	if s.DefaultListenAddr == "" {
		s.DefaultListenAddr = "127.0.0.1"
	}
	if s.HealthIntervalSec < 5 {
		s.HealthIntervalSec = 5
	}
	if s.HealthIntervalSec > 300 {
		s.HealthIntervalSec = 300
	}
	return s
}

type SavedTunnel struct {
	Slot        int       `json:"slot"`
	Port        int       `json:"port"`
	ListenAddr  string    `json:"listen_addr"`
	PinNode     bool      `json:"pin_node"`
	Cred        SocksCred `json:"cred"`
	Since       time.Time `json:"since"`
	HostName    string    `json:"hostname"`
	IP          string    `json:"ip"`
	Country     string    `json:"country"`
	CountryCode string    `json:"country_code"`
	Ping        int       `json:"ping"`
	SpeedMbps   float64   `json:"speed_mbps"`
	Sessions    int       `json:"sessions"`
	Residential bool      `json:"residential"`
	Config      string    `json:"config"`
}

type StateFile struct {
	Tunnels []SavedTunnel `json:"tunnels"`
}

func atomicWriteJSON(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.tmp.%d", path, time.Now().UnixNano())
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (m *Manager) settingsPath() string { return filepath.Join(m.workDir, "settings.json") }
func (m *Manager) statePath() string    { return filepath.Join(m.workDir, "state.json") }

func (m *Manager) loadSettings() {
	raw, err := os.ReadFile(m.settingsPath())
	if err != nil {
		m.mu.Lock()
		m.settings = defaultSettings()
		m.mu.Unlock()
		_ = m.saveSettings()
		return
	}
	var s Settings
	if err := json.Unmarshal(raw, &s); err != nil {
		m.mu.Lock()
		m.settings = defaultSettings()
		m.mu.Unlock()
		return
	}
	m.mu.Lock()
	m.settings = normalizeSettings(s)
	m.mu.Unlock()
}

func (m *Manager) saveSettings() error {
	m.mu.RLock()
	s := m.settings
	m.mu.RUnlock()
	return atomicWriteJSON(m.settingsPath(), s)
}

func (m *Manager) saveState() error {
	tunnels := m.Tunnels()
	saved := make([]SavedTunnel, 0, len(tunnels))
	for _, t := range tunnels {
		t.mu.Lock()
		st := SavedTunnel{
			Slot:        t.Slot,
			Port:        t.Port,
			ListenAddr:  t.ListenAddr,
			PinNode:     t.PinNode,
			Cred:        t.Cred,
			Since:       t.Since,
			HostName:    t.Node.HostName,
			IP:          t.Node.IP,
			Country:     t.Node.Country,
			CountryCode: t.Node.CountryCode,
			Ping:        t.Node.Ping,
			SpeedMbps:   t.Node.SpeedMbps,
			Sessions:    t.Node.Sessions,
			Residential: t.Node.Residential,
			Config:      t.Node.Config,
		}
		t.mu.Unlock()
		saved = append(saved, st)
	}
	return atomicWriteJSON(m.statePath(), StateFile{Tunnels: saved})
}

func (m *Manager) loadStateFile() ([]SavedTunnel, error) {
	raw, err := os.ReadFile(m.statePath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var sf StateFile
	if err := json.Unmarshal(raw, &sf); err != nil {
		return nil, err
	}
	return sf.Tunnels, nil
}
