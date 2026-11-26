package main

import (
	"log"
	"time"
)

const (
	healthFailures = 2
	healthTimeout  = 8 * time.Second
)

// WatchHealth periodically verifies every active tunnel and automatically reconnects dropped ones.
func (m *Manager) WatchHealth(stopCh <-chan struct{}) {
	fails := map[int]int{}
	lastRefresh := time.Now()

	for {
		interval := m.healthInterval()
		select {
		case <-stopCh:
			return
		case <-time.After(interval):
		}

		if time.Since(lastRefresh) >= 15*time.Minute {
			if _, err := m.RefreshNodes(); err != nil {
				log.Printf("定时刷新 VPNGate 节点失败: %v", err)
			} else {
				lastRefresh = time.Now()
			}
		}

		for _, t := range m.Tunnels() {
			t.mu.Lock()
			status := t.Status
			slot := t.Slot
			host := t.Node.HostName
			t.mu.Unlock()

			if status != "up" {
				fails[slot] = 0
				continue
			}
			if m.tunnelHealthy(t) {
				fails[slot] = 0
				continue
			}

			fails[slot]++
			if fails[slot] < healthFailures {
				log.Printf("隧道 #%d (%s) 健康检查失败 %d/%d", slot, host, fails[slot], healthFailures)
				continue
			}

			fails[slot] = 0
			if !m.autoReconnectEnabled() {
				log.Printf("隧道 #%d (%s) 已掉线（自动重连已关闭）", slot, host)
				t.mu.Lock()
				t.Status = "failed"
				t.Err = "隧道已断开"
				t.ExitIP = ""
				t.mu.Unlock()
				t.stopTunnelOnly()
				_ = m.saveState()
				continue
			}

			log.Printf("隧道 #%d (%s) 已掉线，正在自动保活重连", slot, host)
			m.reconnect(t)
		}
	}
}

func (m *Manager) tunnelHealthy(t *Tunnel) bool {
	if !t.ovpnAlive() || !t.tun0Ready() {
		return false
	}
	hostIP := m.hostPublicIP()
	got, err := t.probeExitIP(hostIP, healthTimeout)
	if err != nil {
		return false
	}
	t.mu.Lock()
	expected := t.ExitIP
	t.mu.Unlock()
	return expected != "" && got == expected
}
