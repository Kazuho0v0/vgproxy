package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func socketPath(workDir string) string {
	return filepath.Join(workDir, "vgproxy.sock")
}

type TunnelDTO struct {
	Slot        int       `json:"slot"`
	Port        int       `json:"port"`
	ListenAddr  string    `json:"listen_addr"`
	PinNode     bool      `json:"pin_node"`
	Status      string    `json:"status"`
	ExitIP      string    `json:"exit_ip"`
	Err         string    `json:"err,omitempty"`
	Since       time.Time `json:"since"`
	ConnectedAt time.Time `json:"connected_at,omitempty"`
	Cred        SocksCred `json:"cred"`
	Node        Node      `json:"node"`
}

type StatusResp struct {
	Version        string      `json:"version"`
	HostIP         string      `json:"host_ip"`
	NodeCount      int         `json:"node_count"`
	NodesFetchedAt time.Time   `json:"nodes_fetched_at"`
	Settings       Settings    `json:"settings"`
	Tunnels        []TunnelDTO `json:"tunnels"`
}

type CountrySummary struct {
	Code  string `json:"code"`
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type NodesResp struct {
	FetchedAt time.Time        `json:"fetched_at"`
	Countries []CountrySummary `json:"countries"`
	Nodes     []Node           `json:"nodes"`
}

type TestResp struct {
	ExitIP    string `json:"exit_ip"`
	LatencyMs int64  `json:"latency_ms"`
}

type LogsResp struct {
	Content string `json:"content"`
}

type errResp struct {
	Error string `json:"error"`
}

func toTunnelDTO(t *Tunnel) TunnelDTO {
	t.mu.Lock()
	defer t.mu.Unlock()
	return TunnelDTO{
		Slot:        t.Slot,
		Port:        t.Port,
		ListenAddr:  t.ListenAddr,
		PinNode:     t.PinNode,
		Status:      t.Status,
		ExitIP:      t.ExitIP,
		Err:         t.Err,
		Since:       t.Since,
		ConnectedAt: t.ConnectedAt,
		Cred:        t.Cred,
		Node:        t.Node,
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, errResp{Error: err.Error()})
}

// StartIPCServer exposes the daemon control plane exclusively over a root-only Unix domain socket.
func StartIPCServer(m *Manager) (net.Listener, error) {
	sock := socketPath(m.workDir)
	_ = os.Remove(sock)
	ln, err := listenInMainNetns("unix", sock)
	if err != nil {
		return nil, fmt.Errorf("监听 Unix Socket %s 失败: %w", sock, err)
	}
	if err := os.Chmod(sock, 0600); err != nil {
		_ = ln.Close()
		return nil, err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeErr(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
			return
		}
		tunnels := m.Tunnels()
		dtos := make([]TunnelDTO, 0, len(tunnels))
		for _, t := range tunnels {
			dtos = append(dtos, toTunnelDTO(t))
		}
		nodes, fetched := m.Nodes(true)
		writeJSON(w, http.StatusOK, StatusResp{
			Version:        version,
			HostIP:         m.hostPublicIP(),
			NodeCount:      len(nodes),
			NodesFetchedAt: fetched,
			Settings:       m.Settings(),
			Tunnels:        dtos,
		})
	})

	mux.HandleFunc("/v1/nodes", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeErr(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
			return
		}
		q := r.URL.Query()
		if q.Get("refresh") == "1" {
			if _, err := m.RefreshNodes(); err != nil {
				writeErr(w, http.StatusBadGateway, err)
				return
			}
		} else if err := m.ensureNodesLoaded(); err != nil {
			writeErr(w, http.StatusBadGateway, err)
			return
		}

		includeDC := q.Get("all") == "1" || !m.Settings().ResidentialOnly
		allNodes, fetched := m.Nodes(includeDC)
		ccFilter := strings.ToUpper(strings.TrimSpace(q.Get("country")))

		counts := map[string]CountrySummary{}
		var filtered []Node
		for _, n := range allNodes {
			cs := counts[n.CountryCode]
			cs.Code = n.CountryCode
			cs.Name = countryLabel(n.CountryCode, n.Country)
			cs.Count++
			counts[n.CountryCode] = cs
			if ccFilter == "" || n.CountryCode == ccFilter {
				filtered = append(filtered, n)
			}
		}
		countries := make([]CountrySummary, 0, len(counts))
		for _, cs := range counts {
			countries = append(countries, cs)
		}
		// Sort countries by node count descending
		for i := 0; i < len(countries); i++ {
			for j := i + 1; j < len(countries); j++ {
				if countries[j].Count > countries[i].Count ||
					(countries[j].Count == countries[i].Count && countries[j].Code < countries[i].Code) {
					countries[i], countries[j] = countries[j], countries[i]
				}
			}
		}
		writeJSON(w, http.StatusOK, NodesResp{
			FetchedAt: fetched,
			Countries: countries,
			Nodes:     filtered,
		})
	})

	mux.HandleFunc("/v1/tunnels", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
			return
		}
		var req AddTunnelReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		t, err := m.AddTunnel(req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusCreated, toTunnelDTO(t))
	})

	mux.HandleFunc("/v1/tunnels/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/v1/tunnels/")
		parts := strings.Split(strings.Trim(rest, "/"), "/")
		if len(parts) == 0 || parts[0] == "" {
			writeErr(w, http.StatusNotFound, errors.New("not found"))
			return
		}
		slot, err := strconv.Atoi(parts[0])
		if err != nil || slot < 1 {
			writeErr(w, http.StatusBadRequest, errors.New("无效出口编号"))
			return
		}

		if len(parts) == 1 && r.Method == http.MethodDelete {
			if err := m.DeleteTunnel(slot); err != nil {
				writeErr(w, http.StatusNotFound, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
			return
		}

		if len(parts) == 2 && r.Method == http.MethodPost {
			switch parts[1] {
			case "swap":
				var body struct {
					NodeHost    string `json:"node_host"`
					CountryCode string `json:"country_code"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				t, err := m.SwapTunnel(slot, body.NodeHost, body.CountryCode)
				if err != nil {
					writeErr(w, http.StatusBadRequest, err)
					return
				}
				writeJSON(w, http.StatusOK, toTunnelDTO(t))
				return
			case "config":
				var body UpdateConfigReq
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					writeErr(w, http.StatusBadRequest, err)
					return
				}
				t, err := m.UpdateTunnelConfig(slot, body)
				if err != nil {
					writeErr(w, http.StatusBadRequest, err)
					return
				}
				writeJSON(w, http.StatusOK, toTunnelDTO(t))
				return
			case "test":
				ip, ms, err := m.TestTunnel(slot)
				if err != nil {
					writeErr(w, http.StatusBadGateway, err)
					return
				}
				writeJSON(w, http.StatusOK, TestResp{ExitIP: ip, LatencyMs: ms})
				return
			}
		}
		writeErr(w, http.StatusNotFound, errors.New("not found"))
	})

	mux.HandleFunc("/v1/settings", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, m.Settings())
		case http.MethodPost:
			var s Settings
			if err := json.NewDecoder(r.Body).Decode(&s); err != nil {
				writeErr(w, http.StatusBadRequest, err)
				return
			}
			updated, err := m.UpdateSettings(s)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err)
				return
			}
			writeJSON(w, http.StatusOK, updated)
		default:
			writeErr(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		}
	})

	mux.HandleFunc("/v1/logs/", func(w http.ResponseWriter, r *http.Request) {
		slotStr := strings.TrimPrefix(r.URL.Path, "/v1/logs/")
		slot, err := strconv.Atoi(strings.Trim(slotStr, "/"))
		if err != nil || slot < 1 {
			writeErr(w, http.StatusBadRequest, errors.New("无效出口编号"))
			return
		}
		lines, _ := strconv.Atoi(r.URL.Query().Get("lines"))
		txt, err := m.TailSlotLog(slot, lines)
		if err != nil {
			writeErr(w, http.StatusNotFound, err)
			return
		}
		writeJSON(w, http.StatusOK, LogsResp{Content: txt})
	})

	srv := &http.Server{Handler: mux}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "IPC server error: %v\n", err)
		}
	}()
	return ln, nil
}

type IPCClient struct {
	sock string
	http *http.Client
}

func NewIPCClient(workDir string) *IPCClient {
	sock := socketPath(workDir)
	return &IPCClient{
		sock: sock,
		http: &http.Client{
			Timeout: 65 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "unix", sock)
				},
			},
		},
	}
}

func (c *IPCClient) doJSON(method, path string, reqBody any, respOut any) error {
	var body io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "http://unix"+path, body)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("无法连接 vgproxy 后台服务 (%s)，请先运行 'vgproxy service start': %w", c.sock, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		var er errResp
		if json.Unmarshal(raw, &er) == nil && er.Error != "" {
			return errors.New(er.Error)
		}
		return fmt.Errorf("请求失败 (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if respOut != nil {
		return json.Unmarshal(raw, respOut)
	}
	return nil
}
