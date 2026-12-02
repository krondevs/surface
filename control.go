package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ControlStatus is the JSON payload consumed by the browser home page.
type ControlStatus struct {
	Role              string          `json:"role"`
	StatsID           string          `json:"stats_id,omitempty"`
	StatsName         string          `json:"stats_name,omitempty"`
	StatsURL          string          `json:"stats_url,omitempty"`
	ServeExit         bool            `json:"serve_exit"`
	ExitActiveStreams int64           `json:"exit_active_streams"`
	ExitStreams       uint64          `json:"exit_streams"`
	Traffic           TrafficCounters `json:"traffic"`
	UptimeSeconds     uint64          `json:"uptime_seconds"`
	NodesConnected    int             `json:"nodes_connected"`
	ExitNodes         int             `json:"exit_nodes"`
	LastStatsReport   string          `json:"last_stats_report,omitempty"`
	StatsOK           bool            `json:"stats_ok"`
}

type ControlServer struct {
	settings *Settings
	logger   *log.Logger
	token    string
	started  time.Time
	status   func() ControlStatus
	setExit  func(bool) error
}

func NewControlServer(s *Settings, logger *log.Logger) (*ControlServer, error) {
	if s == nil || strings.EqualFold(strings.TrimSpace(s.ControlListen), "off") || strings.TrimSpace(s.ControlListen) == "" {
		return nil, nil
	}
	path := s.ControlTokenFile
	if path == "" {
		path = "keys/control.token"
	}
	token, err := loadOrCreateControlToken(path)
	if err != nil {
		return nil, err
	}
	return &ControlServer{
		settings: s,
		logger:   logger,
		token:    token,
		started:  time.Now(),
	}, nil
}

func (c *ControlServer) SetStatusProvider(fn func() ControlStatus) {
	if c != nil {
		c.status = fn
	}
}

func (c *ControlServer) SetExitHandler(fn func(bool) error) {
	if c != nil {
		c.setExit = fn
	}
}

func loadOrCreateControlToken(path string) (string, error) {
	if raw, err := os.ReadFile(path); err == nil {
		token := strings.TrimSpace(string(raw))
		if len(token) >= 32 {
			return token, nil
		}
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	token := hex.EncodeToString(buf)
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", err
		}
	}
	if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
		return "", err
	}
	return token, nil
}

func (c *ControlServer) Run(ctx context.Context) error {
	if c == nil {
		return nil
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/status", c.auth(c.handleStatus))
	mux.HandleFunc("/exit", c.auth(c.handleExit))
	mux.HandleFunc("/healthz", c.auth(c.handleHealth))

	server := &http.Server{
		Addr:              c.settings.ControlListen,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()
	if c.logger != nil {
		c.logger.Printf("control API on %s", c.settings.ControlListen)
	}
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func (c *ControlServer) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("Authorization")
		token := strings.TrimPrefix(header, "Bearer ")
		if token == header || subtle.ConstantTimeCompare([]byte(token), []byte(c.token)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func (c *ControlServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	status := ControlStatus{UptimeSeconds: uint64(time.Since(c.started).Seconds())}
	if c.status != nil {
		status = c.status()
		if status.UptimeSeconds == 0 {
			status.UptimeSeconds = uint64(time.Since(c.started).Seconds())
		}
	}
	writeJSON(w, http.StatusOK, status)
}

func (c *ControlServer) handleExit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if c.setExit == nil {
		http.Error(w, "exit control unavailable", http.StatusServiceUnavailable)
		return
	}
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	if req.Enabled == nil {
		http.Error(w, "missing enabled", http.StatusBadRequest)
		return
	}
	if err := c.setExit(*req.Enabled); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	status := ControlStatus{UptimeSeconds: uint64(time.Since(c.started).Seconds())}
	if c.status != nil {
		status = c.status()
		if status.UptimeSeconds == 0 {
			status.UptimeSeconds = uint64(time.Since(c.started).Seconds())
		}
	}
	writeJSON(w, http.StatusOK, status)
}

func (c *ControlServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func writeJSON(w http.ResponseWriter, code int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(value)
}

func statsProfileURL(role, id string) string {
	if id == "" {
		return ""
	}
	role = strings.ToLower(strings.TrimSpace(role))
	if role == "" {
		role = "node"
	}
	return "https://surfaceproject.org/nodes?role=" + url.QueryEscape(role) + "#node=" + url.QueryEscape(id)
}

// patchSettingsFile atomically updates one key without dropping unknown fields.
func patchSettingsFile(path, key string, value any) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("settings path is not configured")
	}
	doc := map[string]any{}
	if raw, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(raw, &doc); err != nil {
			return fmt.Errorf("settings parse: %w", err)
		}
	}
	doc[key] = value
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	out = append(out, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, out, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		// Windows cannot replace an existing file with Rename.
		_ = os.Remove(path)
		if err2 := os.Rename(tmp, path); err2 != nil {
			return err
		}
	}
	return nil
}
