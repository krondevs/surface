package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestClientExitWire(t *testing.T) {
	var capsBuf bytes.Buffer
	caps := ClientExitCaps{V: 1, ServeExit: true, MaxStreams: 8, AllowPrivate: true}
	if err := writeClientExitCaps(&capsBuf, caps); err != nil {
		t.Fatal(err)
	}
	got, err := readClientExitCaps(&capsBuf)
	if err != nil {
		t.Fatal(err)
	}
	if !got.ServeExit || got.MaxStreams != 8 || !got.AllowPrivate {
		t.Fatalf("caps round-trip = %+v", got)
	}

	var reqBuf bytes.Buffer
	if err := writeExitRequest(&reqBuf, "Example.COM.", 443); err != nil {
		t.Fatal(err)
	}
	host, port, err := readExitRequest(&reqBuf)
	if err != nil {
		t.Fatal(err)
	}
	if host != "example.com" || port != 443 {
		t.Fatalf("request round-trip = %s:%d", host, port)
	}

	var statusBuf bytes.Buffer
	if err := writeExitStatus(&statusBuf, exitStatusOK); err != nil {
		t.Fatal(err)
	}
	status, err := readExitStatus(&statusBuf)
	if err != nil || status != exitStatusOK {
		t.Fatalf("status round-trip = %d, %v", status, err)
	}
}

func TestClientExitBlockedIPs(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254",
		"100.64.0.1", "0.0.0.0", "224.0.0.1", "::1", "fc00::1", "fe80::1",
	}
	for _, raw := range blocked {
		if !isBlockedExitIP(net.ParseIP(raw)) {
			t.Errorf("%s should be blocked", raw)
		}
	}
	for _, raw := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if isBlockedExitIP(net.ParseIP(raw)) {
			t.Errorf("%s should be allowed", raw)
		}
	}
}

func TestClientExitLocalHostnames(t *testing.T) {
	for _, host := range []string{"localhost", "foo.surface", "bar.onion", "router.local", "printer.internal"} {
		if !isLocalExitHostname(host) {
			t.Errorf("%s should be local/blocked", host)
		}
	}
	if isLocalExitHostname("example.com") {
		t.Fatal("example.com should be allowed")
	}
}

func TestDialExitCheckedRejectsPrivate(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_, portStr, _ := net.SplitHostPort(listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	dialer, err := NewInternetDialer(nil, "", "", "", false, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := dialExitChecked(ctx, dialer, "127.0.0.1", port, false, false); err == nil {
		t.Fatal("private destination should be blocked")
	}

	go func() {
		conn, err := listener.Accept()
		if err == nil {
			conn.Close()
		}
	}()
	conn, err := dialExitChecked(ctx, dialer, "127.0.0.1", port, true, false)
	if err != nil {
		t.Fatalf("allow_private should connect: %v", err)
	}
	conn.Close()
}

func TestControlServerHTTP(t *testing.T) {
	dir := t.TempDir()
	settingsPath := filepath.Join(dir, "settings.json")
	if err := os.WriteFile(settingsPath, []byte(`{"serve_exit":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	settings := &Settings{
		Role:             "client",
		ControlListen:    freeAddr(t),
		ControlTokenFile: filepath.Join(dir, "control.token"),
		ConfigPath:       settingsPath,
		ServeExit:        true,
	}
	enabled := true
	control, err := NewControlServer(settings, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	if control == nil {
		t.Fatal("control server was not created")
	}
	control.SetStatusProvider(func() ControlStatus {
		return ControlStatus{Role: "client", ServeExit: enabled, UptimeSeconds: 5}
	})
	control.SetExitHandler(func(v bool) error {
		if err := patchSettingsFile(settings.ConfigPath, "serve_exit", v); err != nil {
			return err
		}
		enabled = v
		return nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = control.Run(ctx) }()

	tokenBytes, err := os.ReadFile(settings.ControlTokenFile)
	if err != nil {
		t.Fatal(err)
	}
	token := strings.TrimSpace(string(tokenBytes))
	base := "http://" + settings.ControlListen

	deadline := time.Now().Add(2 * time.Second)
	for {
		req, _ := http.NewRequest(http.MethodGet, base+"/status", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := http.DefaultClient.Do(req)
		if err == nil {
			res.Body.Close()
			if res.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("control server did not start: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}

	req, _ := http.NewRequest(http.MethodPost, base+"/exit", strings.NewReader(`{"enabled":false}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK || enabled {
		t.Fatalf("toggle failed status=%d enabled=%t", res.StatusCode, enabled)
	}

	req, _ = http.NewRequest(http.MethodGet, base+"/status", nil)
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d", res.StatusCode)
	}
}

func TestControlExitToggle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(path, []byte(`{"role":"client","serve_exit":true,"custom":"keep"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := patchSettingsFile(path, "serve_exit", false); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["serve_exit"] != false || doc["custom"] != "keep" {
		t.Fatalf("patched settings = %+v", doc)
	}

	enabled := true
	control := &ControlServer{
		settings: &Settings{},
		token:    "test-token",
		started:  time.Now(),
		setExit:  func(v bool) error { enabled = v; return nil },
		status:   func() ControlStatus { return ControlStatus{ServeExit: enabled} },
	}
	body := bytes.NewBufferString(`{"enabled":false}`)
	req := httptest.NewRequest(http.MethodPost, "/exit", body)
	req.Header.Set("Authorization", "Bearer test-token")
	rec := httptest.NewRecorder()
	control.auth(control.handleExit)(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	if enabled {
		t.Fatal("setExit was not called")
	}

	req = httptest.NewRequest(http.MethodGet, "/status", nil)
	rec = httptest.NewRecorder()
	control.auth(control.handleStatus)(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d", rec.Code)
	}
}
