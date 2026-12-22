package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestClientExitRelay(t *testing.T) {
	dir := t.TempDir()
	logger := log.New(io.Discard, "", 0)

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "CLIENT_EXIT_OK")
	}))
	defer target.Close()
	targetAddr := strings.TrimPrefix(target.URL, "http://")
	host, portStr, _ := net.SplitHostPort(targetAddr)
	port, _ := strconv.Atoi(portStr)

	nodeTunnel := freeAddr(t)
	nodeSettings := &Settings{
		Role:                    "node",
		DBName:                  filepath.Join(dir, "node.db"),
		TunnelListen:            nodeTunnel,
		ProxyListen:             "off",
		TLSCertFile:             filepath.Join(dir, "node.crt"),
		TLSKeyFile:              filepath.Join(dir, "node.key"),
		DNServers:               []string{"1.1.1.1:53"},
		HeartbeatSecond:         5,
		HeartbeatTimeoutSeconds: 15,
		PeerDiscovery:           false,
		StatsEnabled:            false,
		ExitPolicy:              "prefer_clients",
		ClientExitAllowPrivate:  true,
		ExitProxy:               "socks5://127.0.0.1:1",
		ExitProxyFallbackDirect: false,
	}
	nodeSettings.applyDefaults()

	exitProxy := freeAddr(t)
	exitSettings := &Settings{
		Role:                  "client",
		NodeAddr:              nodeTunnel,
		TLSSkipVerify:         true,
		ProxyListen:           exitProxy,
		ClientKeyFile:         filepath.Join(dir, "exit.key"),
		HeartbeatSecond:       5,
		PeerDiscovery:         false,
		StatsEnabled:          false,
		ControlListen:         "off",
		ServeExit:             true,
		ServeExitAllowPrivate: true,
	}
	exitSettings.applyDefaults()

	requesterProxy := freeAddr(t)
	requesterSettings := &Settings{
		Role:            "client",
		NodeAddr:        nodeTunnel,
		TLSSkipVerify:   true,
		ProxyListen:     requesterProxy,
		ClientKeyFile:   filepath.Join(dir, "requester.key"),
		HeartbeatSecond: 5,
		PeerDiscovery:   false,
		StatsEnabled:    false,
		ControlListen:   "off",
	}
	requesterSettings.applyDefaults()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = runNode(ctx, nodeSettings, logger) }()
	time.Sleep(200 * time.Millisecond)
	go func() { _ = runClient(ctx, exitSettings, logger) }()
	time.Sleep(400 * time.Millisecond)
	go func() { _ = runClient(ctx, requesterSettings, logger) }()

	assertViaProxy(t, requesterProxy, host, port, "CLIENT_EXIT_OK")
}

func TestClientExitFallsBackToNode(t *testing.T) {
	dir := t.TempDir()
	logger := log.New(io.Discard, "", 0)

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "NODE_EXIT_OK")
	}))
	defer target.Close()
	targetAddr := strings.TrimPrefix(target.URL, "http://")
	host, portStr, _ := net.SplitHostPort(targetAddr)
	port, _ := strconv.Atoi(portStr)

	nodeTunnel := freeAddr(t)
	nodeSettings := &Settings{
		Role:                    "node",
		DBName:                  filepath.Join(dir, "node.db"),
		TunnelListen:            nodeTunnel,
		ProxyListen:             "off",
		TLSCertFile:             filepath.Join(dir, "node.crt"),
		TLSKeyFile:              filepath.Join(dir, "node.key"),
		DNServers:               []string{"1.1.1.1:53"},
		HeartbeatSecond:         5,
		HeartbeatTimeoutSeconds: 15,
		PeerDiscovery:           false,
		StatsEnabled:            false,
		ExitPolicy:              "prefer_clients",
		// Test fixture: httptest servers bind to 127.0.0.1.
		NodeExitAllowPrivate: true,
	}
	nodeSettings.applyDefaults()

	requesterProxy := freeAddr(t)
	requesterSettings := &Settings{
		Role:            "client",
		NodeAddr:        nodeTunnel,
		TLSSkipVerify:   true,
		ProxyListen:     requesterProxy,
		ClientKeyFile:   filepath.Join(dir, "requester.key"),
		HeartbeatSecond: 5,
		PeerDiscovery:   false,
		StatsEnabled:    false,
		ControlListen:   "off",
	}
	requesterSettings.applyDefaults()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = runNode(ctx, nodeSettings, logger) }()
	time.Sleep(200 * time.Millisecond)
	go func() { _ = runClient(ctx, requesterSettings, logger) }()

	assertViaProxy(t, requesterProxy, host, port, "NODE_EXIT_OK")
}
