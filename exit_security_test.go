package main

import (
	"context"
	"crypto/ed25519"
	"errors"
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

func TestDialClearnetCheckedBlocksPrivateByDefault(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_, portStr, _ := net.SplitHostPort(listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	d, err := NewInternetDialer(nil, "", "", "", false, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	blocked := []string{
		"127.0.0.1", "localhost", "127.0.0.2", "10.1.2.3", "172.16.0.1",
		"192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0",
		"::1", "fc00::1", "fe80::1", "::ffff:127.0.0.1",
		"x.surface", "x.onion", "x.i2p", "foo.local", "printer.internal",
	}
	for _, host := range blocked {
		if _, err := d.DialClearnetChecked(ctx, host, port, false); !errors.Is(err, errExitBlocked) {
			t.Errorf("DialClearnetChecked(%q) error = %v, want errExitBlocked", host, err)
		}
	}
}

func TestDialClearnetCheckedAllowsPrivateWithOptIn(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_, portStr, _ := net.SplitHostPort(listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	accepted := make(chan struct{}, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			accepted <- struct{}{}
			conn.Close()
		}
	}()

	d, err := NewInternetDialer(nil, "", "", "", false, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	conn, err := d.DialClearnetChecked(ctx, "127.0.0.1", port, true)
	if err != nil {
		t.Fatalf("allowPrivate should connect: %v", err)
	}
	conn.Close()

	select {
	case <-accepted:
	case <-time.After(time.Second):
		t.Fatal("listener did not accept the opt-in connection")
	}
}

func TestDialClearnetCheckedRejectsPrivateDNS(t *testing.T) {
	calls := 0
	d := &InternetDialer{
		dialer: &net.Dialer{Timeout: time.Second},
		logger: log.New(io.Discard, "", 0),
		lookupIP: func(context.Context, string) ([]net.IPAddr, error) {
			calls++
			return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if _, err := d.DialClearnetChecked(ctx, "rebind.example", 80, false); !errors.Is(err, errExitBlocked) {
		t.Fatalf("private DNS resolution error = %v, want errExitBlocked", err)
	}
	if calls != 1 {
		t.Fatalf("resolver calls = %d, want 1", calls)
	}
}

func TestDialClearnetCheckedProxyReceivesValidatedIP(t *testing.T) {
	proxy := &recordingProxy{name: "exit"}
	d := &InternetDialer{
		proxy:  proxy,
		logger: log.New(io.Discard, "", 0),
		lookupIP: func(context.Context, string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	conn, err := d.DialClearnetChecked(ctx, "example.com", 443, false)
	if err != nil {
		t.Fatalf("public dial via proxy: %v", err)
	}
	conn.Close()

	got := proxy.snapshot()
	if len(got) != 1 || got[0] != "93.184.216.34:443" {
		t.Fatalf("proxy calls = %v, want [93.184.216.34:443]", got)
	}
}

func TestNodeClearnetEgressBlocksLoopbackButSurfaceWorks(t *testing.T) {
	dir := t.TempDir()
	logger := log.New(io.Discard, "", 0)

	hidden := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "SURFACE_HIDDEN")
	}))
	defer hidden.Close()
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "SHOULD_NOT_BE_REACHABLE")
	}))
	defer internal.Close()

	hiddenAddr := strings.TrimPrefix(hidden.URL, "http://")
	internalAddr := strings.TrimPrefix(internal.URL, "http://")
	_, hiddenPortStr, _ := net.SplitHostPort(hiddenAddr)
	hiddenPort, _ := strconv.Atoi(hiddenPortStr)
	internalHost, internalPortStr, _ := net.SplitHostPort(internalAddr)
	internalPort, _ := strconv.Atoi(internalPortStr)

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
	}
	nodeSettings.applyDefaults()
	if nodeSettings.NodeExitAllowPrivate {
		t.Fatal("NodeExitAllowPrivate must default to false")
	}

	agentDir := filepath.Join(dir, "agent")
	agentPriv, err := LoadOrCreateKey(filepath.Join(agentDir, "secret.key"))
	if err != nil {
		t.Fatal(err)
	}
	agentName := DeriveName(agentPriv.Public().(ed25519.PublicKey))
	agentSettings := &Settings{
		Role:            "agent",
		NodeAddr:        nodeTunnel,
		TLSSkipVerify:   true,
		ProxyListen:     "off",
		ControlListen:   "off",
		IdentityDir:     agentDir,
		HeartbeatSecond: 5,
		PeerDiscovery:   false,
		StatsEnabled:    false,
		HiddenServices: []HiddenService{{
			Alias:       "hidden",
			VirtualPort: hiddenPort,
			Target:      hiddenAddr,
		}},
	}

	clientAddr := freeAddr(t)
	clientSettings := &Settings{
		Role:            "client",
		NodeAddr:        nodeTunnel,
		TLSSkipVerify:   true,
		ProxyListen:     clientAddr,
		ControlListen:   "off",
		ClientKeyFile:   filepath.Join(dir, "client.key"),
		HeartbeatSecond: 5,
		PeerDiscovery:   false,
		StatsEnabled:    false,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = runNode(ctx, nodeSettings, logger) }()
	time.Sleep(200 * time.Millisecond)
	go func() { _ = runAgent(ctx, agentSettings, logger) }()
	time.Sleep(200 * time.Millisecond)
	go func() { _ = runClient(ctx, clientSettings, logger) }()

	// The published .surface service keeps working even though its target is
	// loopback: the agent connects to its own configured local target.
	assertViaProxy(t, clientAddr, agentName, hiddenPort, "SURFACE_HIDDEN")

	// The same loopback address is blocked when requested through the node's
	// clearnet exit.
	if body, err := socks5Get(clientAddr, internalHost, internalPort); err == nil {
		t.Fatalf("clearnet loopback request unexpectedly succeeded: %q", body)
	}
}
