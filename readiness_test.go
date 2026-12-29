package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestResolveReadyPortsLegacyAndNew(t *testing.T) {
	legacy := &Registration{
		Services: []ServiceDeclaration{{VirtualPort: 80}, {VirtualPort: 443}},
	}
	ports, readiness, err := resolveReadyPorts(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if readiness {
		t.Fatal("legacy registration must not be treated as readiness-capable")
	}
	if len(ports) != 2 {
		t.Fatalf("legacy registration should keep all declared ports, got %v", ports)
	}

	modern := &Registration{
		Services:   []ServiceDeclaration{{VirtualPort: 80}, {VirtualPort: 443}},
		Readiness:  serviceReadinessVersion,
		ReadyPorts: []int{80},
	}
	ports, readiness, err = resolveReadyPorts(modern)
	if err != nil {
		t.Fatal(err)
	}
	if !readiness || len(ports) != 1 || ports[0] != 80 {
		t.Fatalf("unexpected readiness result: ready=%v ports=%v", readiness, ports)
	}

	empty := &Registration{
		Services:  []ServiceDeclaration{{VirtualPort: 80}},
		Readiness: serviceReadinessVersion,
	}
	ports, readiness, err = resolveReadyPorts(empty)
	if err != nil || !readiness || len(ports) != 0 {
		t.Fatalf("new agent with everything down should report zero ready ports: ready=%v ports=%v err=%v", readiness, ports, err)
	}

	undeclared := &Registration{
		Services:   []ServiceDeclaration{{VirtualPort: 80}},
		Readiness:  serviceReadinessVersion,
		ReadyPorts: []int{8080},
	}
	if _, _, err := resolveReadyPorts(undeclared); err == nil {
		t.Fatal("undeclared ready port must be rejected")
	}
}

func TestServiceDirectoryReplaceCapAndRemove(t *testing.T) {
	d := NewServiceDirectory(3)
	if err := d.Replace("s1", "a.surface", "key-a", []int{80, 443}); err != nil {
		t.Fatal(err)
	}
	if d.Count() != 2 {
		t.Fatalf("count=%d want 2", d.Count())
	}
	if _, ok := d.Lookup("a.surface", 80); !ok {
		t.Fatal("expected a.surface:80 to resolve")
	}
	if err := d.Replace("s2", "b.surface", "key-b", []int{80}); err != nil {
		t.Fatal(err)
	}
	if svc, ok := d.Lookup("a.surface", 80); !ok || svc.SessionID != "s1" {
		t.Fatal("same name should not be resolved by another session")
	}
	if svc, ok := d.Lookup("b.surface", 80); !ok || svc.SessionID != "s2" {
		t.Fatalf("expected b.surface:80 owned by s2, got %+v ok=%v", svc, ok)
	}
	if err := d.Replace("s3", "c.surface", "key-c", []int{8080, 8443}); err == nil {
		t.Fatal("expected directory-full error")
	}
	d.Replace("s1", "a.surface", "key-a", []int{80})
	if d.Count() != 2 {
		t.Fatalf("count=%d want 2", d.Count())
	}
	// Takeover of an existing key does not grow the directory.
	if err := d.Replace("s4", "b.surface", "key-b2", []int{80}); err != nil {
		t.Fatal(err)
	}
	if svc, ok := d.Lookup("b.surface", 80); !ok || svc.SessionID != "s4" {
		t.Fatalf("expected takeover by s4, got %+v ok=%v", svc, ok)
	}
	d.RemoveSession("s4")
	if _, ok := d.Lookup("a.surface", 443); ok {
		t.Fatal("withdrawn port must stop resolving")
	}
	d.RemoveSession("s2")
	if _, ok := d.Lookup("b.surface", 80); ok {
		t.Fatal("removed session entry must stop resolving")
	}
	if d.Count() != 1 {
		t.Fatalf("count=%d want 1", d.Count())
	}
}

func TestRegistryReadinessAndPrune(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	registry := NewRegistry(db)
	services := []ServiceDeclaration{{VirtualPort: 80}, {VirtualPort: 443}}
	if err := registry.UpsertServices("abc.surface", "ed25519:aa", "sess1", services, map[int]bool{80: true}); err != nil {
		t.Fatal(err)
	}
	svc, err := registry.Lookup("abc.surface", 80)
	if err != nil || svc.Status != statusOnline {
		t.Fatalf("port 80 should be online: %+v err=%v", svc, err)
	}
	if _, err := registry.Lookup("abc.surface", 443); err != errServiceNotFound {
		t.Fatalf("offline port should not be resolvable in the catalog lookup: %v", err)
	}
	if err := registry.SetServiceReadiness("abc.surface", []int{80, 443}, map[int]bool{443: true}); err != nil {
		t.Fatal(err)
	}
	if svc, err := registry.Lookup("abc.surface", 443); err != nil || svc.Status != statusOnline {
		t.Fatalf("port 443 should be online: %+v err=%v", svc, err)
	}
	if _, err := registry.Lookup("abc.surface", 80); err != errServiceNotFound {
		t.Fatalf("port 80 should be offline: %v", err)
	}

	old := time.Now().Add(-48 * time.Hour)
	if err := db.Unscoped().Model(&Service{}).Where("1 = 1").UpdateColumns(map[string]any{
		"status": statusOffline, "last_seen": old,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if err := registry.PruneServices(time.Now().Add(-24*time.Hour), 0); err != nil {
		t.Fatal(err)
	}
	var count int64
	db.Unscoped().Model(&Service{}).Count(&count)
	if count != 0 {
		t.Fatalf("expired rows were not pruned: %d left", count)
	}

	// Hard cap: keep only the newest offline rows.
	for i := 0; i < 4; i++ {
		if err := registry.UpsertServices(fmt.Sprintf("n%d.surface", i), "ed25519:aa", fmt.Sprintf("s%d", i),
			[]ServiceDeclaration{{VirtualPort: 80}}, map[int]bool{80: true}); err != nil {
			t.Fatal(err)
		}
	}
	db.Unscoped().Model(&Service{}).Where("1 = 1").UpdateColumns(map[string]any{"status": statusOffline})
	if err := registry.PruneServices(time.Now().Add(-time.Hour), 2); err != nil {
		t.Fatal(err)
	}
	db.Unscoped().Model(&Service{}).Count(&count)
	if count != 2 {
		t.Fatalf("hard cap left %d rows, want 2", count)
	}
}

func TestOldNodeRejectsServiceUpdateWithStatus5(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, "node.crt")
	keyFile := filepath.Join(dir, "node.key")
	if err := ensureTLSCert(certFile, keyFile); err != nil {
		t.Fatal(err)
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		ctype, _, err := readPeerHandshake(conn, 5*time.Second)
		if err != nil || ctype != connServiceUpdate {
			return
		}
		writeStatus(conn, 5)
	}()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &Settings{TLSSkipVerify: true}
	err = sendServiceUpdate(s, priv, DeriveName(priv.Public().(ed25519.PublicKey)), []int{80}, 1, ln.Addr().String())
	if !handshakeStatus(err, 5) {
		t.Fatalf("expected status 5 from old node, got %v", err)
	}
}

func TestAgentReadinessWithdrawsAndRestoresService(t *testing.T) {
	dir := t.TempDir()
	logger := log.New(io.Discard, "", 0)

	targetAddr := freeAddr(t)
	target, err := net.Listen("tcp", targetAddr)
	if err != nil {
		t.Fatal(err)
	}
	serveTarget := func(ln net.Listener) *http.Server {
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, "SURFACE_READY")
		})}
		go srv.Serve(ln)
		return srv
	}
	targetSrv := serveTarget(target)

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

	agentDir := filepath.Join(dir, "agent")
	agentPriv, err := LoadOrCreateKey(filepath.Join(agentDir, "secret.key"))
	if err != nil {
		t.Fatal(err)
	}
	agentName := DeriveName(agentPriv.Public().(ed25519.PublicKey))
	agentSettings := &Settings{
		Role:          "agent",
		NodeAddr:      nodeTunnel,
		TLSSkipVerify: true,
		IdentityDir:   agentDir,
		PeerDiscovery: false,
		StatsEnabled:  false,
		HiddenServices: []HiddenService{{
			Alias:       "hidden",
			VirtualPort: 80,
			Target:      targetAddr,
			HealthCheck: &HealthCheckConfig{
				IntervalSeconds: 1,
				TimeoutSeconds:  1,
				Failures:        1,
				Successes:       1,
			},
		}},
	}

	clientAddr := freeAddr(t)
	clientSettings := &Settings{
		Role:          "client",
		NodeAddr:      nodeTunnel,
		TLSSkipVerify: true,
		ProxyListen:   clientAddr,
		ClientKeyFile: filepath.Join(dir, "client.key"),
		PeerDiscovery: false,
		StatsEnabled:  false,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = runNode(ctx, nodeSettings, logger) }()
	time.Sleep(200 * time.Millisecond)
	go func() { _ = runAgent(ctx, agentSettings, logger) }()
	time.Sleep(200 * time.Millisecond)
	go func() { _ = runClient(ctx, clientSettings, logger) }()

	assertViaProxy(t, clientAddr, agentName, 80, "SURFACE_READY")

	targetSrv.Close()
	waitProxyFailure(t, clientAddr, agentName, 80, 8*time.Second)

	var restored net.Listener
	deadline := time.Now().Add(5 * time.Second)
	for {
		restored, err = net.Listen("tcp", targetAddr)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("could not rebind target %s: %v", targetAddr, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	restoredSrv := serveTarget(restored)
	defer restoredSrv.Close()
	assertViaProxy(t, clientAddr, agentName, 80, "SURFACE_READY")
}

func TestCombinedModeReadiness(t *testing.T) {
	dir := t.TempDir()
	logger := log.New(io.Discard, "", 0)

	targetAddr := freeAddr(t)
	target, err := net.Listen("tcp", targetAddr)
	if err != nil {
		t.Fatal(err)
	}
	serve := func(ln net.Listener) *http.Server {
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, "SURFACE_COMBINED")
		})}
		go srv.Serve(ln)
		return srv
	}
	targetSrv := serve(target)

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

	agentDir := filepath.Join(dir, "agent")
	agentPriv, err := LoadOrCreateKey(filepath.Join(agentDir, "secret.key"))
	if err != nil {
		t.Fatal(err)
	}
	agentName := DeriveName(agentPriv.Public().(ed25519.PublicKey))
	proxyAddr := freeAddr(t)
	combined := &Settings{
		Role:            "combined",
		NodeAddr:        nodeTunnel,
		TLSSkipVerify:   true,
		ProxyListen:     proxyAddr,
		ControlListen:   "off",
		IdentityDir:     agentDir,
		ClientKeyFile:   filepath.Join(dir, "client.key"),
		HeartbeatSecond: 5,
		PeerDiscovery:   false,
		StatsEnabled:    false,
		HiddenServices: []HiddenService{{
			Alias:       "hidden",
			VirtualPort: 80,
			Target:      targetAddr,
			HealthCheck: &HealthCheckConfig{
				IntervalSeconds: 1,
				TimeoutSeconds:  1,
				Failures:        1,
				Successes:       1,
			},
		}},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = runNode(ctx, nodeSettings, logger) }()
	time.Sleep(200 * time.Millisecond)
	go func() { _ = runCombined(ctx, combined, logger) }()

	assertViaProxy(t, proxyAddr, agentName, 80, "SURFACE_COMBINED")

	targetSrv.Close()
	waitProxyFailure(t, proxyAddr, agentName, 80, 8*time.Second)

	restored, err := net.Listen("tcp", targetAddr)
	if err != nil {
		t.Fatalf("could not rebind target %s: %v", targetAddr, err)
	}
	restoredSrv := serve(restored)
	defer restoredSrv.Close()
	assertViaProxy(t, proxyAddr, agentName, 80, "SURFACE_COMBINED")
}

func waitProxyFailure(t *testing.T, proxyAddr, host string, port int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var lastBody string
	for time.Now().Before(deadline) {
		body, err := socks5Get(proxyAddr, host, port)
		if err != nil {
			return
		}
		lastBody = body
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("service %s:%d still resolved after backend went down (body=%q)", host, port, strings.TrimSpace(lastBody))
}
