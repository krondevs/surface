package main

import (
	"crypto/ed25519"
	"net"
	"testing"
	"time"
)

func TestConnLimiterGlobalAndPerIP(t *testing.T) {
	limiter := newConnLimiter(2, 1)
	if !limiter.Acquire("a") {
		t.Fatal("first connection should be accepted")
	}
	if limiter.Acquire("a") {
		t.Fatal("second connection from the same IP should be rejected")
	}
	if !limiter.Acquire("b") {
		t.Fatal("connection from another IP should be accepted")
	}
	if limiter.Acquire("c") {
		t.Fatal("global limit should reject the third concurrent connection")
	}
	limiter.Release("a")
	if !limiter.Acquire("c") {
		t.Fatal("released global slot should be reusable")
	}
	limiter.Release("b")
	limiter.Release("c")
}

func TestSessionStreamLimit(t *testing.T) {
	session := &Session{}
	session.initStreams(2)
	if !session.tryAcquireStream() || !session.tryAcquireStream() {
		t.Fatal("first two streams should be accepted")
	}
	if session.tryAcquireStream() {
		t.Fatal("third stream should be rejected")
	}
	session.releaseStream()
	if !session.tryAcquireStream() {
		t.Fatal("released stream slot should be reusable")
	}
	session.releaseStream()
	session.releaseStream()
}

func TestValidateAgentServices(t *testing.T) {
	if err := validateAgentServices(nil, 4); err == nil {
		t.Fatal("empty service list should be rejected")
	}
	if err := validateAgentServices([]ServiceDeclaration{{VirtualPort: 80}}, 4); err != nil {
		t.Fatalf("valid service rejected: %v", err)
	}
	if err := validateAgentServices([]ServiceDeclaration{
		{VirtualPort: 80}, {VirtualPort: 80},
	}, 4); err == nil {
		t.Fatal("duplicate virtual port should be rejected")
	}
	if err := validateAgentServices([]ServiceDeclaration{{VirtualPort: 0}}, 4); err == nil {
		t.Fatal("invalid virtual port should be rejected")
	}
	if err := validateAgentServices([]ServiceDeclaration{
		{VirtualPort: 80}, {VirtualPort: 81}, {VirtualPort: 82},
	}, 2); err == nil {
		t.Fatal("service count above the limit should be rejected")
	}
}

func TestIdleTimeoutConn(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()

	idle := newIdleTimeoutConn(left, 50*time.Millisecond)
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 1)
		_, err := idle.Read(buf)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("idle read should time out")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("idle read did not time out")
	}
}

func TestPeerCallbackSemaphore(t *testing.T) {
	manager := &PeerManager{callbackSem: make(chan struct{}, 1)}
	if !manager.tryAcquireCallback() {
		t.Fatal("first callback should be accepted")
	}
	if manager.tryAcquireCallback() {
		t.Fatal("second callback should be rejected")
	}
	if manager.callbackDrops.Load() != 1 {
		t.Fatalf("callback drops = %d, want 1", manager.callbackDrops.Load())
	}
	manager.releaseCallback()
	if !manager.tryAcquireCallback() {
		t.Fatal("released callback slot should be reusable")
	}
	manager.releaseCallback()
}

func TestRequestHeaderTimeout(t *testing.T) {
	node := &Node{settings: &Settings{RequestHeaderTimeoutSeconds: 1}}
	client, server := net.Pipe()
	defer client.Close()
	done := make(chan struct{})
	go func() {
		node.handleRequestStream(nil, server)
		close(done)
	}()
	select {
	case <-done:
		if node.counters.headerTimeouts.Load() == 0 {
			t.Fatal("header timeout counter was not incremented")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("request header timeout did not fire")
	}
}

func TestAgentHandshakeTimeouts(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	name := DeriveName(pub)
	settings := &Settings{
		VirtualPortTimeoutSeconds:  1,
		E2EHandshakeTimeoutSeconds: 1,
	}

	t.Run("virtual port", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		done := make(chan struct{})
		go func() {
			agentServeStream(server, map[int]string{}, priv, name, NewTrafficMeter(), settings)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("virtual port timeout did not fire")
		}
	})

	t.Run("e2e handshake", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		done := make(chan struct{})
		go func() {
			agentServeStream(server, map[int]string{80: "127.0.0.1:1"}, priv, name, NewTrafficMeter(), settings)
			close(done)
		}()
		if err := writeVirtualPort(client, 80); err != nil {
			t.Fatal(err)
		}
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("e2e handshake timeout did not fire")
		}
	})
}

func TestDoSLimitDefaults(t *testing.T) {
	s := defaultSettings()
	if s.MaxConnections != defaultMaxConnections {
		t.Fatalf("max connections = %d", s.MaxConnections)
	}
	if s.MaxStreamsPerSession != defaultMaxStreamsPerSession {
		t.Fatalf("max streams per session = %d", s.MaxStreamsPerSession)
	}
	empty := &Settings{}
	empty.applyDefaults()
	if empty.MaxConnections != defaultMaxConnections {
		t.Fatalf("applied max connections = %d", empty.MaxConnections)
	}
	if empty.requestHeaderTimeout() != time.Duration(defaultRequestHeaderTimeoutSeconds)*time.Second {
		t.Fatalf("request header timeout = %s", empty.requestHeaderTimeout())
	}
}
