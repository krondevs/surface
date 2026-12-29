package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"
	"gorm.io/gorm"
)

type Node struct {
	settings    *Settings
	db          *gorm.DB
	registry    *Registry
	directory   *ServiceDirectory
	sessions    *SessionManager
	internet    *InternetDialer
	clientExits *ClientExitPool
	peers       *PeerManager
	identity    ed25519.PrivateKey
	publicKey   string
	stats       *TrafficMeter
	logger      *log.Logger

	limitsOnce    sync.Once
	conns         *connLimiter
	regLimits     *tokenLimiter
	streamSem     chan struct{}
	agentSessions atomic.Int64
	counters      nodeCounters
}

func (n *Node) initLimits() {
	if n == nil {
		return
	}
	n.limitsOnce.Do(func() {
		n.conns = newConnLimiter(n.settings.maxConnections(), n.settings.maxConnectionsPerIP())
		n.regLimits = newTokenLimiter(4, 64)
		n.streamSem = make(chan struct{}, n.settings.maxStreamsGlobal())
	})
}

func (n *Node) tryAcquireGlobalStream() bool {
	if n == nil {
		return false
	}
	n.initLimits()
	return tryAcquireSem(n.streamSem)
}

func (n *Node) releaseGlobalStream() {
	if n == nil {
		return
	}
	releaseSem(n.streamSem)
}

func (n *Node) tryAcquireAgentSession() bool {
	if n == nil {
		return false
	}
	max := int64(n.settings.maxAgentSessions())
	for {
		current := n.agentSessions.Load()
		if current >= max {
			return false
		}
		if n.agentSessions.CompareAndSwap(current, current+1) {
			return true
		}
	}
}

func (n *Node) releaseAgentSession() {
	if n != nil {
		n.agentSessions.Add(-1)
	}
}

func runNode(ctx context.Context, s *Settings, logger *log.Logger) error {
	db, err := OpenDB(s.DBName)
	if err != nil {
		return err
	}
	internet, err := NewInternetDialer(s.DNServers, s.ExitProxy, s.OnionProxy, s.I2PProxy, s.ExitProxyFallbackDirect, logger)
	if err != nil {
		return err
	}
	nodeKeyFile := s.NodeKeyFile
	if nodeKeyFile == "" {
		nodeKeyFile = "keys/node.key"
	}
	nodeKey, err := LoadOrCreateKey(nodeKeyFile)
	if err != nil {
		return err
	}
	publicKey := PublicKeyString(nodeKey.Public().(ed25519.PublicKey))
	node := &Node{
		settings:  s,
		db:        db,
		registry:  NewRegistry(db),
		directory: NewServiceDirectory(s.maxOnlineServices()),
		sessions:  NewSessionManager(),
		internet:  internet,
		identity:  nodeKey,
		publicKey: publicKey,
		stats:     NewTrafficMeter(),
		logger:    logger,
	}
	if err := node.registry.MarkAllServicesOffline(); err != nil {
		logger.Printf("registry: could not reset stale online rows: %v", err)
	}
	node.peers = NewPeerManager(s, node.registry, nodeKey, logger)
	node.clientExits = NewClientExitPool(s, node.sessions, logger)
	logger.Printf("node public key: %s", publicKey)
	go node.peers.Run(ctx)
	statsDone := make(chan struct{})
	go func() {
		defer close(statsDone)
		NewStatsReporter(node, s, logger, nodeKey).Run(ctx)
	}()
	clearnetExit := internet.ExitDescription()
	onionExit := internet.OnionDescription()
	i2pExit := internet.I2PDescription()
	logger.Printf("internet exit: %s; onion exit: %s; i2p exit: %s", clearnetExit, onionExit, i2pExit)
	if onionExit == "disabled" {
		logger.Printf("onion destinations disabled: set onion_proxy to a Tor SOCKS5 (e.g. socks5://127.0.0.1:9050)")
	}
	if i2pExit == "disabled" {
		logger.Printf("i2p destinations disabled: set i2p_proxy to an I2P HTTP proxy (e.g. http://127.0.0.1:4444) or SOCKS5 (e.g. socks5://127.0.0.1:4447)")
	}
	if clearnetExit != "direct" && (clearnetExit == onionExit || clearnetExit == i2pExit) {
		logger.Printf("warning: exit_proxy and onion_proxy/i2p_proxy are the same; clearnet traffic also uses that network")
	}
	if err := ensureTLSCert(s.TLSCertFile, s.TLSKeyFile); err != nil {
		return err
	}
	if err := node.startTunnelListener(ctx); err != nil {
		return err
	}
	go node.runSweeper(ctx)

	if s.ProxyListen != "" && s.ProxyListen != "off" {
		proxy := NewProxyServer(s.ProxyListen, node, logger, node.stats)
		go func() {
			if err := proxy.Start(ctx); err != nil {
				logger.Printf("proxy stopped: %v", err)
			}
		}()
	}
	if s.HealthListen != "" {
		go startHealthServer(s.HealthListen, node, logger)
	}

	<-ctx.Done()
	select {
	case <-statsDone:
	case <-time.After(6 * time.Second):
		logger.Printf("stats: shutdown flush timed out")
	}
	node.sessions.CloseAll()
	if sqlDB, err := db.DB(); err == nil {
		sqlDB.Close()
	}
	logger.Printf("node shutdown complete")
	return nil
}

func (n *Node) startTunnelListener(ctx context.Context) error {
	n.initLimits()
	cert, err := tls.LoadX509KeyPair(n.settings.TLSCertFile, n.settings.TLSKeyFile)
	if err != nil {
		return err
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}
	listener, err := tls.Listen("tcp", n.settings.TunnelListen, cfg)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		listener.Close()
	}()
	n.logger.Printf("tunnel listener on %s", n.settings.TunnelListen)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			ip := ipString(remoteIP(conn))
			if !n.conns.Acquire(ip) {
				n.counters.rejectedConnections.Add(1)
				conn.Close()
				continue
			}
			go func() {
				defer n.conns.Release(ip)
				n.handleTunnelConn(conn)
			}()
		}
	}()
	return nil
}

func (n *Node) handleTunnelConn(conn net.Conn) {
	defer conn.Close()
	ctype, pub, err := readPeerHandshake(conn, n.settings.handshakeTimeout())
	if err != nil {
		return
	}
	publicKey := PublicKeyString(pub)

	switch ctype {
	case connRegister:
		if !n.agentAllowed(publicKey) {
			writeStatus(conn, 2)
			return
		}
		if !n.allowRegistration(ipString(remoteIP(conn))) {
			n.counters.rejectedAgents.Add(1)
			writeStatus(conn, 2)
			return
		}
		if err := writeStatus(conn, 0); err != nil {
			return
		}
		reg, err := readRegistration(conn, n.settings.handshakeTimeout())
		if err != nil {
			return
		}
		name := NormalizeHost(reg.Name)
		if name != DeriveName(pub) {
			return
		}
		if err := validateAgentServices(reg.Services, n.settings.maxServicesPerAgent()); err != nil {
			n.counters.rejectedAgents.Add(1)
			return
		}
		readyPorts, readiness, err := resolveReadyPorts(reg)
		if err != nil {
			n.counters.rejectedAgents.Add(1)
			return
		}
		if !n.tryAcquireAgentSession() {
			n.counters.rejectedAgents.Add(1)
			return
		}
		defer n.releaseAgentSession()
		mux, err := yamux.Client(conn, yamuxConfig())
		if err != nil {
			return
		}
		sessionID := randomID()
		session := &Session{
			ID:        sessionID,
			PublicKey: publicKey,
			Name:      name,
			Role:      "agent",
			E2E:       reg.E2E,
			Conn:      conn,
			Mux:       mux,
			CreatedAt: time.Now(),
			readiness: readiness,
		}
		session.declaredPorts = declaredPortSet(reg.Services)
		session.initStreams(n.settings.maxStreamsPerSession())
		n.sessions.Add(session)
		if n.directory != nil {
			if err := n.directory.Replace(sessionID, name, publicKey, readyPorts); err != nil {
				n.sessions.Remove(sessionID)
				n.counters.rejectedAgents.Add(1)
				n.logger.Printf("agent rejected name=%s: %v", name, err)
				return
			}
		}
		readyMap := portSet(readyPorts)
		if err := n.registry.UpsertServices(name, publicKey, sessionID, reg.Services, readyMap); err != nil {
			n.logger.Printf("registry: upsert %s failed: %v", name, err)
		}
		if readiness {
			n.logger.Printf("agent registered name=%s services=%d ready=%d readiness=1", name, len(reg.Services), len(readyPorts))
		} else {
			n.logger.Printf("agent registered name=%s services=%d (legacy)", name, len(reg.Services))
		}
		<-mux.CloseChan()
		if n.directory != nil {
			n.directory.RemoveSession(sessionID)
		}
		n.registry.MarkSessionOffline(sessionID)
		n.sessions.Remove(sessionID)
		n.logger.Printf("agent disconnected name=%s", name)

	case connServiceUpdate:
		if !n.agentAllowed(publicKey) {
			writeStatus(conn, 2)
			return
		}
		if err := writeStatus(conn, 0); err != nil {
			return
		}
		upd, err := readServiceUpdate(conn, n.settings.handshakeTimeout())
		if err != nil {
			return
		}
		if NormalizeHost(upd.Name) != DeriveName(pub) {
			return
		}
		n.applyServiceUpdate(publicKey, upd)

	case connRequest:
		if !n.clientAllowed(publicKey) {
			writeStatus(conn, 2)
			return
		}
		if err := writeStatus(conn, 0); err != nil {
			return
		}
		n.serveClientSession(conn, publicKey, nil)

	case connClientExit:
		if !n.clientAllowed(publicKey) {
			writeStatus(conn, 2)
			return
		}
		if err := writeStatus(conn, 0); err != nil {
			return
		}
		conn.SetReadDeadline(time.Now().Add(n.settings.handshakeTimeout()))
		caps, err := readClientExitCaps(conn)
		conn.SetReadDeadline(time.Time{})
		if err != nil {
			return
		}
		n.serveClientSession(conn, publicKey, caps)

	case connAgentExit:
		if !n.agentAllowed(publicKey) {
			writeStatus(conn, 2)
			return
		}
		if err := writeStatus(conn, 0); err != nil {
			return
		}
		conn.SetReadDeadline(time.Now().Add(n.settings.handshakeTimeout()))
		caps, err := readClientExitCaps(conn)
		conn.SetReadDeadline(time.Time{})
		if err != nil {
			return
		}
		if !n.tryAcquireAgentSession() {
			n.counters.rejectedAgents.Add(1)
			return
		}
		defer n.releaseAgentSession()
		mux, err := yamux.Server(conn, yamuxConfig())
		if err != nil {
			return
		}
		sessionID := randomID()
		session := &Session{
			ID:        sessionID,
			PublicKey: publicKey,
			Role:      "agent",
			Conn:      conn,
			Mux:       mux,
			CreatedAt: time.Now(),
			ExitCaps:  caps,
		}
		session.initStreams(n.settings.maxStreamsPerSession())
		session.ExitEnabled.Store(caps.ServeExit)
		n.sessions.Add(session)
		n.logger.Printf("agent exit session key=%s serve=%t", publicKey, caps.ServeExit)
		<-mux.CloseChan()
		n.clientExits.Remove(sessionID)
		n.sessions.Remove(sessionID)
		n.logger.Printf("agent exit disconnected key=%s", publicKey)

	case connNode:
		if !n.nodeAllowed(publicKey) {
			writeStatus(conn, 2)
			return
		}
		if err := writeStatus(conn, 0); err != nil {
			return
		}
		n.peers.HandleNodeConn(conn, pub)

	case connPeers:
		if err := writeStatus(conn, 0); err != nil {
			return
		}
		n.peers.HandlePeersConn(conn, pub)

	default:
		writeStatus(conn, 5)
	}
}

func (n *Node) serveClientSession(conn net.Conn, publicKey string, caps *ClientExitCaps) {
	mux, err := yamux.Server(conn, yamuxConfig())
	if err != nil {
		return
	}
	sessionID := randomID()
	session := &Session{
		ID:        sessionID,
		PublicKey: publicKey,
		Role:      "client",
		Conn:      conn,
		Mux:       mux,
		CreatedAt: time.Now(),
		ExitCaps:  caps,
	}
	session.initStreams(n.settings.maxStreamsPerSession())
	if caps != nil {
		session.ExitEnabled.Store(caps.ServeExit)
	}
	n.sessions.Add(session)
	if caps != nil {
		n.logger.Printf("client connected key=%s exit=%t", publicKey, caps.ServeExit)
	} else {
		n.logger.Printf("client connected key=%s", publicKey)
	}
	for {
		stream, err := mux.Accept()
		if err != nil {
			break
		}
		if !session.tryAcquireStream() {
			n.counters.rejectedStreams.Add(1)
			stream.Close()
			continue
		}
		if !n.tryAcquireGlobalStream() {
			session.releaseStream()
			n.counters.rejectedStreams.Add(1)
			stream.Close()
			continue
		}
		go func() {
			defer session.releaseStream()
			defer n.releaseGlobalStream()
			n.handleRequestStream(session, stream)
		}()
	}
	n.clientExits.Remove(sessionID)
	n.sessions.Remove(sessionID)
}

func (n *Node) handleRequestStream(session *Session, stream net.Conn) {
	defer stream.Close()
	stream.SetReadDeadline(time.Now().Add(n.settings.requestHeaderTimeout()))
	req, err := readRequestEx(stream)
	stream.SetReadDeadline(time.Time{})
	if err != nil {
		if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
			n.counters.headerTimeouts.Add(1)
		}
		return
	}
	if req.IsControl {
		if session != nil {
			n.clientExits.SetEnabled(session.PublicKey, req.ControlEnabled)
		}
		return
	}
	host := NormalizeHost(req.Host)
	port := req.Port
	v2 := req.V2

	if !v2 {
		// Legacy v1 client: no metadata, no E2E. Clearnet keeps working; an
		// old client talking to a new agent will fail the E2E handshake, so
		// plaintext .surface traffic never reaches a service.
		upstream, err := n.DialTargetRaw(host, port)
		if err != nil {
			return
		}
		pipeMeteredIdle(stream, upstream, n.stats, trafficClassForHost(host), n.settings.streamIdleTimeout())
		return
	}

	if IsSurfaceName(host) {
		service, err := n.lookupService(host, port)
		if err != nil {
			writeResponseHeader(stream, respNotFound, false, nil, 0)
			return
		}
		agentSess, ok := n.sessions.Get(service.SessionID)
		if !ok {
			writeResponseHeader(stream, respNotFound, false, nil, 0)
			return
		}
		if !agentSess.E2E {
			writeResponseHeader(stream, respE2EUnavailable, false, nil, 0)
			return
		}
		pub, err := ParsePublicKey(service.PublicKey)
		if err != nil {
			writeResponseHeader(stream, respBadRequest, false, nil, 0)
			return
		}
		if !agentSess.tryAcquireStream() {
			n.counters.rejectedStreams.Add(1)
			writeResponseHeader(stream, respNotFound, false, nil, 0)
			return
		}
		defer agentSess.releaseStream()
		if !n.tryAcquireGlobalStream() {
			n.counters.rejectedStreams.Add(1)
			writeResponseHeader(stream, respNotFound, false, nil, 0)
			return
		}
		defer n.releaseGlobalStream()
		upstream, err := agentSess.Mux.Open()
		if err != nil {
			writeResponseHeader(stream, respNotFound, false, nil, 0)
			return
		}
		if err := writeVirtualPort(upstream, port); err != nil {
			upstream.Close()
			writeResponseHeader(stream, respBadRequest, false, nil, 0)
			return
		}
		if err := writeResponseHeader(stream, respOK, true, pub, e2eVersion1); err != nil {
			upstream.Close()
			return
		}
		pipeMeteredIdle(stream, upstream, n.stats, TrafficSurface, n.settings.streamIdleTimeout())
		return
	}

	upstream, err := n.dialUpstream(session, host, port)
	if err != nil {
		if IsOnionName(host) || IsI2PName(host) {
			writeResponseHeader(stream, respExitUnavailable, false, nil, 0)
		} else {
			writeResponseHeader(stream, respNotFound, false, nil, 0)
		}
		return
	}
	if err := writeResponseHeader(stream, respOK, false, nil, 0); err != nil {
		upstream.Close()
		return
	}
	pipeMeteredIdle(stream, upstream, n.stats, TrafficExit, n.settings.streamIdleTimeout())
}

// dialUpstream applies the configured clearnet exit policy. .surface,
// .onion and .i2p never reach the client-exit pool: .surface is resolved
// earlier and .onion/.i2p must always use the node's dedicated proxy.
func (n *Node) dialUpstream(requester *Session, host string, port int) (net.Conn, error) {
	host = NormalizeHost(host)
	if IsSurfaceName(host) {
		return n.DialSurfaceE2E(host, port)
	}
	if IsOnionName(host) || IsI2PName(host) {
		return n.internet.DialTarget(host, port)
	}

	// Never offer a local/private destination to an exit peer unless the
	// operator explicitly opted in with client_exit_allow_private. The node's
	// own exit always validates the destination separately below.
	localTarget := isLocalExitDestination(host)
	peerMayReachPrivate := n.settings.ClientExitAllowPrivate

	switch n.settings.effectiveExitPolicy() {
	case "prefer_clients":
		if n.clientExits != nil && (!localTarget || peerMayReachPrivate) {
			if conn, err := n.clientExits.Dial(context.Background(), requester, host, port); err == nil {
				return conn, nil
			}
		}
		return n.dialNodeExit(host, port)
	case "only_clients":
		if n.clientExits != nil && (!localTarget || peerMayReachPrivate) {
			return n.clientExits.Dial(context.Background(), requester, host, port)
		}
		return nil, errNoClientExit
	default:
		return n.dialNodeExit(host, port)
	}
}

func (n *Node) dialNodeExit(host string, port int) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return n.internet.DialClearnetChecked(ctx, host, port, n.settings.NodeExitAllowPrivate)
}

// isLocalExitDestination catches literal private addresses and obvious local
// names before they can be offered to a client exit peer.
func isLocalExitDestination(host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		return isBlockedExitIP(ip)
	}
	return isLocalExitHostname(host)
}

func (n *Node) DialTarget(host string, port int) (net.Conn, error) {
	host = NormalizeHost(host)
	if IsSurfaceName(host) {
		return n.DialSurfaceE2E(host, port)
	}
	return n.dialUpstream(nil, host, port)
}

func (n *Node) acquireAgentStream(session *Session) (func(), error) {
	if session == nil || session.Mux == nil {
		return nil, errServiceNotFound
	}
	if !session.tryAcquireStream() {
		return nil, errStreamLimit
	}
	if !n.tryAcquireGlobalStream() {
		session.releaseStream()
		return nil, errStreamLimit
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			session.releaseStream()
			n.releaseGlobalStream()
		})
	}, nil
}

// DialTargetRaw resolves a .surface service without performing the E2E
// handshake. It exists for legacy v1 clients, which cannot negotiate E2E and
// are intentionally not bridged to a zero-trust agent.
func (n *Node) DialTargetRaw(host string, port int) (net.Conn, error) {
	host = NormalizeHost(host)
	if IsSurfaceName(host) {
		service, err := n.lookupService(host, port)
		if err != nil {
			return nil, err
		}
		session, ok := n.sessions.Get(service.SessionID)
		if !ok {
			return nil, errServiceNotFound
		}
		release, err := n.acquireAgentStream(session)
		if err != nil {
			return nil, err
		}
		stream, err := session.Mux.Open()
		if err != nil {
			release()
			return nil, err
		}
		if err := writeVirtualPort(stream, port); err != nil {
			stream.Close()
			release()
			return nil, err
		}
		return &releaseOnCloseConn{Conn: stream, release: release}, nil
	}
	return n.dialUpstream(nil, host, port)
}

// DialSurfaceE2E resolves a .surface service in this node's registry and opens
// an end-to-end encrypted stream to its agent. It is used by the node's own
// local proxy and by the statistics reporter's .surface fallback.
func (n *Node) DialSurfaceE2E(host string, port int) (net.Conn, error) {
	host = NormalizeHost(host)
	service, err := n.lookupService(host, port)
	if err != nil {
		return nil, err
	}
	session, ok := n.sessions.Get(service.SessionID)
	if !ok {
		return nil, errServiceNotFound
	}
	if !session.E2E {
		return nil, errors.New("service does not support end-to-end encryption")
	}
	pub, err := ParsePublicKey(service.PublicKey)
	if err != nil {
		return nil, err
	}
	if DeriveName(pub) != host {
		return nil, errors.New("agent key does not match service name")
	}
	release, err := n.acquireAgentStream(session)
	if err != nil {
		return nil, err
	}
	stream, err := session.Mux.Open()
	if err != nil {
		release()
		return nil, err
	}
	if err := writeVirtualPort(stream, port); err != nil {
		stream.Close()
		release()
		return nil, err
	}
	stream.SetDeadline(time.Now().Add(n.settings.e2eHandshakeTimeout()))
	secure, err := dialE2E(stream, pub, host, port)
	if err != nil {
		stream.Close()
		release()
		return nil, err
	}
	stream.SetDeadline(time.Time{})
	return &releaseOnCloseConn{Conn: secure, release: release}, nil
}

// runSweeper prunes the cold catalog (expired offline rows and hard row cap).
// Liveness of online services is tracked in memory and by the agent
// connection itself, so there are no per-session heartbeat writes.
func (n *Node) runSweeper(ctx context.Context) {
	prune := func() {
		if n.registry == nil {
			return
		}
		cutoff := time.Now().Add(-n.settings.serviceTTL())
		if err := n.registry.PruneServices(cutoff, n.settings.maxStoredServices()); err != nil {
			n.logger.Printf("registry prune failed: %v", err)
		}
	}
	prune()
	interval := 60 * time.Second
	if hb := time.Duration(n.settings.HeartbeatSecond) * time.Second; hb > interval {
		interval = hb
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			prune()
		}
	}
}

func (n *Node) agentAllowed(publicKey string) bool {
	if key, err := n.registry.FindNodeKey(publicKey); err == nil {
		return key.Enabled && key.Role == "agent"
	}
	if len(n.settings.AllowedAgents) == 0 {
		return true
	}
	for _, allowed := range n.settings.AllowedAgents {
		if allowed == publicKey {
			return true
		}
	}
	return false
}

func (n *Node) nodeAllowed(publicKey string) bool {
	if key, err := n.registry.FindNodeKey(publicKey); err == nil {
		return key.Enabled && key.Role == "node"
	}
	if len(n.settings.AllowedNodes) == 0 {
		return true
	}
	for _, allowed := range n.settings.AllowedNodes {
		pub, err := ParsePublicKey(allowed)
		if err == nil && PublicKeyString(pub) == publicKey {
			return true
		}
	}
	return false
}

func (n *Node) allowRegistration(ip string) bool {
	if n == nil {
		return true
	}
	n.initLimits()
	return n.regLimits.Allow("register|" + ip)
}

// lookupService resolves from the in-memory active directory. Nodes built
// without a directory (unit tests) keep the historical registry lookup.
func (n *Node) lookupService(host string, port int) (*ActiveService, error) {
	if n.directory != nil {
		svc, ok := n.directory.Lookup(host, port)
		if !ok {
			return nil, errServiceNotFound
		}
		return &svc, nil
	}
	if n.registry == nil {
		return nil, errServiceNotFound
	}
	svc, err := n.registry.Lookup(host, port)
	if err != nil {
		return nil, err
	}
	return &ActiveService{
		Name:        svc.Name,
		VirtualPort: svc.VirtualPort,
		PublicKey:   svc.PublicKey,
		SessionID:   svc.SessionID,
	}, nil
}

// resolveReadyPorts extracts the active port set from a registration. Agents
// without the readiness extension (old agents) keep the legacy behavior: every
// declared service is active while the session is alive. New agents send the
// full configured set in Services plus the reachable subset in ReadyPorts.
func resolveReadyPorts(reg *Registration) ([]int, bool, error) {
	if reg == nil {
		return nil, false, errors.New("nil registration")
	}
	declared := make(map[int]struct{}, len(reg.Services))
	for _, svc := range reg.Services {
		declared[svc.VirtualPort] = struct{}{}
	}
	if reg.Readiness < serviceReadinessVersion {
		out := make([]int, 0, len(reg.Services))
		for _, svc := range reg.Services {
			out = append(out, svc.VirtualPort)
		}
		return out, false, nil
	}
	seen := make(map[int]struct{}, len(reg.ReadyPorts))
	out := make([]int, 0, len(reg.ReadyPorts))
	for _, port := range reg.ReadyPorts {
		if _, ok := declared[port]; !ok {
			return nil, true, errors.New("ready port was not declared")
		}
		if _, dup := seen[port]; dup {
			continue
		}
		seen[port] = struct{}{}
		out = append(out, port)
	}
	return out, true, nil
}

func declaredPortSet(services []ServiceDeclaration) map[int]struct{} {
	out := make(map[int]struct{}, len(services))
	for _, svc := range services {
		out[svc.VirtualPort] = struct{}{}
	}
	return out
}

func portSet(ports []int) map[int]bool {
	out := make(map[int]bool, len(ports))
	for _, port := range ports {
		out[port] = true
	}
	return out
}

// applyServiceUpdate installs a readiness snapshot on the live agent session
// and updates the active directory plus the cold catalog. Unknown sessions or
// legacy agents are ignored, which keeps updates idempotent under races.
func (n *Node) applyServiceUpdate(publicKey string, upd *ServiceUpdate) {
	if upd == nil || n.sessions == nil {
		return
	}
	session, ok := n.sessions.FindLatestAgentByKey(publicKey)
	if !ok || session == nil || !session.readiness {
		return
	}
	session.readinessMu.Lock()
	if upd.Seq > 0 && upd.Seq <= session.readinessSeq {
		session.readinessMu.Unlock()
		return
	}
	ready := make([]int, 0, len(upd.ReadyPorts))
	seen := make(map[int]struct{}, len(upd.ReadyPorts))
	for _, port := range upd.ReadyPorts {
		if _, ok := session.declaredPorts[port]; !ok {
			session.readinessMu.Unlock()
			return
		}
		if _, dup := seen[port]; dup {
			continue
		}
		seen[port] = struct{}{}
		ready = append(ready, port)
	}
	if upd.Seq > session.readinessSeq {
		session.readinessSeq = upd.Seq
	}
	session.readinessMu.Unlock()

	if n.directory != nil {
		if err := n.directory.Replace(session.ID, session.Name, session.PublicKey, ready); err != nil {
			n.logger.Printf("agent readiness name=%s rejected: %v", session.Name, err)
			return
		}
	}
	declared := make([]int, 0, len(session.declaredPorts))
	for port := range session.declaredPorts {
		declared = append(declared, port)
	}
	if err := n.registry.SetServiceReadiness(session.Name, declared, portSet(ready)); err != nil {
		n.logger.Printf("registry: readiness %s failed: %v", session.Name, err)
	}
	n.logger.Printf("agent readiness name=%s ready=%d/%d", session.Name, len(ready), len(declared))
}

func validateAgentServices(services []ServiceDeclaration, max int) error {
	if len(services) == 0 {
		return errors.New("no services configured")
	}
	if max > 0 && len(services) > max {
		return errors.New("too many services")
	}
	seen := make(map[int]bool, len(services))
	for _, svc := range services {
		if svc.VirtualPort < 1 || svc.VirtualPort > 65535 {
			return errors.New("invalid virtual port")
		}
		if seen[svc.VirtualPort] {
			return errors.New("duplicate virtual port")
		}
		seen[svc.VirtualPort] = true
	}
	return nil
}

func (n *Node) clientAllowed(publicKey string) bool {
	keys, err := n.registry.ListNodeKeys()
	if err != nil {
		return true
	}
	hasClients := false
	for _, key := range keys {
		if key.Role != "client" {
			continue
		}
		hasClients = true
		if key.PublicKey == publicKey && key.Enabled {
			return true
		}
	}
	return !hasClients
}

func ensureTLSCert(certFile, keyFile string) error {
	if fileExists(certFile) && fileExists(keyFile) {
		return nil
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return err
	}
	template := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "surface-node"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, pub, priv)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	if dir := filepath.Dir(certFile); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certFile, certPEM, 0o644); err != nil {
		return err
	}
	return os.WriteFile(keyFile, keyPEM, 0o600)
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func errNoServices() error {
	return errors.New("no services configured")
}
