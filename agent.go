package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log"
	"net"
	"path/filepath"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
)

type agentIdentity struct {
	dir          string
	name         string
	priv         ed25519.PrivateKey
	targets      map[int]string
	declarations []ServiceDeclaration
	checks       map[int]serviceCheck
	tracker      *readinessTracker
}

func groupByIdentity(s *Settings) ([]*agentIdentity, error) {
	order := []string{}
	byDir := map[string]*agentIdentity{}
	for _, service := range s.HiddenServices {
		if service.VirtualPort <= 0 || service.Target == "" {
			return nil, errors.New("hidden service requires virtual_port and target")
		}
		dir := service.IdentityDir
		if dir == "" {
			dir = s.IdentityDir
		}
		identity, ok := byDir[dir]
		if !ok {
			identity = &agentIdentity{dir: dir, targets: map[int]string{}, checks: map[int]serviceCheck{}}
			byDir[dir] = identity
			order = append(order, dir)
		}
		if existing, dup := identity.targets[service.VirtualPort]; dup {
			return nil, fmt.Errorf("duplicate virtual_port %d in identity_dir %q (%s and %s)",
				service.VirtualPort, dir, existing, service.Target)
		}
		identity.targets[service.VirtualPort] = service.Target
		identity.checks[service.VirtualPort] = resolveServiceCheck(service)
		identity.declarations = append(identity.declarations, ServiceDeclaration{
			VirtualPort: service.VirtualPort,
			Alias:       service.Alias,
		})
	}
	identities := make([]*agentIdentity, 0, len(order))
	for _, dir := range order {
		identities = append(identities, byDir[dir])
	}
	return identities, nil
}

func runAgent(ctx context.Context, s *Settings, logger *log.Logger) error {
	discovery, err := NewPeerDiscovery(s, logger)
	if err != nil {
		return err
	}
	if discovery != nil {
		go discovery.Run(ctx)
	}
	return runAgentWithDiscovery(ctx, s, logger, discovery)
}

func runAgentWithDiscovery(ctx context.Context, s *Settings, logger *log.Logger, discovery *PeerDiscovery) error {
	if err := ensureClientCert(s); err != nil {
		return err
	}
	if len(s.HiddenServices) == 0 {
		return errNoServices()
	}
	identities, err := groupByIdentity(s)
	if err != nil {
		return err
	}
	for _, identity := range identities {
		priv, err := LoadOrCreateKey(filepath.Join(identity.dir, "secret.key"))
		if err != nil {
			return err
		}
		identity.priv = priv
		identity.name = DeriveName(priv.Public().(ed25519.PublicKey))
		if err := WriteHostname(identity.dir, identity.name); err != nil {
			return err
		}
		logger.Printf("identity %s -> %s (%d service(s))", identity.dir, identity.name, len(identity.declarations))
		identity.tracker = startReadinessChecks(ctx, logger, identity)
	}

	pools := make([]*agentNodePool, 0, len(identities))
	agentStreams := make(chan struct{}, s.maxStreamsGlobal())
	agentMeter := s.Meter
	if agentMeter == nil {
		agentMeter = NewTrafficMeter()
	}
	var agentExit *ExitServer
	if s.ServeExit && s.Role == "agent" {
		exitDialer, err := NewInternetDialer(s.DNServers, "", s.OnionProxy, s.I2PProxy, false, logger)
		if err != nil {
			return err
		}
		agentExit = NewExitServer(s, exitDialer, agentMeter, logger)
	}
	for i, identity := range identities {
		var identityExit *ExitServer
		if i == 0 {
			identityExit = agentExit
		}
		pools = append(pools, newAgentNodePool(ctx, s, logger, identity, agentMeter, identityExit, agentStreams))
	}
	if s.Role == "agent" && len(identities) > 0 {
		statsReporter := NewRoleStatsReporter(s, logger, identities[0].priv, "agent", agentMeter, nil)
		go statsReporter.Run(ctx)
	}
	addPeer := func(addr string) {
		for _, pool := range pools {
			pool.Add(addr)
		}
	}
	for _, addr := range s.effectiveNodeAddrs() {
		addPeer(addr)
	}
	if discovery != nil {
		for _, peer := range discovery.Snapshot() {
			addPeer(peer.Address)
		}
		discovery.Subscribe(func(peer PeerInfo) {
			addPeer(peer.Address)
		})
		discovery.SubscribeRemove(func(addr string) {
			for _, pool := range pools {
				pool.Remove(addr)
			}
		})
	}
	for _, pool := range pools {
		pool.Wait()
	}
	return nil
}

type agentNodePool struct {
	ctx        context.Context
	settings   *Settings
	logger     *log.Logger
	identity   *agentIdentity
	meter      *TrafficMeter
	exitServer *ExitServer
	streams    chan struct{}

	mu      sync.Mutex
	addrs   map[string]bool
	cancels map[string]context.CancelFunc
	wg      sync.WaitGroup
}

func newAgentNodePool(ctx context.Context, s *Settings, logger *log.Logger, identity *agentIdentity, meter *TrafficMeter, exitServer *ExitServer, streams chan struct{}) *agentNodePool {
	return &agentNodePool{
		ctx:        ctx,
		settings:   s,
		logger:     logger,
		identity:   identity,
		meter:      meter,
		exitServer: exitServer,
		streams:    streams,
		addrs:      map[string]bool{},
		cancels:    map[string]context.CancelFunc{},
	}
}

func (p *agentNodePool) Add(addr string) {
	addr = normalizeNodeAddr(addr)
	if addr == "" {
		return
	}
	p.mu.Lock()
	if p.addrs[addr] {
		p.mu.Unlock()
		return
	}
	p.addrs[addr] = true
	loopCtx, cancel := context.WithCancel(p.ctx)
	p.cancels[addr] = cancel
	p.mu.Unlock()
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		agentNodeLoop(loopCtx, p.settings, p.logger, p.identity, p.meter, p.streams, addr)
	}()
	if p.exitServer != nil {
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			agentExitLoop(loopCtx, p.settings, p.logger, p.identity, p.exitServer, addr)
		}()
	}
}

// Remove stops all loops for an evicted peer address.
func (p *agentNodePool) Remove(addr string) {
	addr = normalizeNodeAddr(addr)
	if addr == "" {
		return
	}
	p.mu.Lock()
	cancel, ok := p.cancels[addr]
	if ok {
		delete(p.cancels, addr)
		delete(p.addrs, addr)
	}
	p.mu.Unlock()
	if ok && cancel != nil {
		cancel()
		p.logger.Printf("agent[%s] node %s removed", p.identity.name, addr)
	}
}

func (p *agentNodePool) Wait() {
	p.wg.Wait()
}

func agentNodeLoop(ctx context.Context, s *Settings, logger *log.Logger, identity *agentIdentity, meter *TrafficMeter, streams chan struct{}, addr string) {
	const (
		backoffMin = 5 * time.Second
		backoffMax = 5 * time.Minute
		logEvery   = 10 * time.Minute
	)
	backoff := backoffMin
	failures := 0
	var lastLog time.Time
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		started := time.Now()
		err := agentSession(ctx, s, logger, identity.priv, identity.name, identity.declarations, identity.targets, identity.tracker, meter, streams, addr)
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) > time.Minute {
			failures = 0
			backoff = backoffMin
		}
		failures++
		now := time.Now()
		if err != nil && (failures == 1 || failures%20 == 0 || now.Sub(lastLog) >= logEvery) {
			logger.Printf("agent[%s] node %s session ended: %v", identity.name, addr, err)
			lastLog = now
		}
		wait := backoff
		if wait > backoffMax {
			wait = backoffMax
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if backoff < backoffMax {
			backoff *= 2
			if backoff > backoffMax {
				backoff = backoffMax
			}
		}
	}
}

func agentExitLoop(ctx context.Context, s *Settings, logger *log.Logger, identity *agentIdentity, exitServer *ExitServer, addr string) {
	const (
		backoffMin = 5 * time.Second
		backoffMax = 5 * time.Minute
		logEvery   = 10 * time.Minute
	)
	backoff := backoffMin
	failures := 0
	var lastLog time.Time
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		started := time.Now()
		err := agentExitSession(ctx, s, logger, identity, exitServer, addr)
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) > time.Minute {
			failures = 0
			backoff = backoffMin
		}
		wait := backoff
		if handshakeStatus(err, 5) {
			// Old node: it does not understand connAgentExit. Keep the normal
			// agent registration alive and retry infrequently.
			if failures == 0 || time.Since(lastLog) >= logEvery {
				logger.Printf("agent[%s] node %s does not support exit sessions; retrying later", identity.name, addr)
				lastLog = time.Now()
			}
			wait = 30 * time.Minute
		} else if err != nil {
			failures++
			now := time.Now()
			if failures == 1 || failures%20 == 0 || now.Sub(lastLog) >= logEvery {
				logger.Printf("agent[%s] exit node %s session ended: %v", identity.name, addr, err)
				lastLog = now
			}
			if wait > backoffMax {
				wait = backoffMax
			}
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if backoff < backoffMax {
			backoff *= 2
			if backoff > backoffMax {
				backoff = backoffMax
			}
		}
	}
}

func agentExitSession(ctx context.Context, s *Settings, logger *log.Logger, identity *agentIdentity, exitServer *ExitServer, addr string) error {
	conn, err := dialTLSAddr(s, addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := peerHandshake(conn, identity.priv, connAgentExit, s.handshakeTimeout()); err != nil {
		return err
	}
	caps := ClientExitCaps{
		V:            1,
		ServeExit:    true,
		MaxStreams:   s.ServeExitMaxStreams,
		AllowPrivate: s.ServeExitAllowPrivate,
		AllowOnion:   s.ServeExitAllowOnion,
	}
	conn.SetWriteDeadline(time.Now().Add(s.handshakeTimeout()))
	if err := writeClientExitCaps(conn, caps); err != nil {
		return err
	}
	conn.SetWriteDeadline(time.Time{})
	mux, err := yamux.Client(conn, yamuxConfig())
	if err != nil {
		return err
	}
	logger.Printf("agent[%s] exit session on %s", identity.name, addr)
	go func() {
		<-ctx.Done()
		mux.Close()
	}()
	exitServer.serve(ctx, mux)
	mux.Close()
	return nil
}

func agentSession(ctx context.Context, s *Settings, logger *log.Logger, priv ed25519.PrivateKey, name string, declarations []ServiceDeclaration, targets map[int]string, tracker *readinessTracker, meter *TrafficMeter, streams chan struct{}, addr string) error {
	conn, err := dialTLSAddr(s, addr)
	if err != nil {
		return err
	}
	defer conn.Close()

	if err := peerHandshake(conn, priv, connRegister, s.handshakeTimeout()); err != nil {
		return err
	}
	reg := Registration{Name: name, Services: declarations, E2E: true, Protocol: 2}
	readyPorts := 0
	if tracker != nil {
		_, ports, _ := tracker.Current()
		readyPorts = len(ports)
		reg.Readiness = serviceReadinessVersion
		reg.ReadyPorts = ports
	} else {
		readyPorts = len(declarations)
	}
	conn.SetWriteDeadline(time.Now().Add(s.handshakeTimeout()))
	if err := writeRegistration(conn, reg); err != nil {
		return err
	}
	conn.SetWriteDeadline(time.Time{})
	mux, err := yamux.Server(conn, yamuxConfig())
	if err != nil {
		return err
	}
	logger.Printf("registered %s with %d service(s) (%d ready) on %s", name, len(declarations), readyPorts, addr)

	sessionCtx, cancelSession := context.WithCancel(ctx)
	defer cancelSession()

	go func() {
		<-ctx.Done()
		mux.Close()
	}()
	if tracker != nil {
		go serviceUpdateLoop(sessionCtx, s, logger, priv, name, tracker, addr)
	}

	sessionSem := make(chan struct{}, s.maxStreamsPerSession())
	for {
		stream, err := mux.Accept()
		if err != nil {
			return err
		}
		if !tryAcquireSem(sessionSem) {
			stream.Close()
			continue
		}
		if !tryAcquireSem(streams) {
			releaseSem(sessionSem)
			stream.Close()
			continue
		}
		go func() {
			defer releaseSem(sessionSem)
			defer releaseSem(streams)
			agentServeStream(stream, targets, priv, name, meter, s)
		}()
	}
}

func agentServeStream(stream net.Conn, targets map[int]string, priv ed25519.PrivateKey, name string, meter *TrafficMeter, s *Settings) {
	defer stream.Close()
	stream.SetReadDeadline(time.Now().Add(s.virtualPortTimeout()))
	port, err := readVirtualPort(stream)
	if err != nil {
		return
	}
	target, ok := targets[port]
	if !ok {
		return
	}
	stream.SetDeadline(time.Now().Add(s.e2eHandshakeTimeout()))
	secure, err := acceptE2E(stream, priv, name, port)
	if err != nil {
		return
	}
	stream.SetDeadline(time.Time{})
	conn, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		return
	}
	pipeMeteredIdle(secure, conn, meter, TrafficSurface, s.streamIdleTimeout())
}
