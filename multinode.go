package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"
)

const (
	strategyRoundRobin = "round_robin"
	strategyLatency    = "latency"
	strategyRandom     = "random"
)

var errNoNodesAvailable = errors.New("no nodes available")

// nodePool represents a connection to a single node, managing its yamux session.
type nodePool struct {
	addr   string
	mu     sync.RWMutex
	mux    *yamux.Session
	rtt    time.Duration
	err    error
	exitV2 bool

	removed    chan struct{}
	removeOnce sync.Once
}

func (n *nodePool) setSession(mux *yamux.Session, rtt time.Duration, exitV2 bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.mux = mux
	n.rtt = rtt
	n.err = nil
	n.exitV2 = exitV2
}

func (n *nodePool) clearSession(err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.mux = nil
	n.err = err
}

func (n *nodePool) snapshot() (*yamux.Session, time.Duration, error) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.mux, n.rtt, n.err
}

func (n *nodePool) supportsExit() bool {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.exitV2
}

// MultiNodeDialer manages connections to multiple nodes and implements TargetDialer.
// It maintains persistent connections to each node and selects among them based on
// the configured strategy (round_robin, latency, or random).
type MultiNodeDialer struct {
	settings *Settings
	priv     ed25519.PrivateKey
	aliases  map[string]string
	logger   *log.Logger

	mu       sync.RWMutex
	nodes    map[string]*nodePool
	ctx      context.Context
	stopped  bool
	wg       sync.WaitGroup
	maxNodes int
	strategy string
	rr       atomic.Uint64 // atomic counter for round-robin

	failLogMu sync.Mutex
	failLogs  map[string]time.Time

	exitMu     sync.RWMutex
	exitServer *ExitServer
	exitCaps   ClientExitCaps
}

// NewMultiNodeDialer creates a dialer that connects to all configured nodes.
func NewMultiNodeDialer(s *Settings, priv ed25519.PrivateKey, logger *log.Logger) *MultiNodeDialer {
	m := &MultiNodeDialer{
		settings: s,
		priv:     priv,
		aliases:  s.Aliases,
		logger:   logger,
		nodes:    map[string]*nodePool{},
		failLogs: map[string]time.Time{},
		maxNodes: s.PeerMax,
		strategy: s.effectiveNodeStrategy(),
		exitCaps: ClientExitCaps{
			V:            1,
			ServeExit:    s.ServeExit,
			MaxStreams:   s.ServeExitMaxStreams,
			AllowPrivate: s.ServeExitAllowPrivate,
			AllowOnion:   s.ServeExitAllowOnion,
		},
	}
	if m.maxNodes <= 0 {
		m.maxNodes = 64
	}
	for _, addr := range s.effectiveNodeAddrs() {
		m.addNodeLocked(addr)
	}
	return m
}

// SetExitServer attaches the local exit server. When set, each new node
// session also accepts reverse exit streams.
func (m *MultiNodeDialer) SetExitServer(server *ExitServer) {
	m.exitMu.Lock()
	m.exitServer = server
	if server != nil {
		m.exitCaps.ServeExit = server.Enabled()
	}
	m.exitMu.Unlock()
}

func (m *MultiNodeDialer) currentExitCaps() ClientExitCaps {
	m.exitMu.RLock()
	defer m.exitMu.RUnlock()
	return m.exitCaps
}

func (m *MultiNodeDialer) setExitCaps(caps ClientExitCaps) {
	m.exitMu.Lock()
	m.exitCaps = caps
	m.exitMu.Unlock()
}

// BroadcastExitState tells every node that accepted the v2 client handshake
// that the local exit preference changed.
func (m *MultiNodeDialer) BroadcastExitState(enabled bool) {
	caps := m.currentExitCaps()
	caps.ServeExit = enabled
	m.setExitCaps(caps)

	m.mu.RLock()
	nodes := make([]*nodePool, 0, len(m.nodes))
	for _, node := range m.nodes {
		nodes = append(nodes, node)
	}
	m.mu.RUnlock()
	for _, node := range nodes {
		if !node.supportsExit() {
			continue
		}
		mux, _, _ := node.snapshot()
		if mux == nil {
			continue
		}
		go func(mux *yamux.Session) {
			stream, err := openStreamWithTimeout(mux, 10*time.Second)
			if err != nil {
				return
			}
			defer stream.Close()
			stream.SetDeadline(time.Now().Add(10 * time.Second))
			if err := writeExitControl(stream, enabled); err != nil {
				return
			}
		}(mux)
	}
}

func normalizeNodeAddr(addr string) string {
	addr = strings.TrimSpace(addr)
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return net.JoinHostPort(strings.ToLower(host), port)
}

func (m *MultiNodeDialer) addNodeLocked(addr string) *nodePool {
	addr = normalizeNodeAddr(addr)
	if addr == "" || (m.settings != nil && m.settings.peerDenied(addr)) {
		return nil
	}
	if node, ok := m.nodes[addr]; ok {
		return node
	}
	if len(m.nodes) >= m.maxNodes {
		return nil
	}
	node := &nodePool{addr: addr, removed: make(chan struct{})}
	m.nodes[addr] = node
	return node
}

// AddInitialPeer registers a peer before Run starts.
func (m *MultiNodeDialer) AddInitialPeer(addr string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.addNodeLocked(addr)
}

// AddPeer registers a dynamically discovered peer and starts maintaining it.
func (m *MultiNodeDialer) AddPeer(addr string) bool {
	addr = normalizeNodeAddr(addr)
	if addr == "" || (m.settings != nil && m.settings.peerDenied(addr)) {
		return false
	}
	m.mu.Lock()
	if _, ok := m.nodes[addr]; ok {
		m.mu.Unlock()
		return false
	}
	if len(m.nodes) >= m.maxNodes {
		m.mu.Unlock()
		return false
	}
	node := &nodePool{addr: addr, removed: make(chan struct{})}
	m.nodes[addr] = node
	ctx := m.ctx
	if m.stopped || ctx == nil || ctx.Err() != nil {
		m.mu.Unlock()
		return false
	}
	m.wg.Add(1)
	m.mu.Unlock()
	go func() {
		defer m.wg.Done()
		m.maintain(ctx, node)
	}()
	m.logger.Printf("discovered peer %s", node.addr)
	return true
}

// RemovePeer permanently drops a node from the pool and closes its session.
// Called when peer discovery evicts an unreachable peer or when a denylist is
// applied.
func (m *MultiNodeDialer) RemovePeer(addr string) bool {
	addr = normalizeNodeAddr(addr)
	m.mu.Lock()
	node, ok := m.nodes[addr]
	if ok {
		delete(m.nodes, addr)
	}
	m.mu.Unlock()
	if !ok || node == nil {
		return false
	}
	node.removeOnce.Do(func() { close(node.removed) })
	if mux, _, _ := node.snapshot(); mux != nil {
		mux.Close()
	}
	if m.logger != nil {
		m.logger.Printf("node %s removed", addr)
	}
	return true
}

func (m *MultiNodeDialer) hasNode(addr string) bool {
	m.mu.RLock()
	_, ok := m.nodes[normalizeNodeAddr(addr)]
	m.mu.RUnlock()
	return ok
}

func (m *MultiNodeDialer) startNode(ctx context.Context, node *nodePool) {
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		m.maintain(ctx, node)
	}()
}

// Run maintains connections to all nodes concurrently. It blocks until ctx is canceled.
func (m *MultiNodeDialer) Run(ctx context.Context) {
	m.mu.Lock()
	if m.ctx != nil {
		m.mu.Unlock()
		return
	}
	m.ctx = ctx
	nodes := make([]*nodePool, 0, len(m.nodes))
	for _, node := range m.nodes {
		nodes = append(nodes, node)
	}
	m.mu.Unlock()
	for _, node := range nodes {
		m.startNode(ctx, node)
	}
	<-ctx.Done()
	m.mu.Lock()
	m.stopped = true
	m.mu.Unlock()
	m.wg.Wait()
}

// maintain keeps a single node connection alive, reconnecting with bounded
// exponential backoff. Unreachable nodes are retried infrequently and their
// errors are rate-limited so a dead node does not flood the log.
func (m *MultiNodeDialer) maintain(ctx context.Context, n *nodePool) {
	const (
		backoffMin = 2 * time.Second
		backoffMax = 5 * time.Minute
		logEvery   = 10 * time.Minute
	)
	backoff := time.Second
	failures := 0
	var lastLog time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-n.removed:
			return
		default:
		}
		if !m.hasNode(n.addr) {
			return
		}

		start := time.Now()
		conn, err := dialTLSAddr(m.settings, n.addr)
		usedExit := false
		if err == nil {
			caps := m.currentExitCaps()
			err = peerHandshake(conn, m.priv, connClientExit, m.settings.handshakeTimeout())
			if err == nil {
				if capErr := writeClientExitCaps(conn, caps); capErr == nil {
					usedExit = true
				} else {
					err = capErr
				}
			} else if handshakeStatus(err, 5) {
				// Old node: fall back to the legacy request connection type.
				conn.Close()
				conn = nil
				conn, err = dialTLSAddr(m.settings, n.addr)
				if err == nil {
					err = peerHandshake(conn, m.priv, connRequest, m.settings.handshakeTimeout())
				}
			}
		}
		var mux *yamux.Session
		if err == nil {
			mux, err = yamux.Client(conn, yamuxConfig())
		}
		if err != nil {
			if conn != nil {
				conn.Close()
			}
			n.clearSession(err)
			failures++
			now := time.Now()
			if failures == 1 || failures%20 == 0 || now.Sub(lastLog) >= logEvery {
				m.logger.Printf("node %s unavailable: %v", n.addr, err)
				lastLog = now
			}
			if backoff < backoffMin {
				backoff = backoffMin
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
			case <-n.removed:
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
			continue
		}

		rtt := time.Since(start)
		n.setSession(mux, rtt, usedExit)
		if failures > 0 {
			m.logger.Printf("node %s reconnected after %d failure(s)", n.addr, failures)
		}
		failures = 0
		backoff = time.Second
		lastLog = time.Time{}
		m.logger.Printf("connected to node %s (rtt=%s exit_v2=%t)", n.addr, rtt.Round(time.Millisecond), usedExit)
		if usedExit {
			if server := m.currentExitServer(); server != nil {
				m.wg.Add(1)
				go func() {
					defer m.wg.Done()
					server.serve(ctx, mux)
				}()
			}
		}

		select {
		case <-ctx.Done():
			mux.Close()
			return
		case <-n.removed:
			mux.Close()
			return
		case <-mux.CloseChan():
			n.clearSession(errors.New("session closed"))
			m.logger.Printf("node %s disconnected", n.addr)
		}
	}
}

func handshakeStatus(err error, code byte) bool {
	var rejected *handshakeRejectedError
	return errors.As(err, &rejected) && rejected.Code == code
}

func (m *MultiNodeDialer) currentExitServer() *ExitServer {
	m.exitMu.RLock()
	defer m.exitMu.RUnlock()
	return m.exitServer
}

// ConnectedNodes returns how many nodes currently have a live session.
func (m *MultiNodeDialer) ConnectedNodes() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n := 0
	for _, node := range m.nodes {
		if mux, _, _ := node.snapshot(); mux != nil {
			n++
		}
	}
	return n
}

// ExitNodes returns how many live nodes accepted the exit-capable handshake.
func (m *MultiNodeDialer) ExitNodes() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n := 0
	for _, node := range m.nodes {
		mux, _, _ := node.snapshot()
		if mux != nil && node.supportsExit() {
			n++
		}
	}
	return n
}

// DialTarget implements TargetDialer. It selects a node based on the configured
// strategy and opens a stream to the target. On failure, it tries the next node.
func (m *MultiNodeDialer) DialTarget(host string, port int) (net.Conn, error) {
	target := NormalizeHost(host)
	if mapped, ok := m.aliases[target]; ok {
		target = NormalizeHost(mapped)
	}

	candidates := m.candidates()
	if len(candidates) == 0 {
		return nil, errNoNodesAvailable
	}

	var lastErr error
	for _, node := range candidates {
		mux, _, _ := node.snapshot()
		if mux == nil {
			continue
		}
		stream, err := mux.Open()
		if err != nil {
			lastErr = err
			continue
		}
		stream.SetDeadline(time.Now().Add(15 * time.Second))
		if err := writeRequestHeaderV2(stream, target, port); err != nil {
			stream.Close()
			lastErr = fmt.Errorf("node %s: %w", node.addr, err)
			continue
		}
		status, e2e, pub, version, err := readResponseHeader(stream)
		if err != nil {
			stream.Close()
			lastErr = fmt.Errorf("node %s: %w", node.addr, err)
			continue
		}
		if status != respOK {
			stream.Close()
			if status == respExitUnavailable {
				switch {
				case IsOnionName(target):
					lastErr = fmt.Errorf("node %s: onion routing unavailable (Tor not configured or unreachable)", node.addr)
				case IsI2PName(target):
					lastErr = fmt.Errorf("node %s: i2p routing unavailable (I2P proxy not configured or unreachable)", node.addr)
				default:
					lastErr = fmt.Errorf("node %s: exit unavailable", node.addr)
				}
			} else {
				lastErr = fmt.Errorf("node %s: request failed with status %d", node.addr, status)
			}
			continue
		}
		if !IsSurfaceName(target) {
			stream.SetDeadline(time.Time{})
			return stream, nil
		}
		// Zero-trust: a .surface stream must be end-to-end encrypted.
		if !e2e {
			stream.Close()
			lastErr = fmt.Errorf("node %s did not offer end-to-end encryption for %s", node.addr, target)
			continue
		}
		if version != e2eVersion1 {
			stream.Close()
			lastErr = fmt.Errorf("node %s offered unsupported e2e version %d", node.addr, version)
			continue
		}
		if DeriveName(pub) != target {
			stream.Close()
			lastErr = fmt.Errorf("agent key does not match service name %s", target)
			continue
		}
		secure, err := dialE2E(stream, pub, target, port)
		if err != nil {
			stream.Close()
			lastErr = fmt.Errorf("node %s: %w", node.addr, err)
			continue
		}
		secure.SetDeadline(time.Time{})
		return secure, nil
	}

	if lastErr == nil {
		lastErr = errNoNodesAvailable
	}
	m.logDialFailure(target, port, lastErr)
	return nil, lastErr
}

// logDialFailure records the final target failure at most once per 30s per
// target, so transient .surface gaps are visible without flooding the log.
func (m *MultiNodeDialer) logDialFailure(target string, port int, err error) {
	if m == nil || m.logger == nil {
		return
	}
	key := fmt.Sprintf("%s:%d", target, port)
	now := time.Now()
	m.failLogMu.Lock()
	if m.failLogs == nil {
		m.failLogs = map[string]time.Time{}
	}
	if last, ok := m.failLogs[key]; ok && now.Sub(last) < 30*time.Second {
		m.failLogMu.Unlock()
		return
	}
	m.failLogs[key] = now
	m.failLogMu.Unlock()
	m.logger.Printf("dial %s failed: %v", key, err)
}

// candidates returns healthy nodes ordered by the configured strategy.
func (m *MultiNodeDialer) candidates() []*nodePool {
	m.mu.RLock()
	healthy := make([]*nodePool, 0, len(m.nodes))
	for _, node := range m.nodes {
		mux, _, _ := node.snapshot()
		if mux != nil {
			healthy = append(healthy, node)
		}
	}
	m.mu.RUnlock()
	if len(healthy) == 0 {
		return nil
	}

	switch m.strategy {
	case strategyLatency:
		sort.SliceStable(healthy, func(i, j int) bool {
			_, rttI, _ := healthy[i].snapshot()
			_, rttJ, _ := healthy[j].snapshot()
			return rttI < rttJ
		})
	case strategyRandom:
		rand.Shuffle(len(healthy), func(i, j int) {
			healthy[i], healthy[j] = healthy[j], healthy[i]
		})
	default: // round_robin
		if len(healthy) > 1 {
			start := int((m.rr.Add(1) - 1) % uint64(len(healthy)))
			healthy = append(healthy[start:], healthy[:start]...)
		}
	}
	return healthy
}
