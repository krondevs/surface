package main

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

var (
	errStreamLimit = errors.New("stream limit reached")
)

func positiveOrDefault(value, def int) int {
	if value > 0 {
		return value
	}
	return def
}

func secondsOrDefault(value, def int) time.Duration {
	return time.Duration(positiveOrDefault(value, def)) * time.Second
}

func (s *Settings) maxConnections() int {
	if s == nil {
		return defaultMaxConnections
	}
	return positiveOrDefault(s.MaxConnections, defaultMaxConnections)
}

func (s *Settings) maxConnectionsPerIP() int {
	if s == nil {
		return defaultMaxConnectionsPerIP
	}
	return positiveOrDefault(s.MaxConnectionsPerIP, defaultMaxConnectionsPerIP)
}

func (s *Settings) maxStreamsPerSession() int {
	if s == nil {
		return defaultMaxStreamsPerSession
	}
	return positiveOrDefault(s.MaxStreamsPerSession, defaultMaxStreamsPerSession)
}

func (s *Settings) maxStreamsGlobal() int {
	if s == nil {
		return defaultMaxStreamsGlobal
	}
	return positiveOrDefault(s.MaxStreamsGlobal, defaultMaxStreamsGlobal)
}

func (s *Settings) maxServicesPerAgent() int {
	if s == nil {
		return defaultMaxServicesPerAgent
	}
	return positiveOrDefault(s.MaxServicesPerAgent, defaultMaxServicesPerAgent)
}

func (s *Settings) maxAgentSessions() int {
	if s == nil {
		return defaultMaxAgentSessions
	}
	return positiveOrDefault(s.MaxAgentSessions, defaultMaxAgentSessions)
}

func (s *Settings) requestHeaderTimeout() time.Duration {
	if s == nil {
		return secondsOrDefault(0, defaultRequestHeaderTimeoutSeconds)
	}
	return secondsOrDefault(s.RequestHeaderTimeoutSeconds, defaultRequestHeaderTimeoutSeconds)
}

func (s *Settings) handshakeTimeout() time.Duration {
	if s == nil {
		return secondsOrDefault(0, defaultHandshakeTimeoutSeconds)
	}
	return secondsOrDefault(s.HandshakeTimeoutSeconds, defaultHandshakeTimeoutSeconds)
}

func (s *Settings) virtualPortTimeout() time.Duration {
	if s == nil {
		return secondsOrDefault(0, defaultVirtualPortTimeoutSeconds)
	}
	return secondsOrDefault(s.VirtualPortTimeoutSeconds, defaultVirtualPortTimeoutSeconds)
}

func (s *Settings) e2eHandshakeTimeout() time.Duration {
	if s == nil {
		return secondsOrDefault(0, defaultE2EHandshakeTimeoutSeconds)
	}
	return secondsOrDefault(s.E2EHandshakeTimeoutSeconds, defaultE2EHandshakeTimeoutSeconds)
}

func (s *Settings) streamIdleTimeout() time.Duration {
	if s == nil {
		return secondsOrDefault(0, defaultStreamIdleTimeoutSeconds)
	}
	return secondsOrDefault(s.StreamIdleTimeoutSeconds, defaultStreamIdleTimeoutSeconds)
}

func (s *Settings) peerCallbackConcurrency() int {
	if s == nil {
		return defaultPeerCallbackConcurrency
	}
	return positiveOrDefault(s.PeerCallbackConcurrency, defaultPeerCallbackConcurrency)
}

func (s *Settings) maxOnlineServices() int {
	if s == nil {
		return defaultMaxOnlineServices
	}
	return positiveOrDefault(s.MaxOnlineServices, defaultMaxOnlineServices)
}

func (s *Settings) serviceTTL() time.Duration {
	if s == nil {
		return time.Duration(defaultServiceTTLSeconds) * time.Second
	}
	return secondsOrDefault(s.ServiceTTLSeconds, defaultServiceTTLSeconds)
}

func (s *Settings) maxStoredServices() int {
	if s == nil {
		return defaultMaxStoredServices
	}
	return positiveOrDefault(s.MaxStoredServices, defaultMaxStoredServices)
}

func tryAcquireSem(sem chan struct{}) bool {
	if sem == nil {
		return true
	}
	select {
	case sem <- struct{}{}:
		return true
	default:
		return false
	}
}

func releaseSem(sem chan struct{}) {
	if sem == nil {
		return
	}
	select {
	case <-sem:
	default:
	}
}

// connLimiter bounds concurrent connections globally and per source IP.
type connLimiter struct {
	global   chan struct{}
	maxPerIP int

	mu    sync.Mutex
	perIP map[string]int
}

func newConnLimiter(global, perIP int) *connLimiter {
	if global <= 0 {
		global = defaultMaxConnections
	}
	if perIP <= 0 || perIP > global {
		perIP = global
	}
	return &connLimiter{
		global:   make(chan struct{}, global),
		maxPerIP: perIP,
		perIP:    map[string]int{},
	}
}

func (l *connLimiter) Acquire(ip string) bool {
	if l == nil {
		return true
	}
	select {
	case l.global <- struct{}{}:
	default:
		return false
	}
	l.mu.Lock()
	if l.perIP[ip] >= l.maxPerIP {
		l.mu.Unlock()
		<-l.global
		return false
	}
	l.perIP[ip]++
	l.mu.Unlock()
	return true
}

func (l *connLimiter) Release(ip string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	if n := l.perIP[ip]; n <= 1 {
		delete(l.perIP, ip)
	} else {
		l.perIP[ip] = n - 1
	}
	l.mu.Unlock()
	<-l.global
}

// tokenLimiter is a small per-key token bucket used to slow down registration
// floods from a single source IP. It is best-effort and self-cleaning.
type tokenLimiter struct {
	rate  float64
	burst float64

	mu      sync.Mutex
	buckets map[string]*tokenBucket
	lastGC  time.Time
}

type tokenBucket struct {
	tokens float64
	last   time.Time
}

func newTokenLimiter(ratePerSecond, burst float64) *tokenLimiter {
	return &tokenLimiter{
		rate:    ratePerSecond,
		burst:   burst,
		buckets: map[string]*tokenBucket{},
		lastGC:  time.Now(),
	}
}

func (l *tokenLimiter) Allow(key string) bool {
	if l == nil {
		return true
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.lastGC) > 5*time.Minute {
		for k, b := range l.buckets {
			if now.Sub(b.last) > 10*time.Minute {
				delete(l.buckets, k)
			}
		}
		l.lastGC = now
	}
	if len(l.buckets) > 65536 {
		for k := range l.buckets {
			delete(l.buckets, k)
		}
	}
	b, ok := l.buckets[key]
	if !ok {
		b = &tokenBucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * l.rate
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

type nodeCounters struct {
	rejectedConnections  atomic.Uint64
	rejectedStreams      atomic.Uint64
	rejectedAgents       atomic.Uint64
	peerCallbacksDropped atomic.Uint64
	headerTimeouts       atomic.Uint64
}

// releaseOnCloseConn releases a stream slot exactly once when the connection is closed.
type releaseOnCloseConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *releaseOnCloseConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

// idleTimeoutConn refreshes a read/write deadline on every operation. Active
// streams keep working; truly idle streams are closed.
type idleTimeoutConn struct {
	net.Conn
	timeout time.Duration
}

func newIdleTimeoutConn(conn net.Conn, timeout time.Duration) net.Conn {
	if conn == nil || timeout <= 0 {
		return conn
	}
	return &idleTimeoutConn{Conn: conn, timeout: timeout}
}

func (c *idleTimeoutConn) Read(p []byte) (int, error) {
	_ = c.Conn.SetReadDeadline(time.Now().Add(c.timeout))
	return c.Conn.Read(p)
}

func (c *idleTimeoutConn) Write(p []byte) (int, error) {
	_ = c.Conn.SetWriteDeadline(time.Now().Add(c.timeout))
	return c.Conn.Write(p)
}

func pipeMeteredIdle(a, b net.Conn, meter *TrafficMeter, class TrafficClass, timeout time.Duration) {
	pipeMetered(newIdleTimeoutConn(a, timeout), newIdleTimeoutConn(b, timeout), meter, class)
}
