package main

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	defaultHealthInterval  = 10 * time.Second
	defaultHealthTimeout   = 2 * time.Second
	defaultHealthFailures  = 2
	defaultHealthSuccesses = 1
)

// serviceCheck is the resolved, immutable health check configuration for one
// virtual port of an agent identity.
type serviceCheck struct {
	enabled   bool
	kind      string
	target    string
	path      string
	interval  time.Duration
	timeout   time.Duration
	failures  int
	successes int
}

func resolveServiceCheck(svc HiddenService) serviceCheck {
	c := serviceCheck{
		enabled:   true,
		kind:      "tcp",
		target:    svc.Target,
		path:      "/",
		interval:  defaultHealthInterval,
		timeout:   defaultHealthTimeout,
		failures:  defaultHealthFailures,
		successes: defaultHealthSuccesses,
	}
	hc := svc.HealthCheck
	if hc == nil {
		return c
	}
	if hc.Enabled != nil && !*hc.Enabled {
		c.enabled = false
	}
	if k := strings.ToLower(strings.TrimSpace(hc.Type)); k != "" {
		c.kind = k
	}
	if p := strings.TrimSpace(hc.Path); p != "" {
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		c.path = p
	}
	if hc.IntervalSeconds > 0 {
		c.interval = time.Duration(hc.IntervalSeconds) * time.Second
	}
	if hc.TimeoutSeconds > 0 {
		c.timeout = time.Duration(hc.TimeoutSeconds) * time.Second
	}
	if hc.Failures > 0 {
		c.failures = hc.Failures
	}
	if hc.Successes > 0 {
		c.successes = hc.Successes
	}
	return c
}

func (c serviceCheck) probe() error {
	if c.kind == "http" {
		target := c.target
		if !strings.Contains(target, "://") {
			target = "http://" + target
		}
		url := strings.TrimRight(target, "/") + c.path
		client := &http.Client{
			Timeout: c.timeout,
			Transport: &http.Transport{
				Proxy:             nil,
				DisableKeepAlives: true,
			},
		}
		resp, err := client.Get(url)
		if err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode >= 500 {
			return fmt.Errorf("http status %d", resp.StatusCode)
		}
		return nil
	}
	conn, err := net.DialTimeout("tcp", c.target, c.timeout)
	if err != nil {
		return err
	}
	return conn.Close()
}

// readinessTracker holds the ready ports of one agent identity. Health probes
// mutate it and every node session of that identity watches it for changes.
type readinessTracker struct {
	mu      sync.RWMutex
	ready   map[int]bool
	seq     uint64
	changed chan struct{}
}

func newReadinessTracker(initial map[int]bool) *readinessTracker {
	t := &readinessTracker{
		ready:   make(map[int]bool, len(initial)),
		seq:     1,
		changed: make(chan struct{}),
	}
	for port, up := range initial {
		t.ready[port] = up
	}
	return t
}

// Current atomically returns a channel closed on the next change together with
// a snapshot of ready ports and the snapshot sequence number.
func (t *readinessTracker) Current() (<-chan struct{}, []int, uint64) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	ports := make([]int, 0, len(t.ready))
	for port, up := range t.ready {
		if up {
			ports = append(ports, port)
		}
	}
	sort.Ints(ports)
	return t.changed, ports, t.seq
}

func (t *readinessTracker) IsReady(port int) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.ready[port]
}

func (t *readinessTracker) Set(port int, up bool) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ready[port] == up {
		return false
	}
	t.ready[port] = up
	t.seq++
	close(t.changed)
	t.changed = make(chan struct{})
	return true
}

// startReadinessChecks performs the initial probe before the agent registers
// (so the first announcement is accurate) and starts the periodic probes.
func startReadinessChecks(ctx context.Context, logger *log.Logger, identity *agentIdentity) *readinessTracker {
	initial := make(map[int]bool, len(identity.checks))
	for port, check := range identity.checks {
		if !check.enabled {
			initial[port] = true
			continue
		}
		if err := check.probe(); err != nil {
			initial[port] = false
			logger.Printf("agent[%s] vport=%d not ready (%s %s): %v", identity.name, port, check.kind, check.target, err)
			continue
		}
		initial[port] = true
	}
	tracker := newReadinessTracker(initial)
	for port, check := range identity.checks {
		if !check.enabled {
			continue
		}
		go readinessLoop(ctx, logger, identity.name, port, check, tracker)
	}
	return tracker
}

func readinessLoop(ctx context.Context, logger *log.Logger, name string, port int, check serviceCheck, tracker *readinessTracker) {
	failures := 0
	successes := 0
	ticker := time.NewTicker(check.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		err := check.probe()
		if err != nil {
			successes = 0
			failures++
			if failures >= check.failures && tracker.IsReady(port) {
				if tracker.Set(port, false) {
					logger.Printf("agent[%s] vport=%d down (%s %s): %v", name, port, check.kind, check.target, err)
				}
				failures = 0
			}
			continue
		}
		failures = 0
		successes++
		if successes >= check.successes && !tracker.IsReady(port) {
			if tracker.Set(port, true) {
				logger.Printf("agent[%s] vport=%d up (%s %s)", name, port, check.kind, check.target)
			}
			successes = 0
		}
	}
}

func sendServiceUpdate(s *Settings, priv ed25519.PrivateKey, name string, ports []int, seq uint64, addr string) error {
	conn, err := dialTLSAddr(s, addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := peerHandshake(conn, priv, connServiceUpdate, s.handshakeTimeout()); err != nil {
		return err
	}
	conn.SetWriteDeadline(time.Now().Add(s.handshakeTimeout()))
	defer conn.SetWriteDeadline(time.Time{})
	return writeServiceUpdate(conn, ServiceUpdate{
		Name:       name,
		ReadyPorts: ports,
		Seq:        seq,
		Timestamp:  time.Now().Unix(),
	})
}

// serviceUpdateLoop mirrors readiness transitions to one node. If the node
// rejects connServiceUpdate with status 5 (old node), the loop logs once and
// stops; the initial registration already carried the legacy-compatible
// service list.
func serviceUpdateLoop(ctx context.Context, s *Settings, logger *log.Logger, priv ed25519.PrivateKey, name string, tracker *readinessTracker, addr string) {
	for {
		ch, ports, seq := tracker.Current()
		for {
			err := sendServiceUpdate(s, priv, name, ports, seq, addr)
			if err == nil {
				break
			}
			if handshakeStatus(err, 5) {
				logger.Printf("agent[%s] node %s does not support service readiness; keeping legacy announcements", name, addr)
				return
			}
			if ctx.Err() != nil {
				return
			}
			logger.Printf("agent[%s] readiness update to %s failed: %v", name, addr, err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
			ch, ports, seq = tracker.Current()
		}
		select {
		case <-ctx.Done():
			return
		case <-ch:
		}
	}
}
