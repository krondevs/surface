package main

import (
	"context"
	"errors"
	"log"
	"math/rand"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var errNoClientExit = errors.New("no client exit available")

type ClientExitPool struct {
	settings *Settings
	sessions *SessionManager
	logger   *log.Logger

	allowed map[string]bool
	denied  map[string]bool

	mu       sync.Mutex
	failures map[string]time.Time
	rr       atomic.Uint64
}

func NewClientExitPool(s *Settings, sessions *SessionManager, logger *log.Logger) *ClientExitPool {
	p := &ClientExitPool{
		settings: s,
		sessions: sessions,
		logger:   logger,
		allowed:  map[string]bool{},
		denied:   map[string]bool{},
		failures: map[string]time.Time{},
	}
	for _, raw := range s.ClientExitAllowedKeys {
		if pub, err := ParsePublicKey(raw); err == nil {
			p.allowed[PublicKeyString(pub)] = true
		}
	}
	for _, raw := range s.ClientExitDeniedKeys {
		if pub, err := ParsePublicKey(raw); err == nil {
			p.denied[PublicKeyString(pub)] = true
		}
	}
	return p
}

func (p *ClientExitPool) Count() int {
	if p == nil || p.sessions == nil {
		return 0
	}
	return p.sessions.CountExitCapable()
}

// SetEnabled updates the exit capability of every connected session that
// belongs to the given public key. It is used by the in-band toggle.
func (p *ClientExitPool) SetEnabled(publicKey string, enabled bool) {
	if p == nil || p.sessions == nil {
		return
	}
	for _, session := range p.sessions.Snapshot() {
		if session.PublicKey == publicKey && session.ExitCaps != nil {
			session.ExitEnabled.Store(enabled)
		}
	}
	if p.logger != nil {
		p.logger.Printf("client exit state key=%s enabled=%t", shortPublicKey(publicKey), enabled)
	}
}

func (p *ClientExitPool) Remove(sessionID string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	delete(p.failures, sessionID)
	p.mu.Unlock()
}

func shortPublicKey(key string) string {
	key = strings.TrimPrefix(key, "ed25519:")
	if len(key) > 12 {
		return key[:12]
	}
	return key
}

func (p *ClientExitPool) maxStreams(session *Session) int {
	max := p.settings.ClientExitMaxStreams
	if max <= 0 {
		max = 32
	}
	if session != nil && session.ExitCaps != nil && session.ExitCaps.maxStreams() < max {
		max = session.ExitCaps.maxStreams()
	}
	if max < 1 {
		max = 1
	}
	return max
}

func (p *ClientExitPool) candidates(requester *Session) []*Session {
	if p == nil || p.sessions == nil {
		return nil
	}
	excludeRequester := p.settings.effectiveClientExitExcludeRequester()
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()

	out := make([]*Session, 0, 8)
	for _, session := range p.sessions.Snapshot() {
		if session == nil || session.Mux == nil || session.ExitCaps == nil {
			continue
		}
		if session.Role != "client" && session.Role != "agent" {
			continue
		}
		if !session.ExitEnabled.Load() {
			continue
		}
		if excludeRequester && requester != nil && session.ID == requester.ID {
			continue
		}
		if len(p.allowed) > 0 && !p.allowed[session.PublicKey] {
			continue
		}
		if p.denied[session.PublicKey] {
			continue
		}
		if session.ExitInflight.Load() >= int64(p.maxStreams(session)) {
			continue
		}
		if until, ok := p.failures[session.ID]; ok && now.Before(until) {
			continue
		}
		out = append(out, session)
	}
	if len(out) < 2 {
		return out
	}
	switch p.settings.effectiveClientExitStrategy() {
	case "random":
		rand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	default:
		start := int((p.rr.Add(1) - 1) % uint64(len(out)))
		out = append(out[start:], out[:start]...)
	}
	return out
}

// Dial tries healthy exit peers in order and returns the first successful
// reverse stream. The caller should fall back to the node's own exit.
func (p *ClientExitPool) Dial(ctx context.Context, requester *Session, host string, port int) (net.Conn, error) {
	candidates := p.candidates(requester)
	if len(candidates) == 0 {
		return nil, errNoClientExit
	}
	var lastErr error
	for _, session := range candidates {
		conn, err := p.dialOne(ctx, session, host, port)
		if err == nil {
			if p.logger != nil {
				p.logger.Printf("exit via client key=%s", shortPublicKey(session.PublicKey))
			}
			return conn, nil
		}
		lastErr = err
		p.markFailure(session.ID)
		if p.logger != nil {
			p.logger.Printf("client exit key=%s failed: %v", shortPublicKey(session.PublicKey), err)
		}
	}
	if lastErr == nil {
		lastErr = errNoClientExit
	}
	return nil, lastErr
}

func (p *ClientExitPool) dialOne(ctx context.Context, session *Session, host string, port int) (net.Conn, error) {
	if session == nil || session.Mux == nil {
		return nil, errNoClientExit
	}
	session.ExitInflight.Add(1)
	defer session.ExitInflight.Add(-1)

	stream, err := openStreamWithTimeout(session.Mux, 10*time.Second)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(30 * time.Second)
	if ctx != nil {
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
	}
	stream.SetDeadline(deadline)
	if err := writeExitRequest(stream, host, port); err != nil {
		stream.Close()
		return nil, err
	}
	status, err := readExitStatus(stream)
	if err != nil {
		stream.Close()
		return nil, err
	}
	if status != exitStatusOK {
		stream.Close()
		switch status {
		case exitStatusBlocked:
			return nil, errExitBlocked
		case exitStatusDisabled:
			return nil, errExitDisabled
		case exitStatusBusy:
			return nil, errExitBusy
		default:
			return nil, errors.New("exit peer could not connect")
		}
	}
	stream.SetDeadline(time.Time{})
	return stream, nil
}

func (p *ClientExitPool) markFailure(sessionID string) {
	cooldown := time.Duration(p.settings.ClientExitCooldownSeconds) * time.Second
	if cooldown <= 0 {
		cooldown = 30 * time.Second
	}
	p.mu.Lock()
	p.failures[sessionID] = time.Now().Add(cooldown)
	if len(p.failures) > 1024 {
		now := time.Now()
		for id, until := range p.failures {
			if now.After(until) {
				delete(p.failures, id)
			}
		}
	}
	p.mu.Unlock()
}
