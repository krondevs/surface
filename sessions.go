package main

import (
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"
)

type Session struct {
	ID        string
	PublicKey string
	Name      string
	Role      string
	E2E       bool
	Conn      net.Conn
	Mux       *yamux.Session
	CreatedAt time.Time

	// Client/agent exit sharing.
	ExitCaps     *ClientExitCaps
	ExitEnabled  atomic.Bool
	ExitInflight atomic.Int64

	// Agent readiness extension (nil/false for legacy agents).
	readiness     bool
	declaredPorts map[int]struct{}
	readinessMu   sync.Mutex
	readinessSeq  uint64

	streamSem chan struct{}
}

func (s *Session) initStreams(max int) {
	if s == nil || max <= 0 {
		return
	}
	s.streamSem = make(chan struct{}, max)
}

func (s *Session) tryAcquireStream() bool {
	if s == nil {
		return false
	}
	return tryAcquireSem(s.streamSem)
}

func (s *Session) releaseStream() {
	if s == nil {
		return
	}
	releaseSem(s.streamSem)
}

type SessionManager struct {
	mu       sync.RWMutex
	sessions map[string]*Session
}

func NewSessionManager() *SessionManager {
	return &SessionManager{sessions: map[string]*Session{}}
}

func (m *SessionManager) Add(s *Session) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[s.ID] = s
}

func (m *SessionManager) Remove(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, id)
}

func (m *SessionManager) Get(id string) (*Session, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s, ok := m.sessions[id]
	return s, ok
}

// FindLatestAgentByKey returns the most recently created live agent session
// for the given public key.
func (m *SessionManager) FindLatestAgentByKey(publicKey string) (*Session, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var best *Session
	for _, s := range m.sessions {
		if s.Role != "agent" || s.PublicKey != publicKey {
			continue
		}
		if best == nil || s.CreatedAt.After(best.CreatedAt) {
			best = s
		}
	}
	return best, best != nil
}

func (m *SessionManager) Snapshot() []*Session {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		out = append(out, s)
	}
	return out
}

func (m *SessionManager) CountByRole(role string) int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n := 0
	for _, s := range m.sessions {
		if s.Role == role {
			n++
		}
	}
	return n
}

// CountExitCapable returns how many connected sessions currently advertise
// and enable client/agent exit sharing.
func (m *SessionManager) CountExitCapable() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n := 0
	for _, s := range m.sessions {
		if s.ExitCaps != nil && s.ExitEnabled.Load() {
			n++
		}
	}
	return n
}

func (m *SessionManager) CloseAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.sessions {
		if s.Mux != nil {
			s.Mux.Close()
		}
		if s.Conn != nil {
			s.Conn.Close()
		}
	}
	m.sessions = map[string]*Session{}
}
