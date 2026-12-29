package main

import (
	"errors"
	"sort"
	"sync"
)

var errDirectoryFull = errors.New("online service directory is full")

type serviceKey struct {
	name string
	port int
}

// ActiveService is an entry in the node's in-memory resolvable directory. It
// only exists while the owning agent session is alive and the agent has
// declared the port ready (or the agent predates the readiness extension).
type ActiveService struct {
	Name        string
	VirtualPort int
	PublicKey   string
	SessionID   string
}

// ServiceDirectory is the hot resolution path: (name, port) -> live session.
// It is bounded by the number of online agents and MaxOnlineServices, never by
// the historical catalog stored on disk.
type ServiceDirectory struct {
	mu         sync.RWMutex
	byNamePort map[serviceKey]ActiveService
	bySession  map[string]map[serviceKey]struct{}
	max        int
}

func NewServiceDirectory(max int) *ServiceDirectory {
	return &ServiceDirectory{
		byNamePort: map[serviceKey]ActiveService{},
		bySession:  map[string]map[serviceKey]struct{}{},
		max:        max,
	}
}

// Replace atomically swaps the set of ready ports announced by a session. It
// returns errDirectoryFull without modifying anything if the resulting number
// of online services would exceed the configured cap.
func (d *ServiceDirectory) Replace(sessionID, name, publicKey string, ports []int) error {
	if d == nil {
		return nil
	}
	clean := make(map[int]struct{}, len(ports))
	for _, port := range ports {
		if port < 1 || port > 65535 {
			continue
		}
		clean[port] = struct{}{}
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	old := d.bySession[sessionID]
	next := make(map[serviceKey]struct{}, len(clean))
	added := 0
	for port := range clean {
		key := serviceKey{name: name, port: port}
		next[key] = struct{}{}
		if _, existed := d.byNamePort[key]; !existed {
			added++
		}
	}
	removed := 0
	for key := range old {
		if _, keep := next[key]; !keep {
			if cur, ok := d.byNamePort[key]; ok && cur.SessionID == sessionID {
				removed++
			}
		}
	}
	if d.max > 0 && len(d.byNamePort)-removed+added > d.max {
		return errDirectoryFull
	}

	// Drop stale keys for this session, but only if another session has not
	// already taken ownership of the same (name, port) after a reconnect.
	for key := range old {
		if _, keep := next[key]; keep {
			continue
		}
		if cur, ok := d.byNamePort[key]; ok && cur.SessionID == sessionID {
			delete(d.byNamePort, key)
		}
	}
	for port := range clean {
		key := serviceKey{name: name, port: port}
		if cur, ok := d.byNamePort[key]; ok && cur.SessionID != sessionID {
			if prev := d.bySession[cur.SessionID]; prev != nil {
				delete(prev, key)
			}
		}
		d.byNamePort[key] = ActiveService{
			Name:        name,
			VirtualPort: port,
			PublicKey:   publicKey,
			SessionID:   sessionID,
		}
	}
	d.bySession[sessionID] = next
	return nil
}

// RemoveSession drops every online entry owned by sessionID.
func (d *ServiceDirectory) RemoveSession(sessionID string) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for key := range d.bySession[sessionID] {
		if cur, ok := d.byNamePort[key]; ok && cur.SessionID == sessionID {
			delete(d.byNamePort, key)
		}
	}
	delete(d.bySession, sessionID)
}

func (d *ServiceDirectory) Lookup(name string, port int) (ActiveService, bool) {
	if d == nil {
		return ActiveService{}, false
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	svc, ok := d.byNamePort[serviceKey{name: name, port: port}]
	return svc, ok
}

func (d *ServiceDirectory) Count() int {
	if d == nil {
		return 0
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	return len(d.byNamePort)
}

// Ports returns a sorted copy of the online ports for a session (used by tests
// and diagnostics).
func (d *ServiceDirectory) Ports(sessionID string) []int {
	if d == nil {
		return nil
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	set := d.bySession[sessionID]
	out := make([]int, 0, len(set))
	for key := range set {
		out = append(out, key.port)
	}
	sort.Ints(out)
	return out
}
