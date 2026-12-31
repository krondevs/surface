package main

import (
	"io"
	"log"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func newTestDiscovery(t *testing.T) *PeerDiscovery {
	t.Helper()
	dir := t.TempDir()
	s := defaultSettings()
	s.PeerAllowPrivate = true
	s.PeerMax = 10
	s.PeerKeyFile = filepath.Join(dir, "peer.key")
	s.PeerCacheFile = filepath.Join(dir, "peers.json")
	s.SeedNodes = []string{}
	s.NodeAddr = ""
	s.NodeAddrs = nil
	d, err := NewPeerDiscovery(s, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestPeerGossipDoesNotRefreshLastSeen(t *testing.T) {
	d := newTestDiscovery(t)
	peer := PeerInfo{PublicKey: publicKeyForTest(), Address: "127.0.0.1:9253", Source: "gossip"}
	d.addPeer(peer, false)
	old := time.Now().Add(-48 * time.Hour)
	d.mu.Lock()
	for k, p := range d.peers {
		p.LastSeen = old
		d.peers[k] = p
	}
	d.mu.Unlock()

	// Seeing the peer again through gossip must not bump LastSeen.
	d.addPeer(peer, false)
	snap := d.Snapshot()
	if len(snap) != 1 {
		t.Fatalf("got %d peers, want 1", len(snap))
	}
	if snap[0].LastSeen.After(old.Add(time.Second)) {
		t.Fatalf("gossip refreshed LastSeen: got %v, want %v", snap[0].LastSeen, old)
	}

	// Only a direct successful contact refreshes it.
	d.recordSuccess(peer.Address)
	snap = d.Snapshot()
	if !snap[0].LastSeen.After(old.Add(time.Hour)) {
		t.Fatalf("recordSuccess did not refresh LastSeen: %v", snap[0].LastSeen)
	}
}

func TestPeerFailureQuarantineAndRemoval(t *testing.T) {
	d := newTestDiscovery(t)
	peer := PeerInfo{PublicKey: publicKeyForTest(), Address: "127.0.0.1:9253", Source: "gossip"}
	d.addPeer(peer, false)
	var removed atomic.Int32
	d.SubscribeRemove(func(addr string) {
		if addr == peer.Address {
			removed.Add(1)
		}
	})

	d.recordFailure(peer.Address)
	d.recordFailure(peer.Address)
	if got := len(d.Snapshot()); got != 1 {
		t.Fatalf("peer removed before threshold: %d", got)
	}
	if !d.quarantined(peer.Address) {
		t.Fatal("peer should be quarantined after failure")
	}
	// Gossip cannot resurrect a quarantined peer.
	d.addPeer(peer, false)
	if got := len(d.Snapshot()); got != 1 {
		t.Fatalf("unexpected peer count: %d", got)
	}
	d.recordFailure(peer.Address)
	if got := len(d.Snapshot()); got != 0 {
		t.Fatalf("peer not removed after repeated failures: %d", got)
	}
	deadline := time.Now().Add(time.Second)
	for removed.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if removed.Load() == 0 {
		t.Fatal("remove callback was not invoked")
	}
	d.addPeer(peer, false)
	if got := len(d.Snapshot()); got != 0 {
		t.Fatalf("quarantined peer re-added: %d", got)
	}
	// After the quarantine expires a fresh probe is allowed.
	d.mu.Lock()
	d.quarantine[peer.Address] = time.Now().Add(-time.Second)
	d.mu.Unlock()
	d.addPeer(peer, false)
	if got := len(d.Snapshot()); got != 1 {
		t.Fatalf("peer not re-added after quarantine expiry: %d", got)
	}
}

func TestPeerDenylistBlocksDiscoveryAndDialer(t *testing.T) {
	d := newTestDiscovery(t)
	denied := "127.0.0.1:9253"
	d.settings.PeerDenylist = []string{denied}
	d.addPeer(PeerInfo{PublicKey: publicKeyForTest(), Address: denied, Source: "gossip"}, false)
	if got := len(d.Snapshot()); got != 0 {
		t.Fatalf("denied peer was added: %d", got)
	}

	priv, err := LoadOrCreateKey(filepath.Join(t.TempDir(), "client.key"))
	if err != nil {
		t.Fatal(err)
	}
	s := defaultSettings()
	s.PeerAllowPrivate = true
	s.PeerDenylist = []string{denied}
	s.NodeAddrs = []string{denied, "127.0.0.1:9254"}
	dialer := NewMultiNodeDialer(s, priv, log.New(io.Discard, "", 0))
	dialer.mu.RLock()
	_, hasDenied := dialer.nodes[denied]
	_, hasAllowed := dialer.nodes["127.0.0.1:9254"]
	dialer.mu.RUnlock()
	if hasDenied || !hasAllowed {
		t.Fatalf("denylist not applied: denied=%t allowed=%t", hasDenied, hasAllowed)
	}
	if !dialer.RemovePeer("127.0.0.1:9254") {
		t.Fatal("RemovePeer returned false")
	}
	if dialer.hasNode("127.0.0.1:9254") {
		t.Fatal("node still present after RemovePeer")
	}
	dialer.AddInitialPeer("127.0.0.1:9255")
	dialer.AddInitialPeer(denied)
	if !dialer.hasNode("127.0.0.1:9255") {
		t.Fatal("AddInitialPeer should accept allowed address")
	}
	if dialer.hasNode(denied) {
		t.Fatal("AddInitialPeer accepted denied address")
	}
}
