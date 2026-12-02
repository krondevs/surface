package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestStatsReporterRoleAndContribution(t *testing.T) {
	var got StatsSample
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decode: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true,"observed_ip":"198.51.100.7","ip_source":"observed"}`)
	}))
	defer server.Close()

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	meter := NewTrafficMeter()
	meter.Add(TrafficExitServed, true, 100)
	meter.Add(TrafficExitServed, false, 200)
	settings := &Settings{
		StatsEnabled:         true,
		StatsURLs:            []string{server.URL},
		StatsIntervalSeconds: 120,
	}
	reporter := NewRoleStatsReporter(settings, log.New(io.Discard, "", 0), priv, "client", meter, nil)
	if err := reporter.send(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got.Role != "client" {
		t.Fatalf("role = %q", got.Role)
	}
	if got.V != statsContributorVersion {
		t.Fatalf("version = %d", got.V)
	}
	if got.Counters.ExitServedIngress != 100 || got.Counters.ExitServedEgress != 200 {
		t.Fatalf("served counters = %+v", got.Counters)
	}
	if got.Counters.Ingress != 0 || got.Counters.Egress != 0 {
		t.Fatalf("served bytes must not be double-counted: %+v", got.Counters)
	}
}

func TestNodeStatsSampleOmitsNewFields(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sample := StatsSample{
		V:               1,
		NodeID:          PublicKeyString(priv.Public().(ed25519.PublicKey)),
		SessionID:       "s",
		Seq:             1,
		IntervalSeconds: 60,
		Counters:        TrafficCounters{Ingress: 10, Egress: 20},
	}
	if err := signStatsSample(priv, &sample); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(&sample)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if strings.Contains(text, `"role"`) || strings.Contains(text, "exit_served") {
		t.Fatalf("node sample is not backwards-compatible: %s", text)
	}
}

func TestStatsReporterSendAndFallback(t *testing.T) {
	var primaryCalls, fallbackCalls int32
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&primaryCalls, 1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer primary.Close()
	fallback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&fallbackCalls, 1)
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("unexpected request: %s %s", r.Method, r.Header.Get("Content-Type"))
		}
		var sample StatsSample
		if err := json.NewDecoder(r.Body).Decode(&sample); err != nil {
			t.Errorf("decode sample: %v", err)
		}
		if sample.NodeID == "" || sample.Sig == "" || sample.SessionID == "" {
			t.Errorf("incomplete sample: %+v", sample)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true,"observed_ip":"198.51.100.7","ip_source":"observed"}`)
	}))
	defer fallback.Close()

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	meter := NewTrafficMeter()
	meter.Add(TrafficSurface, true, 10)
	meter.Add(TrafficSurface, false, 20)
	node := &Node{stats: meter}
	settings := &Settings{
		StatsEnabled:         true,
		StatsNickname:        "alice",
		StatsURLs:            []string{primary.URL, fallback.URL},
		StatsIntervalSeconds: 60,
	}
	reporter := NewStatsReporter(node, settings, log.New(io.Discard, "", 0), priv)
	if err := reporter.send(context.Background()); err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt32(&primaryCalls) != 1 || atomic.LoadInt32(&fallbackCalls) != 1 {
		t.Fatalf("unexpected calls primary=%d fallback=%d", primaryCalls, fallbackCalls)
	}
	if reporter.lastObservedIP != "198.51.100.7" {
		t.Fatalf("observed IP = %q", reporter.lastObservedIP)
	}
	if reporter.seq != 1 {
		t.Fatalf("seq = %d", reporter.seq)
	}
}
