package main

import (
	"encoding/json"
	"log"
	"net/http"
	"time"
)

func startHealthServer(listen string, node *Node, logger *log.Logger) {
	handler := http.NewServeMux()
	handler.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		var online int64
		var err error
		if node.directory != nil {
			online = int64(node.directory.Count())
		} else {
			online, err = node.registry.CountOnlineServices()
		}
		verifiedPeers, peerErr := node.registry.CountPeers(true)
		status := "success"
		message := "ok"
		if err != nil {
			status = "error"
			message = err.Error()
		} else if peerErr != nil {
			status = "error"
			message = peerErr.Error()
		}
		peerDrops := uint64(0)
		if node.peers != nil {
			peerDrops = node.peers.callbackDrops.Load()
		}
		payload := map[string]any{
			"status":  status,
			"message": message,
			"data": map[string]any{
				"services_online":         online,
				"agents":                  node.sessions.CountByRole("agent"),
				"clients":                 node.sessions.CountByRole("client"),
				"exit_clients":            node.sessions.CountExitCapable(),
				"peers_verified":          verifiedPeers,
				"rejected_connections":    node.counters.rejectedConnections.Load(),
				"rejected_streams":        node.counters.rejectedStreams.Load(),
				"rejected_agents":         node.counters.rejectedAgents.Load(),
				"peer_callbacks_dropped":  peerDrops,
				"request_header_timeouts": node.counters.headerTimeouts.Load(),
				"time":                    time.Now().UTC().Format(time.RFC3339),
			},
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(payload)
	})
	server := &http.Server{
		Addr:              listen,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}
	logger.Printf("health server on %s", listen)
	if err := server.ListenAndServe(); err != nil {
		logger.Printf("health server stopped: %v", err)
	}
}
