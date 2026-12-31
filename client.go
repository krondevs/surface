package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"log"
	"time"
)

func runClient(ctx context.Context, s *Settings, logger *log.Logger) error {
	discovery, err := NewPeerDiscovery(s, logger)
	if err != nil {
		return err
	}
	if discovery != nil {
		go discovery.Run(ctx)
	}
	return runClientWithDiscovery(ctx, s, logger, discovery)
}

func runClientWithDiscovery(ctx context.Context, s *Settings, logger *log.Logger, discovery *PeerDiscovery) error {
	if err := ensureClientCert(s); err != nil {
		return err
	}
	priv, err := LoadOrCreateKey(s.ClientKeyFile)
	if err != nil {
		return err
	}
	logger.Printf("client public key: %s", PublicKeyString(priv.Public().(ed25519.PublicKey)))
	if len(s.effectiveNodeAddrs()) == 0 {
		return errors.New("client requires node_addr or node_addrs")
	}

	dialer := NewMultiNodeDialer(s, priv, logger)
	exitDialer, err := NewInternetDialer(s.DNServers, "", s.OnionProxy, s.I2PProxy, false, logger)
	if err != nil {
		return err
	}
	clientMeter := s.Meter
	if clientMeter == nil {
		clientMeter = NewTrafficMeter()
	}
	exitServer := NewExitServer(s, exitDialer, clientMeter, logger)
	exitServer.SetOnChange(dialer.BroadcastExitState)
	dialer.SetExitServer(exitServer)
	role := s.Role
	if role == "" {
		role = "client"
	}
	statsReporter := NewRoleStatsReporter(s, logger, priv, role, clientMeter, dialer)
	if discovery != nil {
		for _, peer := range discovery.Snapshot() {
			dialer.AddInitialPeer(peer.Address)
		}
		discovery.Subscribe(func(peer PeerInfo) {
			dialer.AddPeer(peer.Address)
		})
		discovery.SubscribeRemove(func(addr string) {
			dialer.RemovePeer(addr)
		})
	}

	sessionCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	dialerDone := make(chan struct{})
	go func() {
		defer close(dialerDone)
		dialer.Run(sessionCtx)
	}()
	go statsReporter.Run(sessionCtx)

	control, err := NewControlServer(s, logger)
	if err != nil {
		logger.Printf("control API disabled: %v", err)
		control = nil
	}
	if control != nil {
		control.SetExitHandler(func(enabled bool) error {
			if err := patchSettingsFile(s.ConfigPath, "serve_exit", enabled); err != nil {
				return err
			}
			s.ServeExit = enabled
			exitServer.SetEnabled(enabled)
			return nil
		})
		control.SetStatusProvider(func() ControlStatus {
			pub := priv.Public().(ed25519.PublicKey)
			id := PublicKeyString(pub)
			lastReport, statsOK := statsReporter.Status()
			lastReportText := ""
			if !lastReport.IsZero() {
				lastReportText = lastReport.UTC().Format(time.RFC3339)
			}
			return ControlStatus{
				Role:              s.Role,
				StatsID:           id,
				StatsName:         DeriveName(pub),
				StatsURL:          statsProfileURL(s.Role, id),
				ServeExit:         exitServer.Enabled(),
				ExitActiveStreams: exitServer.Active(),
				ExitStreams:       exitServer.TotalStreams(),
				Traffic:           clientMeter.Snapshot(),
				NodesConnected:    dialer.ConnectedNodes(),
				ExitNodes:         dialer.ExitNodes(),
				LastStatsReport:   lastReportText,
				StatsOK:           statsOK,
			}
		})
		go func() {
			if err := control.Run(sessionCtx); err != nil {
				logger.Printf("control API stopped: %v", err)
			}
		}()
	}

	for {
		proxy := NewProxyServer(s.ProxyListen, dialer, logger, clientMeter)
		err := proxy.Start(sessionCtx)
		if ctx.Err() != nil {
			break
		}
		logger.Printf("client session ended: %v", err)
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
		}
	}
	cancel()
	<-dialerDone
	return nil
}
