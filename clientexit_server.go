package main

import (
	"context"
	"errors"
	"log"
	"net"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"
)

// ExitServer accepts reverse streams from a node and performs the clearnet
// connection on behalf of another client.
type ExitServer struct {
	settings *Settings
	dialer   *InternetDialer
	logger   *log.Logger
	meter    *TrafficMeter
	enabled  atomic.Bool
	active   atomic.Int64
	streams  atomic.Uint64
	onChange func(bool)
}

func NewExitServer(s *Settings, dialer *InternetDialer, meter *TrafficMeter, logger *log.Logger) *ExitServer {
	e := &ExitServer{
		settings: s,
		dialer:   dialer,
		logger:   logger,
		meter:    meter,
	}
	e.enabled.Store(s.ServeExit)
	return e
}

func (e *ExitServer) SetOnChange(fn func(bool)) {
	e.onChange = fn
}

func (e *ExitServer) Enabled() bool {
	return e != nil && e.enabled.Load()
}

func (e *ExitServer) SetEnabled(enabled bool) {
	if e == nil {
		return
	}
	e.enabled.Store(enabled)
	if e.onChange != nil {
		e.onChange(enabled)
	}
}

func (e *ExitServer) Active() int64 {
	if e == nil {
		return 0
	}
	return e.active.Load()
}

func (e *ExitServer) TotalStreams() uint64 {
	if e == nil {
		return 0
	}
	return e.streams.Load()
}

// serve accepts reverse exit streams until the yamux session closes.
func (e *ExitServer) serve(ctx context.Context, mux *yamux.Session) {
	if e == nil || mux == nil {
		return
	}
	max := e.settings.ServeExitMaxStreams
	if max <= 0 {
		max = 16
	}
	sem := make(chan struct{}, max)
	for {
		stream, err := mux.Accept()
		if err != nil {
			return
		}
		select {
		case <-ctx.Done():
			stream.Close()
			return
		default:
		}
		select {
		case sem <- struct{}{}:
			go func() {
				defer func() { <-sem }()
				e.handle(stream)
			}()
		default:
			go rejectExitStream(stream, exitStatusBusy)
		}
	}
}

func rejectExitStream(stream net.Conn, status byte) {
	defer stream.Close()
	stream.SetDeadline(time.Now().Add(2 * time.Second))
	_, _, _ = readExitRequest(stream)
	_ = writeExitStatus(stream, status)
}

func (e *ExitServer) handle(stream net.Conn) {
	defer stream.Close()
	if e == nil {
		return
	}
	stream.SetDeadline(time.Now().Add(30 * time.Second))
	host, port, err := readExitRequest(stream)
	if err != nil {
		return
	}
	e.streams.Add(1)
	e.active.Add(1)
	defer e.active.Add(-1)

	if !e.enabled.Load() {
		_ = writeExitStatus(stream, exitStatusDisabled)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	upstream, err := dialExitChecked(ctx, e.dialer, host, port,
		e.settings.ServeExitAllowPrivate, e.settings.ServeExitAllowOnion)
	if err != nil {
		switch {
		case errors.Is(err, errExitBlocked):
			_ = writeExitStatus(stream, exitStatusBlocked)
		default:
			_ = writeExitStatus(stream, exitStatusDialFail)
		}
		return
	}
	stream.SetDeadline(time.Time{})
	if err := writeExitStatus(stream, exitStatusOK); err != nil {
		upstream.Close()
		return
	}
	pipeMeteredIdle(stream, upstream, e.meter, TrafficExitServed, e.settings.streamIdleTimeout())
}
