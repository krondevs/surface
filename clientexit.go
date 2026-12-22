package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	exitRequestMagic   byte = 0xEC
	exitRequestVersion byte = 1
	exitCapsMax             = 4096
	exitHostMax             = 255
)

const (
	exitStatusOK       byte = 0
	exitStatusDialFail byte = 1
	exitStatusBlocked  byte = 2
	exitStatusBusy     byte = 3
	exitStatusDisabled byte = 4
)

var (
	errExitBlocked  = errors.New("exit destination blocked")
	errExitDisabled = errors.New("exit serving disabled")
	errExitBusy     = errors.New("exit stream limit reached")
)

// ClientExitCaps is sent by a client or agent after the handshake to declare
// whether it is willing to serve clearnet exit streams.
type ClientExitCaps struct {
	V            int  `json:"v"`
	ServeExit    bool `json:"serve_exit"`
	MaxStreams   int  `json:"max_streams,omitempty"`
	AllowPrivate bool `json:"allow_private,omitempty"`
	AllowOnion   bool `json:"allow_onion,omitempty"`
}

func (c *ClientExitCaps) maxStreams() int {
	if c == nil || c.MaxStreams <= 0 {
		return 16
	}
	return c.MaxStreams
}

func writeClientExitCaps(w io.Writer, caps ClientExitCaps) error {
	if caps.V == 0 {
		caps.V = 1
	}
	raw, err := json.Marshal(caps)
	if err != nil {
		return err
	}
	if len(raw) == 0 || len(raw) > exitCapsMax {
		return errors.New("exit capabilities too large")
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(raw)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(raw)
	return err
}

func readClientExitCaps(r io.Reader) (*ClientExitCaps, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	size := int(binary.BigEndian.Uint16(hdr[:]))
	if size <= 0 || size > exitCapsMax {
		return nil, errors.New("invalid exit capabilities size")
	}
	raw := make([]byte, size)
	if _, err := io.ReadFull(r, raw); err != nil {
		return nil, err
	}
	var caps ClientExitCaps
	if err := json.Unmarshal(raw, &caps); err != nil {
		return nil, err
	}
	if caps.V != 1 {
		return nil, fmt.Errorf("unsupported exit capabilities version %d", caps.V)
	}
	if caps.MaxStreams <= 0 || caps.MaxStreams > 256 {
		caps.MaxStreams = 16
	}
	return &caps, nil
}

func writeExitRequest(w io.Writer, host string, port int) error {
	host = NormalizeHost(host)
	if len(host) == 0 || len(host) > exitHostMax {
		return errors.New("invalid exit host length")
	}
	if port < 1 || port > 65535 {
		return errors.New("invalid exit port")
	}
	buf := make([]byte, 0, 4+len(host)+2)
	buf = append(buf, exitRequestMagic, exitRequestVersion, 0, byte(len(host)))
	buf = append(buf, host...)
	buf = append(buf, byte(port>>8), byte(port))
	_, err := w.Write(buf)
	return err
}

func readExitRequest(r io.Reader) (string, int, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return "", 0, err
	}
	if hdr[0] != exitRequestMagic {
		return "", 0, errors.New("invalid exit request magic")
	}
	if hdr[1] != exitRequestVersion {
		return "", 0, fmt.Errorf("unsupported exit request version %d", hdr[1])
	}
	n := int(hdr[3])
	if n == 0 {
		return "", 0, errors.New("invalid exit host length")
	}
	buf := make([]byte, n+2)
	if _, err := io.ReadFull(r, buf); err != nil {
		return "", 0, err
	}
	host := NormalizeHost(string(buf[:n]))
	port := int(binary.BigEndian.Uint16(buf[n:]))
	if port < 1 || port > 65535 {
		return "", 0, errors.New("invalid exit port")
	}
	return host, port, nil
}

func writeExitStatus(w io.Writer, status byte) error {
	_, err := w.Write([]byte{status})
	return err
}

func readExitStatus(r io.Reader) (byte, error) {
	var b [1]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, err
	}
	return b[0], nil
}

// isBlockedExitIP reports whether an exit peer must not connect to this IP.
// It blocks loopback, private, link-local, CGNAT and other non-public ranges.
func isBlockedExitIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		// 0.0.0.0/8, 100.64.0.0/10 CGNAT, 192.0.0.0/24, 192.0.2.0/24,
		// 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24 and 240.0.0.0/4.
		if v4[0] == 0 {
			return true
		}
		if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
			return true
		}
		if v4[0] == 192 && v4[1] == 0 && (v4[2] == 0 || v4[2] == 2) {
			return true
		}
		if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
			return true
		}
		if v4[0] == 198 && v4[1] == 51 && v4[2] == 100 {
			return true
		}
		if v4[0] == 203 && v4[1] == 0 && v4[2] == 113 {
			return true
		}
		if v4[0] >= 240 {
			return true
		}
		ip = v4
	} else if v6 := ip.To16(); v6 != nil {
		// 2001:db8::/32 (documentation).
		if v6[0] == 0x20 && v6[1] == 0x01 && v6[2] == 0x0d && v6[3] == 0xb8 {
			return true
		}
	}
	return ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast()
}

// isLocalExitHostname rejects names that must never be resolved by an exit
// peer (LAN names, mDNS and SURFACE names).
func isLocalExitHostname(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" || strings.Contains(host, "%") {
		return true
	}
	for _, suffix := range []string{
		".surface", ".onion", ".i2p", ".localhost", ".local", ".internal",
		".home.arpa", ".lan", ".localdomain",
	} {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return host == "localhost"
}

// dialExitChecked resolves and validates every destination address before
// connecting. It deliberately bypasses exit_proxy so a remote proxy cannot
// reach the peer's private network on its behalf.
func dialExitChecked(ctx context.Context, d *InternetDialer, host string, port int, allowPrivate, allowOnion bool) (net.Conn, error) {
	if d == nil {
		return nil, errors.New("exit dialer unavailable")
	}
	host = NormalizeHost(host)
	if host == "" || len(host) > exitHostMax {
		return nil, errExitBlocked
	}
	if port < 1 || port > 65535 {
		return nil, errExitBlocked
	}
	if IsOnionName(host) {
		if !allowOnion || d.onionProxy == nil {
			return nil, errExitBlocked
		}
		return d.onionProxy.DialTarget(ctx, host, port)
	}
	if IsI2PName(host) {
		// .i2p is always resolved by the node's I2P proxy, never by an exit
		// peer's DNS resolver.
		return nil, errExitBlocked
	}
	if IsSurfaceName(host) {
		return nil, errExitBlocked
	}
	if isLocalExitHostname(host) && !allowPrivate {
		return nil, errExitBlocked
	}
	if ip := net.ParseIP(host); ip != nil {
		if !allowPrivate && isBlockedExitIP(ip) {
			return nil, errExitBlocked
		}
		return d.dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	}
	resolver := d.resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	addrs, err := resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, errors.New("no addresses resolved")
	}
	var lastErr error
	for _, addr := range addrs {
		if !allowPrivate && isBlockedExitIP(addr.IP) {
			lastErr = errExitBlocked
			continue
		}
		conn, err := d.dialer.DialContext(ctx, "tcp", net.JoinHostPort(addr.IP.String(), strconv.Itoa(port)))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errExitBlocked
	}
	return nil, lastErr
}

// openStreamWithTimeout opens a yamux stream without letting a stuck peer
// block the node forever.
func openStreamWithTimeout(mux interface{ Open() (net.Conn, error) }, timeout time.Duration) (net.Conn, error) {
	type result struct {
		conn net.Conn
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		conn, err := mux.Open()
		ch <- result{conn: conn, err: err}
	}()
	select {
	case res := <-ch:
		return res.conn, res.err
	case <-time.After(timeout):
		go func() {
			if res := <-ch; res.conn != nil {
				res.conn.Close()
			}
		}()
		return nil, errors.New("exit stream open timeout")
	}
}
