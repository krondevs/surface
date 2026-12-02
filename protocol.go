package main

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Stream protocol v2. A v2 request starts with a 0x00 marker, which v1
// (host-length-prefixed) requests can never produce because host length 0 is
// invalid. This lets new nodes keep serving legacy v1 clearnet clients.
const (
	streamV2Marker    byte = 0
	streamVersion2    byte = 2
	streamVersion3    byte = 3
	streamTypeConnect byte = 2
	streamTypeExitCtl byte = 1
)

const (
	respOK              byte = 0
	respNotFound        byte = 1
	respE2EUnavailable  byte = 2
	respBadRequest      byte = 3
	respExitUnavailable byte = 4
)

const e2eVersion1 byte = 1

// writeRequestHeaderV2 writes a v2 connect request.
func writeRequestHeaderV2(w io.Writer, host string, port int) error {
	host = NormalizeHost(host)
	if len(host) == 0 || len(host) > 255 {
		return errors.New("invalid host length")
	}
	buf := make([]byte, 0, 4+len(host)+2)
	buf = append(buf, streamV2Marker, streamVersion2, streamTypeConnect, byte(len(host)))
	buf = append(buf, host...)
	buf = append(buf, byte(port>>8), byte(port))
	_, err := w.Write(buf)
	return err
}

// streamRequest is the decoded prefix of a client stream. Version 3 carries
// an in-band exit-control message instead of a connect target.
type streamRequest struct {
	Host           string
	Port           int
	V2             bool
	Version        byte
	IsControl      bool
	ControlEnabled bool
}

type exitControlMessage struct {
	ServeExit bool `json:"serve_exit"`
}

// readRequestEx reads either a v1, v2 or v3 (exit control) request.
func readRequestEx(r io.Reader) (streamRequest, error) {
	var first [1]byte
	if _, err := io.ReadFull(r, first[:]); err != nil {
		return streamRequest{}, err
	}
	if first[0] != streamV2Marker {
		host, port, err := readHostPortWithLen(r, int(first[0]))
		return streamRequest{Host: host, Port: port, Version: 1}, err
	}
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return streamRequest{Version: streamV2Marker}, err
	}
	switch hdr[0] {
	case streamVersion2:
		if hdr[1] != streamTypeConnect {
			return streamRequest{Version: streamVersion2}, errors.New("unsupported request type")
		}
		host, port, err := readHostPort(r)
		return streamRequest{Host: host, Port: port, V2: true, Version: streamVersion2}, err
	case streamVersion3:
		if hdr[1] != streamTypeExitCtl {
			return streamRequest{Version: streamVersion3}, errors.New("unsupported control type")
		}
		var lenBuf [2]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return streamRequest{Version: streamVersion3, IsControl: true}, err
		}
		size := int(binary.BigEndian.Uint16(lenBuf[:]))
		if size <= 0 || size > 4096 {
			return streamRequest{Version: streamVersion3, IsControl: true}, errors.New("invalid control payload size")
		}
		raw := make([]byte, size)
		if _, err := io.ReadFull(r, raw); err != nil {
			return streamRequest{Version: streamVersion3, IsControl: true}, err
		}
		var msg exitControlMessage
		if err := json.Unmarshal(raw, &msg); err != nil {
			return streamRequest{Version: streamVersion3, IsControl: true}, fmt.Errorf("invalid control payload: %w", err)
		}
		return streamRequest{Version: streamVersion3, IsControl: true, ControlEnabled: msg.ServeExit}, nil
	default:
		return streamRequest{}, errors.New("unsupported stream version")
	}
}

// readRequest reads either a v1 or v2 request and reports whether it was v2.
func readRequest(r io.Reader) (string, int, bool, error) {
	req, err := readRequestEx(r)
	return req.Host, req.Port, req.V2, err
}

// writeExitControl writes the in-band exit state message used to toggle
// serving without reconnecting.
func writeExitControl(w io.Writer, enabled bool) error {
	raw, err := json.Marshal(exitControlMessage{ServeExit: enabled})
	if err != nil {
		return err
	}
	if len(raw) > 4096 {
		return errors.New("exit control payload too large")
	}
	buf := make([]byte, 0, 4+len(raw))
	buf = append(buf, streamV2Marker, streamVersion3, streamTypeExitCtl, byte(len(raw)>>8), byte(len(raw)))
	buf = append(buf, raw...)
	_, err = w.Write(buf)
	return err
}

// readHostPort reads a host-length-prefixed host and a 16-bit port.
func readHostPort(r io.Reader) (string, int, error) {
	var lenBuf [1]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return "", 0, err
	}
	return readHostPortWithLen(r, int(lenBuf[0]))
}

func readHostPortWithLen(r io.Reader, n int) (string, int, error) {
	if n == 0 {
		return "", 0, errors.New("invalid host length")
	}
	buf := make([]byte, n+2)
	if _, err := io.ReadFull(r, buf); err != nil {
		return "", 0, err
	}
	host := string(buf[:n])
	port := int(binary.BigEndian.Uint16(buf[n:]))
	return host, port, nil
}

// writeResponseHeader writes the node's response to a v2 request.
func writeResponseHeader(w io.Writer, status byte, e2e bool, pub ed25519.PublicKey, version byte) error {
	buf := []byte{status}
	if status == respOK {
		var flags byte
		if e2e {
			flags |= 1
		}
		buf = append(buf, flags)
		if e2e {
			if len(pub) != ed25519.PublicKeySize {
				return errors.New("invalid agent public key")
			}
			buf = append(buf, pub...)
			buf = append(buf, version)
		}
	}
	_, err := w.Write(buf)
	return err
}

// readResponseHeader parses the node's response to a v2 request.
func readResponseHeader(r io.Reader) (byte, bool, ed25519.PublicKey, byte, error) {
	var b [1]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, false, nil, 0, err
	}
	status := b[0]
	if status != respOK {
		return status, false, nil, 0, nil
	}
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, false, nil, 0, err
	}
	e2e := b[0]&1 != 0
	if !e2e {
		return status, false, nil, 0, nil
	}
	pub := make([]byte, ed25519.PublicKeySize)
	if _, err := io.ReadFull(r, pub); err != nil {
		return 0, false, nil, 0, err
	}
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, false, nil, 0, err
	}
	return status, true, ed25519.PublicKey(pub), b[0], nil
}
