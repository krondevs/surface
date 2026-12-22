package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestIsI2PName(t *testing.T) {
	cases := map[string]bool{
		"abc.i2p":         true,
		"ABC.I2P.":        true,
		"sub.abc.i2p":     true,
		"abc.b32.i2p":     true,
		"abc.surface":     false,
		"i2p":             false,
		"abc.i2p.surface": false,
		"abc.i2p.onion":   false,
		"i2p.example.com": false,
		"example.com":     false,
		"":                false,
	}
	for host, want := range cases {
		if got := IsI2PName(host); got != want {
			t.Errorf("IsI2PName(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestParseI2PProxy(t *testing.T) {
	for _, raw := range []string{"", "off", "none", "disabled"} {
		d, err := parseI2PProxy(raw)
		if err != nil || d != nil {
			t.Fatalf("parseI2PProxy(%q) = %v, %v; want nil, nil", raw, d, err)
		}
	}
	for _, c := range []struct{ in, want string }{
		{"http://127.0.0.1:4444", "http://127.0.0.1:4444"},
		{"127.0.0.1:4444", "http://127.0.0.1:4444"},
		{"socks5://127.0.0.1:4447", "socks5://127.0.0.1:4447"},
		{"socks5h://127.0.0.1:4447", "socks5://127.0.0.1:4447"},
	} {
		d, err := parseI2PProxy(c.in)
		if err != nil {
			t.Fatalf("parseI2PProxy(%q): %v", c.in, err)
		}
		if d.String() != c.want {
			t.Fatalf("parseI2PProxy(%q) = %q, want %q", c.in, d.String(), c.want)
		}
	}
	for _, bad := range []string{"ftp://127.0.0.1:21", "http://127.0.0.1", "socks5://127.0.0.1"} {
		if _, err := parseI2PProxy(bad); err == nil {
			t.Fatalf("parseI2PProxy(%q) should fail", bad)
		}
	}
}

func TestHTTPConnectI2PSendsHostnameToProxy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	got := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		got <- req.Host
		io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
	}()

	d, err := parseI2PProxy("http://" + ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := d.DialTarget(ctx, "abc.i2p", 80)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	conn.Close()

	select {
	case host := <-got:
		if host != "abc.i2p:80" {
			t.Fatalf("proxy received host %q, want abc.i2p:80", host)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for HTTP CONNECT request")
	}
}

func TestInternetDialerRoutesI2POnlyToI2PProxy(t *testing.T) {
	i2p := &recordingProxy{name: "i2p"}
	clearnet := &recordingProxy{name: "exit"}
	onion := &recordingProxy{name: "tor"}
	d := &InternetDialer{
		i2pProxy:   i2p,
		onionProxy: onion,
		proxy:      clearnet,
		logger:     log.New(io.Discard, "", 0),
	}

	conn, err := d.DialTarget("ABC.I2P.", 80)
	if err != nil {
		t.Fatalf("i2p dial: %v", err)
	}
	conn.Close()
	if got := i2p.snapshot(); len(got) != 1 || got[0] != "abc.i2p:80" {
		t.Fatalf("i2p calls = %v, want [abc.i2p:80]", got)
	}
	if got := clearnet.snapshot(); len(got) != 0 {
		t.Fatalf("clearnet calls = %v, want none", got)
	}
	if got := onion.snapshot(); len(got) != 0 {
		t.Fatalf("onion calls = %v, want none", got)
	}

	conn, err = d.DialTarget("Example.COM.", 443)
	if err != nil {
		t.Fatalf("clearnet dial: %v", err)
	}
	conn.Close()
	if got := clearnet.snapshot(); len(got) != 1 || got[0] != "example.com:443" {
		t.Fatalf("clearnet calls = %v, want [example.com:443]", got)
	}
	if got := i2p.snapshot(); len(got) != 1 {
		t.Fatalf("i2p calls = %v, want only the previous one", got)
	}
}

func TestInternetDialerI2PRequiresProxy(t *testing.T) {
	clearnet := &recordingProxy{name: "exit"}
	d := &InternetDialer{
		proxy:  clearnet,
		logger: log.New(io.Discard, "", 0),
	}
	if _, err := d.DialTarget("x.i2p", 80); !errors.Is(err, errI2PProxyRequired) {
		t.Fatalf("err = %v, want %v", err, errI2PProxyRequired)
	}
	if got := clearnet.snapshot(); len(got) != 0 {
		t.Fatalf("clearnet calls = %v, want none", got)
	}
}

func TestInternetDialerI2PDoesNotFallbackToClearnet(t *testing.T) {
	i2pErr := errors.New("i2p down")
	i2p := &recordingProxy{name: "i2p", err: i2pErr}
	clearnet := &recordingProxy{name: "exit"}
	d := &InternetDialer{
		i2pProxy: i2p,
		proxy:    clearnet,
		fallback: true,
		logger:   log.New(io.Discard, "", 0),
	}
	if _, err := d.DialTarget("x.i2p", 80); !errors.Is(err, i2pErr) {
		t.Fatalf("err = %v, want %v", err, i2pErr)
	}
	if got := clearnet.snapshot(); len(got) != 0 {
		t.Fatalf("clearnet calls = %v, want none", got)
	}
}

func TestDefaultAndValidateI2PProxy(t *testing.T) {
	if got := defaultSettings().I2PProxy; got != "http://127.0.0.1:4444" {
		t.Fatalf("default i2p_proxy = %q", got)
	}
	s := &Settings{}
	s.applyDefaults()
	if got := s.I2PProxy; got != "http://127.0.0.1:4444" {
		t.Fatalf("applied i2p_proxy = %q", got)
	}
	s = defaultSettings()
	s.I2PProxy = "ftp://127.0.0.1:21"
	if err := s.validate(); err == nil {
		t.Fatal("ftp i2p_proxy should fail validation")
	}
	for _, ok := range []string{"http://127.0.0.1:4444", "socks5://127.0.0.1:4447", "off"} {
		s.I2PProxy = ok
		if err := s.validate(); err != nil {
			t.Fatalf("%q i2p_proxy should validate: %v", ok, err)
		}
	}
}
