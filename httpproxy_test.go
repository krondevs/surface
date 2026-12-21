package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

type testDialFunc func(host string, port int) (net.Conn, error)

func (f testDialFunc) DialTarget(host string, port int) (net.Conn, error) {
	return f(host, port)
}

func startTestHTTPProxy(t *testing.T, dialer TargetDialer) string {
	t.Helper()
	addr := freeAddr(t)
	logger := log.New(io.Discard, "", 0)
	proxy := NewProxyServer(addr, dialer, logger, NewTrafficMeter())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = proxy.Start(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(time.Second):
		}
	})
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			conn.Close()
			return addr
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("proxy did not start on %s", addr)
	return ""
}

func sendProxyRequest(t *testing.T, addr, rawRequest string, method string) (*http.Response, string) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, rawRequest); err != nil {
		t.Fatal(err)
	}
	req := &http.Request{Method: method}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(body)
}

func TestHTTPProxyPort80DialFailureReturnsHTMLPage(t *testing.T) {
	addr := startTestHTTPProxy(t, testDialFunc(func(host string, port int) (net.Conn, error) {
		return nil, errors.New("lookup missing.surface: no such host")
	}))

	resp, body := sendProxyRequest(t, addr,
		"GET http://missing.surface/ HTTP/1.1\r\nHost: missing.surface\r\nConnection: close\r\n\r\n",
		http.MethodGet)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("Content-Type = %q, want text/html", ct)
	}
	for _, want := range []string{
		"This website is unavailable right now",
		"Este sitio web no está disponible en este momento",
		"Internet connection is working",
		"missing.surface",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("body missing %q", want)
		}
	}
}

func TestHTTPProxyPort80OriginClosesReturnsHTMLPage(t *testing.T) {
	addr := startTestHTTPProxy(t, testDialFunc(func(host string, port int) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			_, _ = http.ReadRequest(bufio.NewReader(server))
			// Close without writing any response, like a dead origin service.
		}()
		return client, nil
	}))

	resp, body := sendProxyRequest(t, addr,
		"GET http://dead.surface/ HTTP/1.1\r\nHost: dead.surface\r\nConnection: close\r\n\r\n",
		http.MethodGet)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
	if !strings.Contains(body, "dead.surface") ||
		!strings.Contains(body, "Origin service is not responding") {
		t.Fatalf("unexpected body: %.200s", body)
	}
}

func TestHTTPProxyPort80SuccessIsUnchanged(t *testing.T) {
	addr := startTestHTTPProxy(t, testDialFunc(func(host string, port int) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			req, err := http.ReadRequest(bufio.NewReader(server))
			if err != nil {
				return
			}
			if req.URL.Path != "/hello" {
				return
			}
			_, _ = io.WriteString(server,
				"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nHELLO")
		}()
		return client, nil
	}))

	resp, body := sendProxyRequest(t, addr,
		"GET http://ok.surface/hello HTTP/1.1\r\nHost: ok.surface\r\nConnection: close\r\n\r\n",
		http.MethodGet)
	if resp.StatusCode != http.StatusOK || body != "HELLO" {
		t.Fatalf("status=%d body=%q, want 200 HELLO", resp.StatusCode, body)
	}
}

func TestHTTPProxyPort80HEADFailureHasHeadersWithoutBody(t *testing.T) {
	addr := startTestHTTPProxy(t, testDialFunc(func(host string, port int) (net.Conn, error) {
		return nil, errors.New("unavailable")
	}))

	resp, body := sendProxyRequest(t, addr,
		"HEAD http://missing.surface/ HTTP/1.1\r\nHost: missing.surface\r\nConnection: close\r\n\r\n",
		http.MethodHead)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
	if resp.ContentLength <= 0 {
		t.Fatalf("Content-Length = %d, want > 0", resp.ContentLength)
	}
	if body != "" {
		t.Fatalf("HEAD response has body %q", body)
	}
}

func TestHTTPProxyNon80FailureIsUnchanged(t *testing.T) {
	addr := startTestHTTPProxy(t, testDialFunc(func(host string, port int) (net.Conn, error) {
		if port != 8080 {
			t.Fatalf("port = %d, want 8080", port)
		}
		return nil, errors.New("unavailable")
	}))

	resp, body := sendProxyRequest(t, addr,
		"GET http://example.test:8080/ HTTP/1.1\r\nHost: example.test:8080\r\nConnection: close\r\n\r\n",
		http.MethodGet)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
	if body != "" {
		t.Fatalf("non-port-80 failure body = %q, want empty", body)
	}
}

func TestHTTPProxyConnectFailureIsUnchanged(t *testing.T) {
	addr := startTestHTTPProxy(t, testDialFunc(func(host string, port int) (net.Conn, error) {
		if port != 443 {
			t.Fatalf("port = %d, want 443", port)
		}
		return nil, errors.New("unavailable")
	}))

	resp, body := sendProxyRequest(t, addr,
		fmt.Sprintf("CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n"),
		http.MethodConnect)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
	if body != "" {
		t.Fatalf("CONNECT failure body = %q, want empty", body)
	}
}
