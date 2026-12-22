package main

import (
	"context"
	"errors"
	"log"
	"net"
	"strconv"
	"time"
)

var (
	errOnionProxyRequired = errors.New("onion destination requires onion_proxy (Tor SOCKS5)")
	errI2PProxyRequired   = errors.New("i2p destination requires i2p_proxy (I2P HTTP or SOCKS proxy)")
)

type InternetDialer struct {
	resolver   *net.Resolver
	dialer     *net.Dialer
	proxy      proxyDialer
	onionProxy proxyDialer
	i2pProxy   proxyDialer
	fallback   bool
	logger     *log.Logger

	// lookupIP is an optional test hook. Production code leaves it nil and uses
	// resolver (or net.DefaultResolver).
	lookupIP func(context.Context, string) ([]net.IPAddr, error)
}

func NewInternetDialer(dnsServers []string, exitProxy, onionProxy, i2pProxy string, fallback bool, logger *log.Logger) (*InternetDialer, error) {
	proxy, err := parseExitProxy(exitProxy)
	if err != nil {
		return nil, err
	}
	onion, err := parseOnionProxy(onionProxy)
	if err != nil {
		return nil, err
	}
	i2p, err := parseI2PProxy(i2pProxy)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: 30 * time.Second}
	d := &InternetDialer{
		resolver:   buildResolver(dnsServers, dialer),
		dialer:     dialer,
		proxy:      proxy,
		onionProxy: onion,
		i2pProxy:   i2p,
		fallback:   fallback,
		logger:     logger,
	}
	return d, nil
}

func (d *InternetDialer) resolveIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	if d.lookupIP != nil {
		return d.lookupIP(ctx, host)
	}
	resolver := d.resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	return resolver.LookupIPAddr(ctx, host)
}

func buildResolver(dnsServers []string, dialer *net.Dialer) *net.Resolver {
	if len(dnsServers) == 0 {
		return net.DefaultResolver
	}
	servers := append([]string{}, dnsServers...)
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			var lastErr error
			for _, server := range servers {
				conn, err := dialer.DialContext(ctx, "udp", server)
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			if lastErr == nil {
				lastErr = errors.New("no dns servers available")
			}
			return nil, lastErr
		},
	}
}

func (d *InternetDialer) ExitDescription() string {
	if d.proxy == nil {
		return "direct"
	}
	return d.proxy.String()
}

func (d *InternetDialer) OnionDescription() string {
	if d.onionProxy == nil {
		return "disabled"
	}
	return d.onionProxy.String()
}

func (d *InternetDialer) I2PDescription() string {
	if d.i2pProxy == nil {
		return "disabled"
	}
	return d.i2pProxy.String()
}

func (d *InternetDialer) DialTarget(host string, port int) (net.Conn, error) {
	host = NormalizeHost(host)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// .onion destinations must go through Tor and never fall back to a direct
	// connection: a direct dial would leak the onion name to the DNS resolver.
	// .i2p destinations follow the same fail-closed rule through i2pProxy.
	if IsOnionName(host) {
		if d.onionProxy == nil {
			return nil, errOnionProxyRequired
		}
		conn, err := d.onionProxy.DialTarget(ctx, host, port)
		if err != nil && d.logger != nil {
			d.logger.Printf("onion exit %s failed for %s: %v", d.onionProxy.String(), host, err)
		}
		return conn, err
	}

	// .i2p destinations must go through the I2P router proxy and never fall
	// back to a direct connection: a direct dial would leak the name to DNS.
	if IsI2PName(host) {
		if d.i2pProxy == nil {
			return nil, errI2PProxyRequired
		}
		conn, err := d.i2pProxy.DialTarget(ctx, host, port)
		if err != nil && d.logger != nil {
			d.logger.Printf("i2p exit %s failed for %s: %v", d.i2pProxy.String(), host, err)
		}
		return conn, err
	}

	if d.proxy != nil {
		conn, err := d.proxy.DialTarget(ctx, host, port)
		if err == nil {
			return conn, nil
		}
		if !d.fallback {
			return nil, err
		}
		if d.logger != nil {
			d.logger.Printf("exit proxy %s failed (%v); falling back to direct", d.proxy.String(), err)
		}
	}
	return d.directDial(ctx, host, port)
}

func (d *InternetDialer) directDial(ctx context.Context, host string, port int) (net.Conn, error) {
	address := net.JoinHostPort(host, strconv.Itoa(port))
	if ip := net.ParseIP(host); ip != nil {
		return d.dialer.DialContext(ctx, "tcp", address)
	}
	ips, err := d.resolveIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, ip := range ips {
		conn, err := d.dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.IP.String(), strconv.Itoa(port)))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no addresses resolved")
	}
	return nil, lastErr
}

// resolveAllowedIPs resolves a clearnet destination and returns only addresses
// that are allowed by the node's exit policy. Hostnames are resolved locally so
// the connection can be pinned to a validated IP instead of re-resolving.
func (d *InternetDialer) resolveAllowedIPs(ctx context.Context, host string, allowPrivate bool) ([]net.IP, error) {
	host = NormalizeHost(host)
	if host == "" || len(host) > exitHostMax {
		return nil, errExitBlocked
	}
	if IsSurfaceName(host) || IsOnionName(host) || IsI2PName(host) {
		return nil, errExitBlocked
	}
	if !allowPrivate && isLocalExitHostname(host) {
		return nil, errExitBlocked
	}
	if ip := net.ParseIP(host); ip != nil {
		if !allowPrivate && isBlockedExitIP(ip) {
			return nil, errExitBlocked
		}
		return []net.IP{ip}, nil
	}
	addrs, err := d.resolveIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, errors.New("no addresses resolved")
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, addr := range addrs {
		if !allowPrivate && isBlockedExitIP(addr.IP) {
			continue
		}
		ips = append(ips, addr.IP)
	}
	if len(ips) == 0 {
		return nil, errExitBlocked
	}
	return ips, nil
}

// DialClearnetChecked dials an ordinary clearnet destination for the node's own
// exit. It rejects loopback, private, link-local and metadata destinations
// before connecting unless allowPrivate is explicitly enabled. The destination
// is resolved once and the connection is made to the validated IP.
func (d *InternetDialer) DialClearnetChecked(ctx context.Context, host string, port int, allowPrivate bool) (net.Conn, error) {
	if d == nil {
		return nil, errors.New("internet dialer unavailable")
	}
	host = NormalizeHost(host)
	if host == "" || len(host) > exitHostMax || port < 1 || port > 65535 {
		return nil, errExitBlocked
	}
	ips, err := d.resolveAllowedIPs(ctx, host, allowPrivate)
	if err != nil {
		return nil, err
	}
	dialer := d.dialer
	if dialer == nil {
		dialer = &net.Dialer{Timeout: 30 * time.Second}
	}
	var lastErr error
	for _, ip := range ips {
		address := net.JoinHostPort(ip.String(), strconv.Itoa(port))
		var conn net.Conn
		if d.proxy != nil {
			conn, err = d.proxy.DialTarget(ctx, ip.String(), port)
			if err != nil && d.fallback {
				if d.logger != nil {
					d.logger.Printf("exit proxy %s failed (%v); falling back to direct", d.proxy.String(), err)
				}
				conn, err = dialer.DialContext(ctx, "tcp", address)
			}
		} else {
			conn, err = dialer.DialContext(ctx, "tcp", address)
		}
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
