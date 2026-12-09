package proxy

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"time"

	"golang.org/x/net/http2"

	"http-proxy/internal/advanced"
	"http-proxy/internal/deadline"
	"http-proxy/internal/peerhttp"
)

// upstreamPool holds the connection to one upstream proxy for one
// configuration snapshot. No lock is held while connecting: the mutex only
// guards the fields below.
type upstreamPool struct {
	mu sync.Mutex
	// conn is the shared HTTP/2 connection, if one has been opened. It is
	// replaced when it cannot take a new request.
	conn *http2.ClientConn
	// attempt is the shared connection attempt in flight. Requests that find
	// one wait for it instead of starting their own.
	attempt *upstreamAttempt
	// h1 is set when the last connection negotiated HTTP/1.1. A connection of
	// that kind carries one tunnel, so there is nothing to share and requests
	// connect in parallel until a connection negotiates HTTP/2 again.
	h1 bool
}

// upstreamAttempt is one connection attempt that several requests wait for.
type upstreamAttempt struct {
	done   chan struct{}
	cancel context.CancelFunc
	// err, cc and conn are the result. They are set before done is closed
	// and do not change afterwards. A successful attempt has either cc, an
	// HTTP/2 connection that all waiters share, or conn, an HTTP/1.1
	// connection that only one waiter can use.
	err  error
	cc   *http2.ClientConn
	conn net.Conn
	// waiters and claimed are guarded by the mutex of the pool.
	waiters int
	// claimed is set once conn belongs to a waiter, or has been closed.
	claimed bool
	// usedCC is set when a request that woke may use cc, and ccKept when
	// the pool took cc as its shared connection when the attempt ended.
	usedCC, ccKept bool
}

// pool returns the shared connections to the upstream called name for the
// configuration of cfg, which stay with the configuration that a reload
// replaces and are the same for every route set of it.
func (p *proxyHandler) pool(cfg *Config, name string) *upstreamPool {
	p.mu.Lock()
	defer p.mu.Unlock()
	cfg = cfg.snapshot()
	if p.current.Load() != cfg {
		return &upstreamPool{}
	}
	if p.config != cfg {
		p.config, p.pools = cfg, make(map[string]*upstreamPool)
	}
	if p.pools[name] == nil {
		p.pools[name] = &upstreamPool{}
	}
	return p.pools[name]
}

// dialUpstream opens a tunnel to target through the upstream proxy. The whole
// connection to the upstream, from the TCP dial to the CONNECT reply, has to
// take less than the connect timeout of cfg.
//
// While a connection attempt to the upstream is in flight, requests wait for
// that attempt instead of starting their own, because an HTTP/2 connection
// carries them all. A client that leaves stops waiting. If the attempt fails,
// every request waiting for it gets its error. Once an upstream negotiates
// HTTP/1.1, which carries one tunnel per connection, requests connect in
// parallel without waiting.
func (p *proxyHandler) dialUpstream(ctx context.Context, cfg *Config, name string, up *Upstream, target string) (net.Conn, error) {
	address, err := destination(up.URL.Host, map[bool]string{true: "443", false: "80"}[up.URL.Scheme == "https"])
	if err != nil {
		return nil, err
	}
	limit := cfg.connectTimeout()
	// A dial before this one for the same request may have used some of the
	// time.
	end := deadline.Of(ctx, limit)
	// waitCtx ends when the client leaves or the time is up. The tunnel
	// itself lives as long as ctx, which has no deadline.
	waitCtx, cancel := context.WithDeadline(ctx, end)
	defer cancel()
	pool := p.pool(cfg, name)
	for {
		if err := waitCtx.Err(); err != nil {
			return nil, err
		}
		pool.mu.Lock()
		if cc := pool.conn; cc != nil && cc.CanTakeNewRequest() {
			pool.mu.Unlock()
			return connectH2(ctx, cc, up.Auth, target, end)
		}
		if pool.h1 {
			pool.mu.Unlock()
			return p.dialAlone(ctx, waitCtx, cfg, pool, name, up, address, target, end)
		}
		a := pool.attempt
		if a == nil {
			attemptCtx, cancelAttempt := context.WithTimeout(context.Background(), limit)
			a = &upstreamAttempt{done: make(chan struct{}), cancel: cancelAttempt}
			pool.attempt = a
			go p.runAttempt(attemptCtx, cfg, pool, a, name, up, address)
		}
		a.waiters++
		pool.mu.Unlock()

		select {
		case <-a.done:
		case <-waitCtx.Done():
			pool.leave(a)
			return nil, waitCtx.Err()
		}
		var conn net.Conn
		pool.mu.Lock()
		a.waiters--
		a.usedCC = a.usedCC || a.cc != nil
		if a.conn != nil && !a.claimed {
			a.claimed, conn = true, a.conn
		}
		pool.mu.Unlock()
		switch {
		case a.err != nil:
			return nil, a.err
		case conn != nil:
			return connectH1(ctx, conn, up.Auth, target, end)
		case a.cc != nil && a.cc.CanTakeNewRequest():
			return connectH2(ctx, a.cc, up.Auth, target, end)
		}
		// The HTTP/1.1 connection went to another request, which now means
		// connecting in parallel, or the new HTTP/2 connection is already
		// full. Look again.
	}
}

// runAttempt connects to the upstream for the requests that wait for a, and
// records the result in the pool before it wakes them.
func (p *proxyHandler) runAttempt(ctx context.Context, cfg *Config, pool *upstreamPool, a *upstreamAttempt, name string, up *Upstream, address string) {
	defer a.cancel()
	conn, cc, err := p.connectUpstream(ctx, cfg, name, up, address)
	pool.mu.Lock()
	a.conn, a.cc, a.err = conn, cc, err
	if pool.attempt == a {
		pool.attempt = nil
	}
	// Whether the pool kept cc is decided here, under the lock. Later the
	// pool replaces its connection, which says nothing about this one.
	a.ccKept = pool.remember(conn, cc)
	if a.waiters == 0 {
		// Every request gave up while connecting.
		pool.discard(a)
	}
	// The channel closes before the unlock, so that a request that leaves
	// finds the result and cleans up after it, instead of finding an attempt
	// that is still running and that nobody will clean up after.
	close(a.done)
	pool.mu.Unlock()
}

// discard closes what a finished attempt connected and nobody will use,
// because no request waits for it. The caller holds the mutex of the pool.
func (pool *upstreamPool) discard(a *upstreamAttempt) {
	if a.conn != nil && !a.claimed {
		a.claimed = true
		_ = a.conn.Close()
	}
	// A connection that the pool kept, or that a request used, may carry
	// tunnels by now and stays open. One that nobody took would idle until
	// its timeout.
	if a.cc != nil && !a.ccKept && !a.usedCC {
		_ = a.cc.Close()
	}
}

// leave takes a request that stopped waiting for a out of its waiters. If
// that leaves nobody, a is abandoned: a connection it has made is closed, and
// one that is still being made is canceled and no longer shared.
func (pool *upstreamPool) leave(a *upstreamAttempt) {
	pool.mu.Lock()
	defer pool.mu.Unlock()
	a.waiters--
	if a.waiters > 0 {
		return
	}
	select {
	case <-a.done:
		pool.discard(a)
	default:
		if pool.attempt == a {
			pool.attempt = nil
		}
		a.cancel()
	}
}

// remember records what a new connection negotiated, and reports whether the
// pool took the HTTP/2 connection cc as its shared one. The caller holds the
// mutex of the pool.
func (pool *upstreamPool) remember(conn net.Conn, cc *http2.ClientConn) (kept bool) {
	switch {
	case cc != nil:
		pool.h1 = false
		if pool.conn == nil || !pool.conn.CanTakeNewRequest() {
			pool.conn = cc
			return true
		}
	case conn != nil:
		pool.h1 = true
	}
	return false
}

// dialAlone connects to an upstream that negotiated HTTP/1.1 last time,
// without waiting for any other request. If it negotiates HTTP/2 this time,
// the new connection becomes the shared one again.
func (p *proxyHandler) dialAlone(ctx, waitCtx context.Context, cfg *Config, pool *upstreamPool, name string, up *Upstream, address, target string, end time.Time) (net.Conn, error) {
	conn, cc, err := p.connectUpstream(waitCtx, cfg, name, up, address)
	if err != nil {
		return nil, err
	}
	pool.mu.Lock()
	pool.remember(conn, cc)
	pool.mu.Unlock()
	if cc != nil {
		return connectH2(ctx, cc, up.Auth, target, end)
	}
	return connectH1(ctx, conn, up.Auth, target, end)
}

// connectUpstream opens a connection to the upstream proxy at address, which
// ctx limits, through TLS if the upstream is HTTPS. It returns an HTTP/2
// connection if the upstream speaks HTTP/2, and the plain connection
// otherwise.
func (p *proxyHandler) connectUpstream(ctx context.Context, cfg *Config, name string, up *Upstream, address string) (net.Conn, *http2.ClientConn, error) {
	conn, err := p.rawDial(ctx, cfg, address)
	if err != nil {
		return nil, nil, err
	}
	if up.URL.Scheme == "https" {
		tlsConn := tls.Client(conn, &tls.Config{RootCAs: up.Roots, ServerName: up.URL.Hostname(), NextProtos: []string{"h2", "http/1.1"}, MinVersion: tls.VersionTLS12})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, nil, err
		}
		if tlsConn.ConnectionState().NegotiatedProtocol != "h2" {
			return tlsConn, nil, nil
		}
		cc, err := upstreamTransport(cfg, false).NewClientConn(tlsConn)
		if err != nil {
			tlsConn.Close()
			return nil, nil, peerhttp.ConnError(err)
		}
		p.log.Debugf("connected to upstream %q over HTTP/2", name)
		return nil, cc, nil
	}
	if up.H2C {
		cc, err := upstreamTransport(cfg, true).NewClientConn(conn)
		if err != nil {
			conn.Close()
			return nil, nil, peerhttp.ConnError(err)
		}
		p.log.Debugf("connected to upstream %q over HTTP/2 (h2c)", name)
		return nil, cc, nil
	}
	return conn, nil, nil
}

// upstreamTransport returns the HTTP/2 transport of a shared connection to an
// upstream proxy. The connection sends an HTTP/2 PING frame when it has been
// quiet for the ping idle time of cfg, and ends if the reply does not come in
// time, so that a vanished upstream does not leave requests hanging. It uses
// h2c if plain is true.
func upstreamTransport(cfg *Config, plain bool) *http2.Transport {
	ping := cfg.UpstreamPing
	if ping.PingIdle <= 0 {
		ping.PingIdle = advanced.DefaultPingIdle
	}
	if ping.PingTimeout <= 0 {
		ping.PingTimeout = advanced.DefaultPingTimeout
	}
	return &http2.Transport{
		AllowHTTP:         plain,
		IdleConnTimeout:   30 * time.Second,
		ReadIdleTimeout:   ping.PingIdle,
		PingTimeout:       ping.PingTimeout,
		MaxHeaderListSize: peerhttp.MaxHeaderBytes,
	}
}
