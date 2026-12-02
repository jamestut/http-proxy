package proxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

// dialGate stands in for the TCP dial to an upstream. It counts the dials,
// holds each one until it is released, and then connects for real or fails.
type dialGate struct {
	started atomic.Int32
	release chan struct{}
	// fail, if set, is returned instead of connecting.
	fail error
}

func newDialGate() *dialGate { return &dialGate{release: make(chan struct{})} }

func (g *dialGate) dial(ctx context.Context, network, address string) (net.Conn, error) {
	g.started.Add(1)
	select {
	case <-g.release:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if g.fail != nil {
		return nil, g.fail
	}
	return (&net.Dialer{}).DialContext(ctx, network, address)
}

// upstreamFixture is a handler that reaches one upstream named "up".
type upstreamFixture struct {
	p    *proxyHandler
	cfg  *Config
	up   *Upstream
	gate *dialGate
}

func newUpstreamFixture(t *testing.T, address string, h2c bool, timeout time.Duration) *upstreamFixture {
	t.Helper()
	u, err := url.Parse("http://" + address)
	if err != nil {
		t.Fatal(err)
	}
	name := "up"
	up := &Upstream{URL: u, H2C: h2c}
	cfg := &Config{Upstreams: map[string]*Upstream{name: up}, ConnectTimeout: timeout, policy: policy{defaults: rawDefaults{IP: &name}}}
	var current atomic.Pointer[Config]
	current.Store(cfg)
	p := NewProxyHandler(&current, nil).(*proxyHandler)
	gate := newDialGate()
	p.netDial = gate.dial
	return &upstreamFixture{p: p, cfg: cfg, up: up, gate: gate}
}

func (f *upstreamFixture) dial(ctx context.Context) (net.Conn, error) {
	return f.p.dialUpstream(ctx, f.cfg, "up", f.up, "example.com:80")
}

// waitFor polls until cond holds.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// waiting returns how many requests wait for the attempt in flight.
func (f *upstreamFixture) waiting() int {
	pool := f.p.pool(f.cfg, "up")
	pool.mu.Lock()
	defer pool.mu.Unlock()
	if pool.attempt == nil {
		return 0
	}
	return pool.attempt.waiters
}

type dialResult struct {
	conn net.Conn
	err  error
}

func (f *upstreamFixture) dialAsync(ctx context.Context, n int) []chan dialResult {
	results := make([]chan dialResult, n)
	for i := range results {
		results[i] = make(chan dialResult, 1)
		go func(c chan dialResult) {
			conn, err := f.dial(ctx)
			c <- dialResult{conn, err}
		}(results[i])
	}
	return results
}

func receive(t *testing.T, c chan dialResult) dialResult {
	t.Helper()
	select {
	case r := <-c:
		return r
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for a dial to finish")
		return dialResult{}
	}
}

// startH2CTunnelServer starts an upstream that speaks HTTP/2 without TLS,
// accepts every CONNECT and echoes the tunnel. It counts connections.
func startH2CTunnelServer(t *testing.T, connections *atomic.Int32, maxStreams int) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	srv := &http.Server{
		Protocols: protocols,
		ErrorLog:  log.New(io.Discard, "", 0),
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				connections.Add(1)
			}
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			_, _ = io.Copy(&flushingWriter{w}, r.Body)
		}),
	}
	if maxStreams > 0 {
		srv.HTTP2 = &http.HTTP2Config{MaxConcurrentStreams: maxStreams}
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

// startH1TunnelServer starts an upstream that speaks HTTP/1.1 only, accepts
// every CONNECT and echoes the tunnel. It counts connections.
func startH1TunnelServer(t *testing.T, connections *atomic.Int32) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if line == "\r\n" {
						break
					}
				}
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				_, _ = io.Copy(c, r)
			}()
		}
	}()
	return ln.Addr().String()
}

func echoes(t *testing.T, c net.Conn) {
	t.Helper()
	if _, err := c.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 3)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "abc" {
		t.Fatalf("echo = %q, %v", buf, err)
	}
}

func TestUpstreamConcurrentRequestsShareOneDial(t *testing.T) {
	var connections atomic.Int32
	f := newUpstreamFixture(t, startH2CTunnelServer(t, &connections, 0), true, 0)
	const n = 5
	results := f.dialAsync(context.Background(), n)
	waitFor(t, "all requests to wait for one attempt", func() bool { return f.waiting() == n })
	// The goroutine that dials may not have started yet.
	waitFor(t, "the dial to start", func() bool { return f.gate.started.Load() >= 1 })
	if got := f.gate.started.Load(); got != 1 {
		t.Fatalf("dials while waiting = %d, want 1", got)
	}
	close(f.gate.release)
	for _, c := range results {
		r := receive(t, c)
		if r.err != nil {
			t.Fatal(r.err)
		}
		defer r.conn.Close()
		echoes(t, r.conn)
	}
	if got, conns := f.gate.started.Load(), connections.Load(); got != 1 || conns != 1 {
		t.Fatalf("dials = %d, connections = %d, want 1 and 1", got, conns)
	}
}

func TestUpstreamCanceledWaiterReturnsPromptly(t *testing.T) {
	var connections atomic.Int32
	f := newUpstreamFixture(t, startH2CTunnelServer(t, &connections, 0), true, 0)
	stay := f.dialAsync(context.Background(), 1)[0]
	waitFor(t, "the first request to wait", func() bool { return f.waiting() == 1 })
	ctx, cancel := context.WithCancel(context.Background())
	leave := f.dialAsync(ctx, 1)[0]
	waitFor(t, "the second request to wait", func() bool { return f.waiting() == 2 })
	cancel()
	if r := receive(t, leave); !errors.Is(r.err, context.Canceled) {
		t.Fatalf("canceled waiter: conn=%v err=%v, want context.Canceled", r.conn, r.err)
	}
	// The attempt goes on for the request that stayed.
	close(f.gate.release)
	r := receive(t, stay)
	if r.err != nil {
		t.Fatal(r.err)
	}
	defer r.conn.Close()
	echoes(t, r.conn)
	if got := f.gate.started.Load(); got != 1 {
		t.Fatalf("dials = %d, want 1", got)
	}
}

func TestUpstreamAbandonedAttemptIsNotShared(t *testing.T) {
	var connections atomic.Int32
	f := newUpstreamFixture(t, startH2CTunnelServer(t, &connections, 0), true, 0)
	ctx, cancel := context.WithCancel(context.Background())
	leave := f.dialAsync(ctx, 1)[0]
	waitFor(t, "the request to wait", func() bool { return f.waiting() == 1 })
	cancel()
	if r := receive(t, leave); !errors.Is(r.err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", r.err)
	}
	// A later request must not inherit the canceled attempt.
	close(f.gate.release)
	r := receive(t, f.dialAsync(context.Background(), 1)[0])
	if r.err != nil {
		t.Fatalf("request after an abandoned attempt: %v", r.err)
	}
	defer r.conn.Close()
	echoes(t, r.conn)
}

func TestUpstreamFailedAttemptFailsAllWaiters(t *testing.T) {
	f := newUpstreamFixture(t, "127.0.0.1:1", true, 0)
	failure := errors.New("no route to upstream")
	f.gate.fail = failure
	const n = 4
	results := f.dialAsync(context.Background(), n)
	waitFor(t, "all requests to wait for one attempt", func() bool { return f.waiting() == n })
	close(f.gate.release)
	for _, c := range results {
		if r := receive(t, c); !errors.Is(r.err, failure) {
			t.Fatalf("err = %v, want %v", r.err, failure)
		}
	}
	if got := f.gate.started.Load(); got != 1 {
		t.Fatalf("dials = %d, want 1: the waiters must not retry on their own", got)
	}
	// The failure is not remembered: the next request tries again.
	f.gate.fail = nil
	var connections atomic.Int32
	f.up.URL, _ = url.Parse("http://" + startH2CTunnelServer(t, &connections, 0))
	r := receive(t, f.dialAsync(context.Background(), 1)[0])
	if r.err != nil {
		t.Fatalf("request after a failed attempt: %v", r.err)
	}
	r.conn.Close()
}

func TestUpstreamHTTP1DialsInParallel(t *testing.T) {
	var connections atomic.Int32
	f := newUpstreamFixture(t, startH1TunnelServer(t, &connections), false, 0)
	// The first request finds out that the upstream speaks HTTP/1.1.
	const first = 3
	results := f.dialAsync(context.Background(), first)
	waitFor(t, "requests to wait for one attempt", func() bool { return f.waiting() == first })
	close(f.gate.release)
	for _, c := range results {
		r := receive(t, c)
		if r.err != nil {
			t.Fatal(r.err)
		}
		defer r.conn.Close()
		echoes(t, r.conn)
	}
	if got := connections.Load(); got != first {
		t.Fatalf("connections = %d, want one for each of the %d requests", got, first)
	}
	// From now on requests connect without waiting for each other.
	f.gate = newDialGate()
	f.p.netDial = f.gate.dial
	const more = 4
	results = f.dialAsync(context.Background(), more)
	waitFor(t, "all dials to start at once", func() bool { return f.gate.started.Load() == more })
	if f.waiting() != 0 {
		t.Fatalf("requests wait for an attempt")
	}
	close(f.gate.release)
	for _, c := range results {
		r := receive(t, c)
		if r.err != nil {
			t.Fatal(r.err)
		}
		defer r.conn.Close()
		echoes(t, r.conn)
	}
}

func TestUpstreamHTTP2ConnectionThatCannotTakeRequestsIsReplaced(t *testing.T) {
	var connections atomic.Int32
	f := newUpstreamFixture(t, startH2CTunnelServer(t, &connections, 1), true, 0)
	close(f.gate.release)
	first := receive(t, f.dialAsync(context.Background(), 1)[0])
	if first.err != nil {
		t.Fatal(first.err)
	}
	defer first.conn.Close()
	echoes(t, first.conn)
	// The server allows one stream, which the first tunnel holds.
	pool := f.p.pool(f.cfg, "up")
	waitFor(t, "the connection to be full", func() bool {
		pool.mu.Lock()
		defer pool.mu.Unlock()
		return !pool.conn.CanTakeNewRequest()
	})
	second := receive(t, f.dialAsync(context.Background(), 1)[0])
	if second.err != nil {
		t.Fatal(second.err)
	}
	defer second.conn.Close()
	echoes(t, second.conn)
	if got := connections.Load(); got != 2 {
		t.Fatalf("connections = %d, want a second one", got)
	}
	// The stream on the old connection keeps running.
	echoes(t, first.conn)
}

func TestUpstreamConnectTimeoutCoversTheWholeConnection(t *testing.T) {
	t.Run("dial", func(t *testing.T) {
		f := newUpstreamFixture(t, "127.0.0.1:1", false, 150*time.Millisecond)
		// The gate is never released, so the dial waits for its deadline.
		start := time.Now()
		results := f.dialAsync(context.Background(), 2)
		for _, c := range results {
			if r := receive(t, c); !errors.Is(r.err, context.DeadlineExceeded) {
				t.Fatalf("err = %v, want a deadline error", r.err)
			}
		}
		if d := time.Since(start); d > 3*time.Second {
			t.Fatalf("took %v", d)
		}
	})
	t.Run("CONNECT reply", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close() // Accepts and never answers.
			}
		}()
		f := newUpstreamFixture(t, ln.Addr().String(), false, 200*time.Millisecond)
		close(f.gate.release)
		start := time.Now()
		r := receive(t, f.dialAsync(context.Background(), 1)[0])
		if r.err == nil {
			r.conn.Close()
			t.Fatal("a silent upstream was reached")
		}
		if d := time.Since(start); d < 150*time.Millisecond || d > 3*time.Second {
			t.Fatalf("gave up after %v, want about 200ms", d)
		}
	})
}

func TestUpstreamLastWaiterLeavingAsTheAttemptEndsClosesTheConnection(t *testing.T) {
	var connections atomic.Int32
	f := newUpstreamFixture(t, startH1TunnelServer(t, &connections), false, 0)
	var opened *fakeConn
	f.p.netDial = func(ctx context.Context, network, address string) (net.Conn, error) {
		c, err := f.gate.dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		opened = &fakeConn{Conn: c}
		return opened, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	returned := make(chan struct{})
	// The only request leaves the moment the result of its attempt is
	// recorded, and the hook waits for it to have gone.
	f.p.attemptRecorded = func() {
		cancel()
		select {
		case <-returned:
		case <-time.After(5 * time.Second):
		}
	}
	var dialErr error
	go func() {
		defer close(returned)
		conn, err := f.dial(ctx)
		if err == nil {
			conn.Close()
		}
		dialErr = err
	}()
	waitFor(t, "the request to wait", func() bool { return f.waiting() == 1 })
	close(f.gate.release)
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("the request did not return")
	}
	if dialErr == nil {
		t.Error("a request that left got a tunnel")
	}
	waitFor(t, "the attempt to finish", func() bool {
		pool := f.p.pool(f.cfg, "up")
		pool.mu.Lock()
		defer pool.mu.Unlock()
		return pool.attempt == nil
	})
	waitFor(t, "the connection to the upstream to be closed", func() bool { return opened != nil && opened.closed.Load() })
}

func TestUpstreamAbandonedHTTP2ConnectionThatIsNotKeptIsClosed(t *testing.T) {
	var connections atomic.Int32
	f := newUpstreamFixture(t, startH2CTunnelServer(t, &connections, 0), true, 0)
	close(f.gate.release)
	// The pool already has a connection that works, so a new one is not kept.
	first := receive(t, f.dialAsync(context.Background(), 1)[0])
	if first.err != nil {
		t.Fatal(first.err)
	}
	defer first.conn.Close()
	pool := f.p.pool(f.cfg, "up")
	waitFor(t, "the connection to take requests", func() bool {
		pool.mu.Lock()
		defer pool.mu.Unlock()
		return pool.conn != nil && pool.conn.CanTakeNewRequest()
	})
	a := &upstreamAttempt{done: make(chan struct{}), cancel: func() {}}
	f.p.runAttempt(context.Background(), f.cfg, pool, a, "up", f.up, f.up.URL.Host)
	if a.err != nil || a.cc == nil {
		t.Fatalf("attempt: cc=%v err=%v", a.cc, a.err)
	}
	waitFor(t, "the connection that nobody waited for to close", func() bool { return a.cc.State().Closed })
	pool.mu.Lock()
	kept := pool.conn
	pool.mu.Unlock()
	if kept == a.cc || !kept.CanTakeNewRequest() {
		t.Error("the pool lost its working connection")
	}
}

// Requests that took the connection of an attempt from the pool have tunnels
// on it by the time the last request that waited for the attempt leaves. The
// pool may even have moved on to another connection. Leaving must not close
// the connection under those tunnels.
func TestUpstreamLeavingDoesNotCloseAConnectionThePoolKept(t *testing.T) {
	var connections atomic.Int32
	address := startH2CTunnelServer(t, &connections, 0)
	f := newUpstreamFixture(t, address, true, 0)
	close(f.gate.release)
	pool := f.p.pool(f.cfg, "up")
	// A request waits for an attempt that ends in cc1, and the pool keeps it.
	a := &upstreamAttempt{done: make(chan struct{}), cancel: func() {}, waiters: 1}
	pool.mu.Lock()
	pool.attempt = a
	pool.mu.Unlock()
	f.p.runAttempt(context.Background(), f.cfg, pool, a, "up", f.up, f.up.URL.Host)
	if a.err != nil || a.cc == nil {
		t.Fatalf("attempt: cc=%v err=%v", a.cc, a.err)
	}
	waitFor(t, "the connection to take requests", func() bool { return a.cc.CanTakeNewRequest() })
	// Before that request leaves, others take cc1 from the pool and open a
	// tunnel, and then the pool replaces cc1 by cc2.
	tunnel, err := connectH2(context.Background(), a.cc, nil, "example.com:80", time.Now().Add(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	cc2 := h2cClient(t, address)
	pool.mu.Lock()
	if pool.conn != a.cc {
		t.Fatal("the pool did not keep the connection of the attempt")
	}
	pool.conn = cc2
	pool.mu.Unlock()
	pool.leave(a)
	// The tunnel still works, and the connection was not closed.
	echoes(t, tunnel)
	if a.cc.State().Closed {
		t.Fatal("the connection under a tunnel was closed")
	}
}

// The waiter that leaves finds the result of the attempt, and closes the
// connection that nobody claimed. Unlike a real request, which may also wake
// at that moment, this always goes through leave.
func TestUpstreamLeaveClosesTheHTTP1ConnectionNobodyClaimed(t *testing.T) {
	var connections atomic.Int32
	f := newUpstreamFixture(t, startH1TunnelServer(t, &connections), false, 0)
	var opened *fakeConn
	f.p.netDial = func(ctx context.Context, network, address string) (net.Conn, error) {
		c, err := f.gate.dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		opened = &fakeConn{Conn: c}
		return opened, nil
	}
	close(f.gate.release)
	pool := f.p.pool(f.cfg, "up")
	a := &upstreamAttempt{done: make(chan struct{}), cancel: func() {}, waiters: 1}
	pool.mu.Lock()
	pool.attempt = a
	pool.mu.Unlock()
	f.p.runAttempt(context.Background(), f.cfg, pool, a, "up", f.up, f.up.URL.Host)
	if opened == nil || opened.closed.Load() {
		t.Fatal("the attempt did not leave an open connection for its waiter")
	}
	pool.leave(a)
	if !opened.closed.Load() {
		t.Fatal("leaving did not close the connection that nobody claimed")
	}
}
