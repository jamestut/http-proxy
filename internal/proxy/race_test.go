package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"http-proxy/internal/deadline"
)

// fakeClock replaces the timers that stagger the connection attempts, so
// that a test fires them instead of waiting for them.
type fakeClock struct {
	mu     sync.Mutex
	timers []*fakeTimer
}

type fakeTimer struct {
	d       time.Duration
	c       chan time.Time
	stopped bool
}

func (f *fakeClock) wait(d time.Duration) (<-chan time.Time, func()) {
	t := &fakeTimer{d: d, c: make(chan time.Time, 1)}
	f.mu.Lock()
	f.timers = append(f.timers, t)
	f.mu.Unlock()
	return t.c, func() { f.mu.Lock(); t.stopped = true; f.mu.Unlock() }
}

// fire fires the timer that is running.
func (f *fakeClock) fire(t *testing.T) {
	t.Helper()
	waitFor(t, "a running stagger timer", func() bool { return f.running() != nil })
	timer := f.running()
	f.mu.Lock()
	timer.stopped = true
	f.mu.Unlock()
	timer.c <- time.Time{}
}

func (f *fakeClock) running() *fakeTimer {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, t := range f.timers {
		if !t.stopped {
			return t
		}
	}
	return nil
}

// fakeNet stands in for the network. Each address behaves as the test says:
// "silent" never answers, "refused" fails at once, and "open" connects.
type fakeNet struct {
	mu       sync.Mutex
	behavior map[string]string
	// gate, if set for an address that is "open", holds the connection
	// until the channel is closed.
	gate     map[string]chan struct{}
	dialed   []string
	canceled []string
	conns    map[string]*fakeConn
	// returned counts the dials that have finished.
	returned atomic.Int32
}

type fakeConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *fakeConn) Close() error { c.closed.Store(true); return c.Conn.Close() }

func newFakeNet(behavior map[string]string) *fakeNet {
	return &fakeNet{behavior: behavior, gate: map[string]chan struct{}{}, conns: map[string]*fakeConn{}}
}

func (n *fakeNet) dial(ctx context.Context, _, address string) (net.Conn, error) {
	defer n.returned.Add(1)
	n.mu.Lock()
	n.dialed = append(n.dialed, address)
	behavior, gate := n.behavior[address], n.gate[address]
	n.mu.Unlock()
	switch behavior {
	case "refused":
		return nil, fmt.Errorf("dial %s: refused", address)
	case "slow refused":
		select {
		case <-time.After(250 * time.Millisecond):
		case <-ctx.Done():
		}
		return nil, fmt.Errorf("dial %s: refused", address)
	case "open":
		if gate != nil {
			select {
			case <-gate:
			case <-ctx.Done():
			}
		}
		if err := ctx.Err(); err != nil && gate != nil {
			// A gated attempt that was canceled before it connected.
			n.mu.Lock()
			n.canceled = append(n.canceled, address)
			n.mu.Unlock()
			return nil, fmt.Errorf("dial %s: %w", address, err)
		}
		client, server := net.Pipe()
		server.Close()
		conn := &fakeConn{Conn: client}
		n.mu.Lock()
		n.conns[address] = conn
		n.mu.Unlock()
		return conn, nil
	}
	<-ctx.Done()
	n.mu.Lock()
	n.canceled = append(n.canceled, address)
	n.mu.Unlock()
	return nil, fmt.Errorf("dial %s: %w", address, ctx.Err())
}

func (n *fakeNet) dials() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.dialed)
}

func (n *fakeNet) wasCanceled(address string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Contains(n.canceled, address)
}

type raceFixture struct {
	p     *proxyHandler
	cfg   *Config
	net   *fakeNet
	clock *fakeClock
}

func newRaceFixture(t *testing.T, addrs []string, behavior map[string]string, limit time.Duration) *raceFixture {
	t.Helper()
	cfg := &Config{ConnectTimeout: limit}
	return newRaceFixtureConfig(t, cfg, addrs, behavior)
}

func newRaceFixtureConfig(t *testing.T, cfg *Config, addrs []string, behavior map[string]string) *raceFixture {
	t.Helper()
	var current atomic.Pointer[Config]
	current.Store(cfg)
	p := NewProxyHandler(&current, nil).(*proxyHandler)
	f := &raceFixture{p: p, cfg: cfg, net: newFakeNet(behavior), clock: &fakeClock{}}
	p.netDial = f.net.dial
	p.wait = f.clock.wait
	var resolved []netip.Addr
	for _, a := range addrs {
		resolved = append(resolved, netip.MustParseAddr(a))
	}
	p.lookup = func(context.Context, string) ([]netip.Addr, error) { return resolved, nil }
	return f
}

// connect dials example.com:80 in the background.
func (f *raceFixture) connect() chan dialResult {
	c := make(chan dialResult, 1)
	go func() {
		conn, err := f.p.dialTarget(context.Background(), f.cfg, "example.com:80", nil)
		c <- dialResult{conn, err}
	}()
	return c
}

func TestRaceSilentFirstAddressDoesNotDelayTheSecond(t *testing.T) {
	f := newRaceFixture(t, []string{"192.0.2.1", "192.0.2.2"}, map[string]string{"192.0.2.1:80": "silent", "192.0.2.2:80": "open"}, 0)
	result := f.connect()
	waitFor(t, "the first attempt", func() bool { return len(f.net.dials()) == 1 })
	if got := f.clock.running(); got == nil || got.d != 250*time.Millisecond {
		t.Fatalf("stagger timer = %+v, want one of 250ms", got)
	}
	select {
	case r := <-result:
		t.Fatalf("finished before the stagger: %+v", r)
	case <-time.After(50 * time.Millisecond):
	}
	if got := f.net.dials(); len(got) != 1 {
		t.Fatalf("dials before the stagger = %v", got)
	}
	f.clock.fire(t)
	r := receive(t, result)
	if r.err != nil {
		t.Fatal(r.err)
	}
	defer r.conn.Close()
	if r.conn != net.Conn(f.net.conns["192.0.2.2:80"]) {
		t.Fatalf("connected to the wrong address")
	}
	waitFor(t, "the silent attempt to be canceled", func() bool { return f.net.wasCanceled("192.0.2.1:80") })
}

func TestRaceRefusedFirstAddressStartsTheSecondAtOnce(t *testing.T) {
	f := newRaceFixture(t, []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}, map[string]string{"192.0.2.1:80": "refused", "192.0.2.2:80": "refused", "192.0.2.3:80": "open"}, 0)
	// The stagger timer never fires: each failure starts the next attempt.
	r := receive(t, f.connect())
	if r.err != nil {
		t.Fatal(r.err)
	}
	defer r.conn.Close()
	if got, want := f.net.dials(), []string{"192.0.2.1:80", "192.0.2.2:80", "192.0.2.3:80"}; !slices.Equal(got, want) {
		t.Fatalf("dials = %v, want %v", got, want)
	}
}

func TestRaceTheFirstConnectionWinsAndTheOthersAreClosed(t *testing.T) {
	f := newRaceFixture(t, []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}, map[string]string{"192.0.2.1:80": "silent", "192.0.2.2:80": "open", "192.0.2.3:80": "open"}, 0)
	gate2, gate3 := make(chan struct{}), make(chan struct{})
	f.net.gate["192.0.2.2:80"], f.net.gate["192.0.2.3:80"] = gate2, gate3
	result := f.connect()
	f.clock.fire(t)
	f.clock.fire(t)
	waitFor(t, "all three attempts", func() bool { return len(f.net.dials()) == 3 })
	// Two attempts connect in the same instant.
	close(gate2)
	close(gate3)
	r := receive(t, result)
	if r.err != nil {
		t.Fatal(r.err)
	}
	defer r.conn.Close()
	waitFor(t, "every attempt to finish", func() bool { return f.net.returned.Load() == 3 })
	var winner, loser *fakeConn
	f.net.mu.Lock()
	for _, c := range f.net.conns {
		if net.Conn(c) == r.conn {
			winner = c
		} else {
			loser = c
		}
	}
	f.net.mu.Unlock()
	if winner == nil {
		t.Fatal("the result is not one of the connections")
	}
	if loser != nil {
		waitFor(t, "the extra connection to be closed", loser.closed.Load)
	}
	if winner.closed.Load() {
		t.Fatal("the winner was closed")
	}
	if !f.net.wasCanceled("192.0.2.1:80") {
		t.Error("the silent attempt was not canceled")
	}
}

func TestRaceTotalLimitAndFirstError(t *testing.T) {
	f := newRaceFixture(t, []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}, map[string]string{"192.0.2.1:80": "silent", "192.0.2.2:80": "silent", "192.0.2.3:80": "silent"}, 150*time.Millisecond)
	start := time.Now()
	result := f.connect()
	f.clock.fire(t)
	f.clock.fire(t)
	r := receive(t, result)
	if r.err == nil {
		r.conn.Close()
		t.Fatal("silent addresses connected")
	}
	if d := time.Since(start); d < 100*time.Millisecond || d > 3*time.Second {
		t.Fatalf("gave up after %v, want about 150ms", d)
	}
	if !errors.Is(r.err, context.DeadlineExceeded) || !strings.Contains(r.err.Error(), "192.0.2.1:80") {
		t.Fatalf("err = %v, want the deadline error of the first attempt", r.err)
	}
	if got := f.net.returned.Load(); got != 3 {
		t.Fatalf("%d of 3 attempts finished", got)
	}
}

func TestRaceTotalLimitCountsFromTheLookup(t *testing.T) {
	f := newRaceFixture(t, []string{"192.0.2.1"}, map[string]string{"192.0.2.1:80": "open"}, 100*time.Millisecond)
	f.p.lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	r := receive(t, f.connect())
	if !errors.Is(r.err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want a deadline error", r.err)
	}
	if got := f.net.dials(); len(got) != 0 {
		t.Fatalf("dialed after the limit: %v", got)
	}
}

func TestRaceReportsTheFirstAttemptsError(t *testing.T) {
	f := newRaceFixture(t, []string{"192.0.2.1", "192.0.2.2"}, map[string]string{"192.0.2.1:80": "refused", "192.0.2.2:80": "refused"}, 0)
	r := receive(t, f.connect())
	if r.err == nil || r.err.Error() != "dial 192.0.2.1:80: refused" {
		t.Fatalf("err = %v, want the error of the first address", r.err)
	}
}

func TestRaceAlternatesAddressFamilies(t *testing.T) {
	addrs := []string{"2001:db8::1", "2001:db8::2", "192.0.2.1", "192.0.2.2"}
	behavior := map[string]string{}
	for _, a := range addrs {
		behavior[net.JoinHostPort(a, "80")] = "refused"
	}
	f := newRaceFixture(t, addrs, behavior, 0)
	receive(t, f.connect())
	want := []string{"[2001:db8::1]:80", "192.0.2.1:80", "[2001:db8::2]:80", "192.0.2.2:80"}
	if got := f.net.dials(); !slices.Equal(got, want) {
		t.Fatalf("dials = %v, want %v", got, want)
	}
}

func TestAlternateFamilies(t *testing.T) {
	for _, tc := range []struct{ in, want []string }{
		{nil, nil},
		{[]string{"192.0.2.1"}, []string{"192.0.2.1"}},
		{[]string{"192.0.2.1", "2001:db8::1", "192.0.2.2", "192.0.2.3"}, []string{"192.0.2.1", "2001:db8::1", "192.0.2.2", "192.0.2.3"}},
		{[]string{"2001:db8::1", "2001:db8::2", "2001:db8::3", "192.0.2.1"}, []string{"2001:db8::1", "192.0.2.1", "2001:db8::2", "2001:db8::3"}},
		{[]string{"192.0.2.1", "192.0.2.2", "2001:db8::1"}, []string{"192.0.2.1", "2001:db8::1", "192.0.2.2"}},
	} {
		var in []netip.Addr
		for _, a := range tc.in {
			in = append(in, netip.MustParseAddr(a))
		}
		var got []string
		for _, a := range alternateFamilies(in) {
			got = append(got, a.String())
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("alternateFamilies(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

// reverseRouteConfig routes 10.0.0.0/8 through the upstream "a", which a test
// replaces by a dial function.
func reverseRouteConfig(t *testing.T) *Config {
	t.Helper()
	cfg, err := ParseConfig([]byte(`{"upstreams":{"a":{"auth":{"type":"basic","username":"alice","password":"secret"}}},"ip":{"10.0.0.0/8":"a"}}`), "config.json", Reverse)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestRaceNeverRacesOrFollowsAProxyRoutedAddress(t *testing.T) {
	behavior := map[string]string{"192.0.2.1:80": "open", "192.0.2.2:80": "open"}
	t.Run("failure does not fall back to direct", func(t *testing.T) {
		f := newRaceFixtureConfig(t, reverseRouteConfig(t), []string{"10.0.0.1", "192.0.2.1", "192.0.2.2"}, behavior)
		var viaProxy []string
		failure := errors.New("the upstream is down")
		f.p.dial = func(_ context.Context, name, target string) (net.Conn, error) {
			viaProxy = append(viaProxy, name+" "+target)
			return nil, failure
		}
		r := receive(t, f.connect())
		if !errors.Is(r.err, failure) {
			t.Fatalf("err = %v, want %v", r.err, failure)
		}
		if want := []string{"a 10.0.0.1:80"}; !slices.Equal(viaProxy, want) {
			t.Fatalf("proxy dials = %v, want %v", viaProxy, want)
		}
		if got := f.net.dials(); len(got) != 0 {
			t.Fatalf("direct dials after a proxy failure: %v", got)
		}
		if f.clock.running() != nil {
			t.Fatal("a stagger timer ran for a proxy-routed address")
		}
	})
	t.Run("direct failures are raced, then the proxy address is tried alone", func(t *testing.T) {
		f := newRaceFixtureConfig(t, reverseRouteConfig(t), []string{"192.0.2.1", "192.0.2.2", "10.0.0.1"}, map[string]string{"192.0.2.1:80": "refused", "192.0.2.2:80": "refused"})
		var order []string
		f.p.dial = func(_ context.Context, name, target string) (net.Conn, error) {
			order = append(order, "proxy "+target+" after "+strings.Join(f.net.dials(), ","))
			client, server := net.Pipe()
			server.Close()
			return client, nil
		}
		r := receive(t, f.connect())
		if r.err != nil {
			t.Fatal(r.err)
		}
		defer r.conn.Close()
		if want := []string{"proxy 10.0.0.1:80 after 192.0.2.1:80,192.0.2.2:80"}; !slices.Equal(order, want) {
			t.Fatalf("order = %v, want %v", order, want)
		}
		if got := f.net.dials(); !slices.Equal(got, []string{"192.0.2.1:80", "192.0.2.2:80"}) {
			t.Fatalf("direct dials = %v", got)
		}
	})
	t.Run("an address after a proxy-routed one is not dialed", func(t *testing.T) {
		f := newRaceFixtureConfig(t, reverseRouteConfig(t), []string{"192.0.2.1", "10.0.0.1", "192.0.2.2"}, map[string]string{"192.0.2.1:80": "refused", "192.0.2.2:80": "open"})
		failure := errors.New("the upstream is down")
		f.p.dial = func(context.Context, string, string) (net.Conn, error) { return nil, failure }
		r := receive(t, f.connect())
		if !errors.Is(r.err, failure) {
			t.Fatalf("err = %v, want %v", r.err, failure)
		}
		if got := f.net.dials(); !slices.Equal(got, []string{"192.0.2.1:80"}) {
			t.Fatalf("direct dials = %v, want only the one before the proxy-routed address", got)
		}
	})
}

func TestRaceConnectTimeoutIsTheTotalForAProxyRoutedAddress(t *testing.T) {
	const limit = 400 * time.Millisecond
	// The direct address fails after 250 ms, and the upstream proxy never
	// answers. The whole request has to end at the limit, not 250 ms plus a
	// second limit.
	check := func(t *testing.T, f *raceFixture) {
		t.Helper()
		start := time.Now()
		r := receive(t, f.connect())
		if r.err == nil {
			r.conn.Close()
			t.Fatal("a silent upstream was reached")
		}
		if d := time.Since(start); d < 300*time.Millisecond || d > 550*time.Millisecond {
			t.Fatalf("gave up after %v, want about %v in total", d, limit)
		}
		if !strings.Contains(r.err.Error(), "dial 192.0.2.1:80: refused") {
			t.Errorf("err = %v, want the error of the first attempt to lead", r.err)
		}
		if !errors.Is(r.err, context.DeadlineExceeded) {
			t.Errorf("err = %v, want the deadline error of the upstream too", r.err)
		}
	}
	t.Run("tunnel through an agent", func(t *testing.T) {
		cfg := reverseRouteConfig(t)
		cfg.ConnectTimeout = limit
		f := newRaceFixtureConfig(t, cfg, []string{"192.0.2.1", "10.0.0.1"}, map[string]string{"192.0.2.1:80": "slow refused"})
		f.p.dial = func(ctx context.Context, name, target string) (net.Conn, error) {
			// What reverse.Server.Dial does with the time it is given.
			timer := time.NewTimer(time.Until(deadline.Of(ctx, time.Hour)))
			defer timer.Stop()
			select {
			case <-timer.C:
				return nil, context.DeadlineExceeded
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		check(t, f)
	})
	t.Run("upstream proxy", func(t *testing.T) {
		name := "a"
		u, _ := url.Parse("http://192.0.2.50:3128")
		cfg := &Config{
			Upstreams:      map[string]*Upstream{name: {URL: u}},
			ConnectTimeout: limit,
			policy:         policy{ips: []ipRule{{prefix: netip.MustParsePrefix("10.0.0.0/8"), route: UpstreamRoute(name)}}},
		}
		f := newRaceFixtureConfig(t, cfg, []string{"192.0.2.1", "10.0.0.1"}, map[string]string{"192.0.2.1:80": "slow refused", "192.0.2.50:3128": "silent"})
		check(t, f)
		if got := f.net.dials(); !slices.Equal(got, []string{"192.0.2.1:80", "192.0.2.50:3128"}) {
			t.Fatalf("dials = %v", got)
		}
	})
}

func TestRaceProxyFailureAfterDirectFailureReportsBoth(t *testing.T) {
	f := newRaceFixtureConfig(t, reverseRouteConfig(t), []string{"192.0.2.1", "10.0.0.1"}, map[string]string{"192.0.2.1:80": "refused"})
	failure := errors.New("the upstream is down")
	f.p.dial = func(context.Context, string, string) (net.Conn, error) { return nil, failure }
	r := receive(t, f.connect())
	if r.err == nil || !errors.Is(r.err, failure) || !strings.HasPrefix(r.err.Error(), "dial 192.0.2.1:80: refused (then through upstream \"a\": the upstream is down)") {
		t.Fatalf("err = %v, want the first attempt's error followed by the proxy's", r.err)
	}
}
