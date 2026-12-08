package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// blockedProxy serves cfg with a resolver and a dialer that count what they
// are asked, so that a test can tell that a blocked destination reached
// neither. The resolver answers with addrs.
type blockedProxy struct {
	server  *httptest.Server
	out     *logBuffer
	lookups atomic.Int32
	dials   atomic.Int32
}

func newBlockedProxy(t *testing.T, config string, addrs ...string) *blockedProxy {
	t.Helper()
	cfg, err := loadTestConfig(t, config)
	if err != nil {
		t.Fatal(err)
	}
	log, out := accessLogger(t, true)
	var current atomic.Pointer[Config]
	current.Store(cfg)
	handler := NewProxyHandler(&current, log).(*proxyHandler)
	b := &blockedProxy{out: out}
	var resolved []netip.Addr
	for _, a := range addrs {
		resolved = append(resolved, netip.MustParseAddr(a))
	}
	handler.lookup = func(context.Context, string) ([]netip.Addr, error) {
		b.lookups.Add(1)
		return resolved, nil
	}
	handler.netDial = func(_ context.Context, _, address string) (net.Conn, error) {
		b.dials.Add(1)
		return nil, fmt.Errorf("dial %s: refused", address)
	}
	b.server = httptest.NewServer(handler)
	t.Cleanup(b.server.Close)
	return b
}

// connect sends CONNECT target and returns the status of the reply.
func (b *blockedProxy) connect(t *testing.T, target string) (int, string) {
	t.Helper()
	conn, err := net.Dial("tcp", strings.TrimPrefix(b.server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// get sends a plain HTTP request for rawURL through the proxy.
func (b *blockedProxy) get(t *testing.T, rawURL string) (int, string) {
	t.Helper()
	proxyURL, _ := url.Parse(b.server.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()
	resp, err := client.Get(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func TestBlockedDestinationIsRefusedWith403(t *testing.T) {
	const config = `{
		"defaults":{"unqualified_domain":false},
		"ip":{"10.0.0.0/8":false,"10.1.0.0/16":null,"2001:db8::/32":false},
		"domain":{"*.blocked.example":false,"exact.example":false}
	}`
	for _, tc := range []struct {
		name, target string
		// lookups is how many times the proxy may resolve a name.
		lookups int
	}{
		{"IPv4 literal", "10.2.3.4:443", 0},
		{"IPv6 literal", "[2001:db8::1]:443", 0},
		{"domain wildcard", "www.blocked.example:443", 0},
		{"exact domain", "exact.example:443", 0},
		{"default for an unqualified name", "printer:443", 0},
	} {
		t.Run(tc.name+"/CONNECT", func(t *testing.T) {
			b := newBlockedProxy(t, config, "192.0.2.1")
			status, body := b.connect(t, tc.target)
			if status != http.StatusForbidden || !strings.Contains(body, "blocked by routing rule") {
				t.Fatalf("status = %d, body = %q; want 403 blocked by routing rule", status, body)
			}
			if got := b.lookups.Load(); int(got) != tc.lookups {
				t.Errorf("%d lookups, want %d", got, tc.lookups)
			}
			if got := b.dials.Load(); got != 0 {
				t.Errorf("%d dials, want none", got)
			}
			b.out.waitFor(t, stamp+`127\.0\.0\.1:\d+ - "CONNECT `+regexp.QuoteMeta(tc.target)+` HTTP/1\.1" 403 sent=\d+ received=0 duration=\S+ route=\(blocked\) error="blocked by routing rule"$`)
		})
		t.Run(tc.name+"/GET", func(t *testing.T) {
			b := newBlockedProxy(t, config, "192.0.2.1")
			status, body := b.get(t, "http://"+tc.target+"/")
			if status != http.StatusForbidden || !strings.Contains(body, "blocked by routing rule") {
				t.Fatalf("status = %d, body = %q; want 403 blocked by routing rule", status, body)
			}
			if b.lookups.Load() != 0 || b.dials.Load() != 0 {
				t.Errorf("%d lookups and %d dials, want none", b.lookups.Load(), b.dials.Load())
			}
			b.out.waitFor(t, `"GET http://`+regexp.QuoteMeta(tc.target)+`/ HTTP/1\.1" 403 .* route=\(blocked\) error="blocked by routing rule"$`)
		})
	}
}

func TestBlockedDestinationMakesExceptionsReachable(t *testing.T) {
	// The exception under a blocked network is routed directly, and what
	// fails there is a 502, not a block.
	b := newBlockedProxy(t, `{"ip":{"10.0.0.0/8":false,"10.1.0.0/16":null}}`)
	if status, _ := b.connect(t, "10.1.2.3:443"); status != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502 for the excepted subnet", status)
	}
	if got := b.dials.Load(); got != 1 {
		t.Fatalf("%d dials, want 1", got)
	}
	b.out.waitFor(t, `"CONNECT 10\.1\.2\.3:443 HTTP/1\.1" 502 .* route=\(direct\) error="dial 10\.1\.2\.3:443: refused"$`)
	if status, _ := b.connect(t, "10.2.2.3:443"); status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 for the rest of the network", status)
	}
}

func TestDomainRoutedNullBlocksOnItsAddresses(t *testing.T) {
	const config = `{"ip":{"10.0.0.0/8":false}}`
	t.Run("a blocked first address", func(t *testing.T) {
		b := newBlockedProxy(t, config, "10.0.0.1", "192.0.2.1")
		status, body := b.connect(t, "example.com:443")
		if status != http.StatusForbidden || !strings.Contains(body, "blocked by routing rule") {
			t.Fatalf("status = %d, body = %q; want 403", status, body)
		}
		if b.lookups.Load() != 1 || b.dials.Load() != 0 {
			t.Fatalf("%d lookups and %d dials, want 1 and 0", b.lookups.Load(), b.dials.Load())
		}
		b.out.waitFor(t, `"CONNECT example\.com:443 HTTP/1\.1" 403 .* route=\(blocked\) error="blocked by routing rule"$`)
	})
	t.Run("a blocked address after a failure", func(t *testing.T) {
		b := newBlockedProxy(t, config, "192.0.2.1", "10.0.0.1", "192.0.2.2")
		if status, _ := b.connect(t, "example.com:443"); status != http.StatusBadGateway {
			t.Fatalf("status = %d, want 502", status)
		}
		if got := b.dials.Load(); got != 1 {
			t.Fatalf("%d dials, want only the address before the blocked one", got)
		}
		b.out.waitFor(t, `"CONNECT example\.com:443 HTTP/1\.1" 502 .* route=\(blocked\) error="dial 192\.0\.2\.1:443: refused \(then blocked by routing rule\)"$`)
	})
}

func TestDialHostBlockedAddress(t *testing.T) {
	blocked := func(t *testing.T) *Config {
		t.Helper()
		cfg, err := loadTestConfig(t, `{"ip":{"10.0.0.0/8":false}}`)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	t.Run("blocked first ends the walk without a dial", func(t *testing.T) {
		f := newRaceFixtureConfig(t, blocked(t), []string{"10.0.0.1", "192.0.2.1"}, map[string]string{"192.0.2.1:80": "open"})
		r := receive(t, f.connect())
		if !errors.Is(r.err, ErrBlocked) || r.err.Error() != "blocked by routing rule" {
			t.Fatalf("err = %v, want ErrBlocked", r.err)
		}
		if got := f.net.dials(); len(got) != 0 {
			t.Fatalf("dials = %v, want none", got)
		}
	})
	t.Run("failures lead and the blocked address ends the walk", func(t *testing.T) {
		f := newRaceFixtureConfig(t, blocked(t), []string{"192.0.2.1", "10.0.0.1", "192.0.2.2"}, map[string]string{"192.0.2.1:80": "refused", "192.0.2.2:80": "open"})
		r := receive(t, f.connect())
		if errors.Is(r.err, ErrBlocked) {
			t.Fatalf("err = %v, which would answer 403 after a failed connection", r.err)
		}
		if want := "dial 192.0.2.1:80: refused (then blocked by routing rule)"; r.err == nil || r.err.Error() != want {
			t.Fatalf("err = %v, want %q", r.err, want)
		}
		if got := f.net.dials(); !slices.Equal(got, []string{"192.0.2.1:80"}) {
			t.Fatalf("dials = %v, want only the address before the blocked one", got)
		}
	})
	t.Run("a connection before the blocked address wins", func(t *testing.T) {
		f := newRaceFixtureConfig(t, blocked(t), []string{"192.0.2.1", "10.0.0.1"}, map[string]string{"192.0.2.1:80": "open"})
		r := receive(t, f.connect())
		if r.err != nil {
			t.Fatal(r.err)
		}
		r.conn.Close()
		if got := f.net.dials(); !slices.Equal(got, []string{"192.0.2.1:80"}) {
			t.Fatalf("dials = %v", got)
		}
	})
	t.Run("a blocked address after the others of a raced run", func(t *testing.T) {
		f := newRaceFixtureConfig(t, blocked(t), []string{"192.0.2.1", "192.0.2.2", "10.0.0.1", "192.0.2.3"}, map[string]string{"192.0.2.1:80": "refused", "192.0.2.2:80": "refused", "192.0.2.3:80": "open"})
		r := receive(t, f.connect())
		if want := "dial 192.0.2.1:80: refused (then blocked by routing rule)"; r.err == nil || r.err.Error() != want {
			t.Fatalf("err = %v, want %q", r.err, want)
		}
		if got := f.net.dials(); !slices.Equal(got, []string{"192.0.2.1:80", "192.0.2.2:80"}) {
			t.Fatalf("dials = %v", got)
		}
	})
}

func TestDialHostAgentBlockAfterFailureIsNotABlock(t *testing.T) {
	// The upstream of the route reports a block, as an agent does, after a
	// direct attempt has failed: the first failure leads, so it is a 502.
	f := newRaceFixtureConfig(t, reverseRouteConfig(t), []string{"192.0.2.1", "10.0.0.1"}, map[string]string{"192.0.2.1:80": "refused"})
	f.p.dial = func(context.Context, string, string) (net.Conn, error) {
		return nil, fmt.Errorf("reverse agent %q: %w", "a", ErrBlocked)
	}
	r := receive(t, f.connect())
	want := `dial 192.0.2.1:80: refused (then through upstream "a": reverse agent "a": blocked by routing rule)`
	if r.err == nil || r.err.Error() != want || errors.Is(r.err, ErrBlocked) {
		t.Fatalf("err = %v, want %q that is not ErrBlocked", r.err, want)
	}
	// Without an earlier failure it is a block.
	f = newRaceFixtureConfig(t, reverseRouteConfig(t), []string{"10.0.0.1"}, nil)
	f.p.dial = func(context.Context, string, string) (net.Conn, error) {
		return nil, fmt.Errorf("reverse agent %q: %w", "a", ErrBlocked)
	}
	if r := receive(t, f.connect()); !errors.Is(r.err, ErrBlocked) {
		t.Fatalf("err = %v, want ErrBlocked", r.err)
	}
}

func TestBlockedRouteIsRecordedAsTheRoute(t *testing.T) {
	cfg, err := loadTestConfig(t, `{"defaults":{"ip":false}}`)
	if err != nil {
		t.Fatal(err)
	}
	f := newRaceFixtureConfig(t, cfg, nil, nil)
	info := &requestInfo{}
	if _, err := f.p.dialTarget(context.Background(), cfg, "192.0.2.1:80", info); !errors.Is(err, ErrBlocked) {
		t.Fatalf("err = %v, want ErrBlocked", err)
	}
	if info.route != "(blocked)" {
		t.Fatalf("route = %q, want (blocked)", info.route)
	}
	if got := f.net.dials(); len(got) != 0 {
		t.Fatalf("dials = %v, want none", got)
	}
}

func TestUpstreamProxyForbiddenIsNotABlock(t *testing.T) {
	// An upstream proxy that refuses a tunnel with 403 is a failed connection
	// for the client, which gets 502. Only a routing rule blocks.
	var connects atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		connects.Add(1)
		http.Error(w, "no tunnels", http.StatusForbidden)
	}))
	defer upstream.Close()
	cfg, err := loadTestConfig(t, fmt.Sprintf(`{"upstreams":{"u":{"host":%q}},"defaults":{"ip":"u"}}`, upstream.URL))
	if err != nil {
		t.Fatal(err)
	}
	log, out := accessLogger(t, true)
	server := loggedProxy(t, cfg, log)
	b := &blockedProxy{server: server, out: out}
	status, body := b.connect(t, "192.0.2.1:443")
	if status != http.StatusBadGateway || strings.Contains(body, "blocked") {
		t.Fatalf("CONNECT status = %d, body = %q; want 502 that does not say blocked", status, body)
	}
	status, body = b.get(t, "http://192.0.2.1/")
	if status != http.StatusBadGateway || strings.Contains(body, "blocked") {
		t.Fatalf("GET status = %d, body = %q; want 502 that does not say blocked", status, body)
	}
	if got := connects.Load(); got != 2 {
		t.Fatalf("upstream saw %d CONNECTs, want 2", got)
	}
	out.waitFor(t, `"CONNECT 192\.0\.2\.1:443 HTTP/1\.1" 502 .* route=u error="upstream CONNECT failed: 403`)
	out.waitFor(t, `"GET http://192\.0\.2\.1/ HTTP/1\.1" 502 .* route=u error="upstream CONNECT failed: 403`)
	if strings.Contains(out.String(), "blocked") {
		t.Fatalf("the access log says blocked:\n%s", out)
	}
}
