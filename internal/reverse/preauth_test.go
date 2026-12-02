package reverse

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"http-proxy/internal/advanced"
	"http-proxy/internal/configfile"
	"http-proxy/internal/listen"
	"http-proxy/internal/listen/listentest"
	"http-proxy/internal/logging"
)

func TestRejectionsCloseTheConnection(t *testing.T) {
	var closed bool
	s := NewServer(func(u, p string) (string, bool) { return "agent", closed }, time.Second, nil)
	defer s.Close()
	for _, tc := range []struct {
		name   string
		build  func() *http.Request
		status int
	}{
		{"HTTP/1.1", func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, "https://example/", nil)
			r.SetBasicAuth("agent", "secret")
			return r
		}, http.StatusHTTPVersionNotSupported},
		{"no credentials", func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, "https://example/", nil)
			r.ProtoMajor = 2
			return r
		}, http.StatusUnauthorized},
		{"wrong credentials", func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, "https://example/", nil)
			r.ProtoMajor = 2
			r.SetBasicAuth("agent", "wrong")
			return r
		}, http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, tc.build())
			if w.Code != tc.status || w.Header().Get("Connection") != "close" {
				t.Errorf("status %d, Connection %q; want %d and close", w.Code, w.Header().Get("Connection"), tc.status)
			}
		})
	}

	t.Run("server closed", func(t *testing.T) {
		closed = true
		s.Close()
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "https://example/", nil)
		r.ProtoMajor = 2
		r.SetBasicAuth("agent", "secret")
		s.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusServiceUnavailable || w.Header().Get("Connection") != "close" {
			t.Errorf("status %d, Connection %q; want 503 and close", w.Code, w.Header().Get("Connection"))
		}
	})
}

func TestFailedLoginWarningsAreRateLimited(t *testing.T) {
	log, out := testLogger(t)
	s := NewServer(func(u, p string) (string, bool) { return "agent", false }, time.Second, log)
	defer s.Close()
	now := time.Unix(1000, 0)
	s.failedLogins.SetClock(func() time.Time { return now })

	attempt := func(user string) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "https://example/", nil)
		r.ProtoMajor = 2
		if user != "" {
			r.SetBasicAuth(user, "wrong")
		}
		s.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("status %d", w.Code)
		}
	}
	attempt("one")
	attempt("two")
	attempt("")
	now = now.Add(9 * time.Second)
	attempt("three")
	now = now.Add(time.Second)
	attempt("")

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("logged %d lines, want 2:\n%s", len(lines), out)
	}
	if !strings.HasSuffix(lines[0], ` [warn] agent from 192.0.2.1:1234 failed authentication as "one"`) {
		t.Errorf("first line = %q", lines[0])
	}
	if !strings.HasSuffix(lines[1], ` [warn] agent from 192.0.2.1:1234 sent no credentials (3 similar messages suppressed)`) {
		t.Errorf("second line = %q", lines[1])
	}
}

// preauthServer serves s on a plain listener with a short auth timeout, as the
// reverse proxy does for agents.
func preauthServer(t *testing.T, s *Server, log *logging.Logger) string {
	t.Helper()
	port := listentest.FreePort(t)
	addr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port))
	g, err := listen.Open(listen.Options{Field: "agent_listener.listen", Scheme: "HTTP", AuthTimeout: 300 * time.Millisecond}, configfile.Listen{Addrs: []netip.AddrPort{addr}}, log)
	if err != nil {
		t.Fatal(err)
	}
	srv := listen.NewServer(s.Handler(), advanced.ListenersConfig{
		AuthTimeout: 300 * time.Millisecond, HeaderTimeout: 10 * time.Second, IdleTimeout: 10 * time.Second,
		PingIdle: 30 * time.Second, PingTimeout: 15 * time.Second,
	}, log)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- g.Serve(ctx, srv, false) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	for range 100 {
		if c, err := net.Dial("tcp", addr.String()); err == nil {
			c.Close()
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	return addr.String()
}

func TestAgentPortAuthTimeout(t *testing.T) {
	log, _ := testLogger(t)
	s := NewServer(func(u, p string) (string, bool) { return u, p == "secret" }, time.Second, log)
	defer s.Close()
	address := preauthServer(t, s, log)

	t.Run("a rejected login closes the connection", func(t *testing.T) {
		var dials atomic.Int32
		tr := &http2.Transport{AllowHTTP: true, DialTLSContext: func(ctx context.Context, network, a string, _ *tls.Config) (net.Conn, error) {
			dials.Add(1)
			return (&net.Dialer{}).DialContext(ctx, network, a)
		}}
		defer tr.CloseIdleConnections()
		for i := range 2 {
			req, _ := http.NewRequest(http.MethodPost, "http://"+address, nil)
			req.SetBasicAuth("agent", "wrong")
			resp, err := (&http.Client{Transport: tr, Timeout: 3 * time.Second}).Do(req)
			if err != nil {
				t.Fatalf("attempt %d: %v", i, err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("attempt %d: status %d", i, resp.StatusCode)
			}
		}
		if got := dials.Load(); got != 2 {
			t.Errorf("dialed %d connections, want one per rejected login", got)
		}
	})

	t.Run("a connection that never logs in is closed", func(t *testing.T) {
		conn, err := net.Dial("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		io.WriteString(conn, http2.ClientPreface)
		if err := http2.NewFramer(conn, conn).WriteSettings(); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		conn.SetReadDeadline(start.Add(3 * time.Second))
		if _, err := io.Copy(io.Discard, conn); err != nil || time.Since(start) > 2*time.Second {
			t.Errorf("closed after %v with %v", time.Since(start), err)
		}
	})

	t.Run("an agent that logged in stays connected past the auth timeout", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- Run(ctx, func() ClientOptions {
				return ClientOptions{Address: "http://" + address, Username: "agent", Password: "secret", RetryDelay: 10 * time.Millisecond, Handler: echoConnectHandler(t)}
			})
		}()
		defer func() {
			cancel()
			<-done
		}()
		waitConnected(t, s)
		time.Sleep(time.Second)
		verifyEchoDial(t, s, "agent")
	})
}
