package listen

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"http-proxy/internal/advanced"
	"http-proxy/internal/listen/listentest"
	"http-proxy/internal/logging"
)

const testAuthTimeout = 200 * time.Millisecond

// authHandler marks the connection of "/accept" as accepted, like a handler
// that got past authentication, and answers "/reject" without doing so.
// "/hijack" is accepted, then takes over the connection and holds it until the
// peer closes it.
func authHandler(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/accept":
		MarkAccepted(r.Context())
	case "/slow":
		// A handler that is still running when its connection is closed.
		time.Sleep(4 * testAuthTimeout)
	case "/hijack":
		MarkAccepted(r.Context())
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
		io.Copy(io.Discard, conn)
		return
	}
	io.WriteString(w, "ok")
}

func debugLogger(t *testing.T) (*logging.Logger, func() string) {
	t.Helper()
	dir := t.TempDir()
	mainFile := filepath.Join(dir, "main.log")
	accessFile := filepath.Join(dir, "access.log")
	log, err := logging.Open(logging.Config{Level: slog.LevelDebug, File: mainFile, Access: logging.AccessConfig{Enabled: true, File: accessFile}}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })
	return log, func() string {
		mainData, _ := os.ReadFile(mainFile)
		accessData, _ := os.ReadFile(accessFile)
		return string(mainData) + string(accessData)
	}
}

func authLimits() advanced.ListenersConfig {
	return advanced.ListenersConfig{
		AuthTimeout:   testAuthTimeout,
		HeaderTimeout: 10 * time.Second,
		IdleTimeout:   10 * time.Second,
		PingIdle:      30 * time.Second,
		PingTimeout:   15 * time.Second,
	}
}

// authServer serves authHandler on a new listener, as the programs do.
func authServer(t *testing.T, useTLS bool, limits advanced.ListenersConfig) (g *Group, address string, logged func() string) {
	t.Helper()
	log, logged := debugLogger(t)
	port := listentest.FreePort(t)
	g, err := Open(Options{Field: "listen", Scheme: "HTTP", AuthTimeout: limits.AuthTimeout}, listed(t, local(port)), log)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(http.HandlerFunc(authHandler), limits, log)
	if useTLS {
		srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{testCertificate(t)}}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- g.Serve(ctx, srv, useTLS) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	waitDialable(t, local(port))
	return g, local(port), logged
}

func waitDialable(t *testing.T, address string) {
	t.Helper()
	for range 100 {
		if dialable(address) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s is not open", address)
}

// closedWithin reads from conn until the server closes it, and returns how
// long that took. It fails the test if the connection is still open after max.
func closedWithin(t *testing.T, conn net.Conn, max time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	conn.SetReadDeadline(start.Add(max))
	_, err := io.Copy(io.Discard, conn)
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("connection still open after %v", max)
	}
	return time.Since(start)
}

func TestAuthTimeoutClosesConnectionWithoutAcceptedRequest(t *testing.T) {
	_, address, logged := authServer(t, false, authLimits())

	t.Run("silent", func(t *testing.T) {
		conn, err := net.Dial("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if took := closedWithin(t, conn, 3*time.Second); took < testAuthTimeout/2 {
			t.Errorf("closed after %v, want about %v", took, testAuthTimeout)
		}
	})

	t.Run("rejected request", func(t *testing.T) {
		c := connect(t, address, false)
		if body, err := c.get("/reject"); err != nil || body != "ok" {
			t.Fatalf("get = %q, %v", body, err)
		}
		if !c.closed() {
			t.Error("connection stayed open although no request was accepted")
		}
	})

	waitLogged(t, logged, `error="closed: no accepted request within 200ms"`)
	if strings.Contains(logged(), "[debug]") || strings.Contains(logged(), "[warn]") {
		t.Errorf("auth timeout logged to main log instead of access log:\n%s", logged())
	}
}

func waitLogged(t *testing.T, logged func() string, want string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(logged(), want) {
		if time.Now().After(deadline) {
			t.Fatalf("log lacks %q:\n%s", want, logged())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestAuthTimeoutStopsAfterAcceptedRequest(t *testing.T) {
	limits := authLimits()
	limits.IdleTimeout = 1500 * time.Millisecond
	_, address, _ := authServer(t, false, limits)

	c := connect(t, address, false)
	if body, err := c.get("/accept"); err != nil || body != "ok" {
		t.Fatalf("get = %q, %v", body, err)
	}
	time.Sleep(3 * testAuthTimeout)
	if body, err := c.get("/reject"); err != nil || body != "ok" {
		t.Fatalf("request after the auth timeout = %q, %v", body, err)
	}
	// The idle timeout still applies to the accepted connection.
	start := time.Now()
	if !c.closed() {
		t.Fatal("idle accepted connection stayed open")
	}
	if took := time.Since(start); took < time.Second {
		t.Errorf("closed after %v, want about the idle timeout", took)
	}
}

func TestAuthTimeoutDoesNotCloseHijackedConnection(t *testing.T) {
	_, address, _ := authServer(t, false, authLimits())
	c := connect(t, address, false)
	if _, err := c.get("/hijack"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * testAuthTimeout)
	if _, err := io.WriteString(c.conn, "ping"); err != nil {
		t.Fatalf("write to hijacked connection: %v", err)
	}
	c.conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	var one [1]byte
	_, err := c.conn.Read(one[:])
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("hijacked connection was closed: %v", err)
	}
}

func TestAuthTimeoutOverTLS(t *testing.T) {
	_, address, _ := authServer(t, true, authLimits())

	t.Run("HTTP/1.1 without an accepted request", func(t *testing.T) {
		c := connect(t, address, true)
		if !c.closed() {
			t.Error("connection stayed open")
		}
	})

	t.Run("HTTP/1.1 with an accepted request", func(t *testing.T) {
		c := connect(t, address, true)
		if _, err := c.get("/accept"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(3 * testAuthTimeout)
		if body, err := c.get("/reject"); err != nil || body != "ok" {
			t.Fatalf("request after the auth timeout = %q, %v", body, err)
		}
	})

	t.Run("HTTP/2 connection with an accepted request", func(t *testing.T) {
		var dials atomic.Int32
		tr := &http2.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
				dials.Add(1)
				return tls.Dial(network, addr, cfg)
			},
		}
		defer tr.CloseIdleConnections()
		hc := &http.Client{Transport: tr, Timeout: 5 * time.Second}
		for i, path := range []string{"/accept", "/reject"} {
			if i == 1 {
				time.Sleep(3 * testAuthTimeout)
			}
			resp, err := hc.Get("https://" + address + path)
			if err != nil {
				t.Fatalf("request %d: %v", i, err)
			}
			resp.Body.Close()
		}
		if got := dials.Load(); got != 1 {
			t.Errorf("dialed %d connections, want 1 reused connection", got)
		}
	})
}

func TestAuthTimeoutOverH2C(t *testing.T) {
	_, address, _ := authServer(t, false, authLimits())

	t.Run("connection without a request", func(t *testing.T) {
		conn, err := net.Dial("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
			t.Fatal(err)
		}
		if err := http2.NewFramer(conn, conn).WriteSettings(); err != nil {
			t.Fatal(err)
		}
		if took := closedWithin(t, conn, 3*time.Second); took < testAuthTimeout/2 {
			t.Errorf("closed after %v, want about %v", took, testAuthTimeout)
		}
	})

	t.Run("connection with an accepted request", func(t *testing.T) {
		var dials atomic.Int32
		tr := &http2.Transport{
			AllowHTTP: true,
			DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
				dials.Add(1)
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, addr)
			},
		}
		defer tr.CloseIdleConnections()
		hc := &http.Client{Transport: tr, Timeout: 5 * time.Second}
		for i, path := range []string{"/accept", "/reject"} {
			if i == 1 {
				time.Sleep(3 * testAuthTimeout)
			}
			resp, err := hc.Get("http://" + address + path)
			if err != nil {
				t.Fatalf("request %d: %v", i, err)
			}
			resp.Body.Close()
		}
		if got := dials.Load(); got != 1 {
			t.Errorf("dialed %d connections, want 1 reused connection", got)
		}
	})
}

func TestSetAuthTimeoutAppliesToLaterConnections(t *testing.T) {
	g, address, _ := authServer(t, false, authLimits())
	before := connect(t, address, false)
	// The answer shows that the listener has accepted the connection.
	if _, err := before.get("/reject"); err != nil {
		t.Fatal(err)
	}
	g.SetAuthTimeout(time.Hour)
	// The connection that was accepted earlier keeps the old limit.
	if !before.closed() {
		t.Error("connection from before the change stayed open")
	}
	after := connect(t, address, false)
	after.conn.SetReadDeadline(time.Now().Add(3 * testAuthTimeout))
	if _, err := after.r.ReadByte(); err == nil {
		t.Fatal("unexpected data")
	} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Errorf("connection after the change was closed: %v", err)
	}
}

func TestMarkAcceptedWithoutListener(t *testing.T) {
	// A handler used without a listener, as in tests, must not fail.
	MarkAccepted(context.Background())
}

func TestNewServer(t *testing.T) {
	log, _ := testLogger(t)
	cfg := advanced.ListenersConfig{HeaderTimeout: 3 * time.Second, IdleTimeout: 4 * time.Second, PingIdle: 5 * time.Second, PingTimeout: 6 * time.Second}
	srv := NewServer(http.NotFoundHandler(), cfg, log)
	if srv.ReadHeaderTimeout != 3*time.Second || srv.IdleTimeout != 4*time.Second {
		t.Errorf("timeouts = %v, %v", srv.ReadHeaderTimeout, srv.IdleTimeout)
	}
	if srv.HTTP2 == nil || srv.HTTP2.SendPingTimeout != 5*time.Second || srv.HTTP2.PingTimeout != 6*time.Second {
		t.Errorf("HTTP2 = %+v", srv.HTTP2)
	}
	if !srv.Protocols.UnencryptedHTTP2() || srv.ErrorLog == nil || srv.Handler == nil {
		t.Errorf("server = %+v", srv)
	}
}

func TestNewServerSendsHTTP2Pings(t *testing.T) {
	log, _ := testLogger(t)
	port := listentest.FreePort(t)
	g, err := Open(testOptions, listed(t, local(port)), log)
	if err != nil {
		t.Fatal(err)
	}
	cfg := advanced.ListenersConfig{HeaderTimeout: time.Second, IdleTimeout: time.Minute, PingIdle: 100 * time.Millisecond, PingTimeout: time.Second}
	srv := NewServer(http.NotFoundHandler(), cfg, log)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- g.Serve(ctx, srv, false) }()
	defer func() {
		cancel()
		<-done
	}()
	waitDialable(t, local(port))

	conn, err := net.Dial("tcp", local(port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, http2.ClientPreface)
	fr := http2.NewFramer(conn, conn)
	if err := fr.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		frame, err := fr.ReadFrame()
		if err != nil {
			t.Fatalf("no PING frame from the server: %v", err)
		}
		if p, ok := frame.(*http2.PingFrame); ok && !p.IsAck() {
			return
		}
	}
}

func TestReloadClosingAnUnacceptedConnectionStopsItsAuthTimer(t *testing.T) {
	g, address, logged := authServer(t, false, authLimits())
	c := connect(t, address, false)
	// The request is not accepted, and its handler is still running when the
	// reload closes the connection, so net/http does not close it first.
	if _, err := io.WriteString(c.conn, "GET /slow HTTP/1.1\r\nHost: test\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(testAuthTimeout / 4)
	g.Reload(listed(t, local(listentest.FreePort(t))))
	if !c.closed() {
		t.Fatal("the reload did not close the connection of the removed address")
	}
	time.Sleep(6 * testAuthTimeout)
	if strings.Contains(logged(), "no accepted request") {
		t.Errorf("the auth timeout was logged for a connection the reload closed:\n%s", logged())
	}
}
