package listen

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"http-proxy/internal/listen/listentest"
	"http-proxy/internal/logging"
	"http-proxy/internal/logging/logtest"
)

func TestNewServerLimitsHeadersTo64KiB(t *testing.T) {
	log, _ := testLogger(t)
	if got := NewServer(http.NotFoundHandler(), authLimits(), log).MaxHeaderBytes; got != 64<<10 {
		t.Errorf("MaxHeaderBytes = %d", got)
	}
}

func TestHTTP1RequestHeadersOver64KiBAreRefused(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		_, address, _ := authServer(t, useTLS, authLimits())
		status := func(headerSize int) int {
			var conn net.Conn
			var err error
			if useTLS {
				conn, err = tls.Dial("tcp", address, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}}) // Test certificate.
			} else {
				conn, err = net.Dial("tcp", address)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			go func() {
				// The server answers before it has read all of the header.
				conn.Write([]byte("GET /accept HTTP/1.1\r\nHost: test\r\nX-Padding: " + strings.Repeat("a", headerSize) + "\r\n\r\n"))
			}()
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatalf("tls=%v size=%d: %v", useTLS, headerSize, err)
			}
			resp.Body.Close()
			return resp.StatusCode
		}
		if got := status(60 << 10); got != http.StatusOK {
			t.Errorf("tls=%v: a 60 KiB header got status %d", useTLS, got)
		}
		if got := status(70 << 10); got != http.StatusRequestHeaderFieldsTooLarge {
			t.Errorf("tls=%v: a 70 KiB header got status %d, want 431", useTLS, got)
		}
		if got := status(2 << 20); got != http.StatusRequestHeaderFieldsTooLarge {
			t.Errorf("tls=%v: a 2 MiB header got status %d, want 431", useTLS, got)
		}
	}
}

func TestHTTP2HeaderListOver64KiBIsRefused(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		_, address, _ := authServer(t, useTLS, authLimits())
		transport := &http2.Transport{AllowHTTP: !useTLS}
		scheme := "http"
		if useTLS {
			scheme = "https"
			transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // Test certificate.
		} else {
			transport.DialTLSContext = func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			}
		}
		defer transport.CloseIdleConnections()
		get := func(headerSize int) error {
			req, _ := http.NewRequest(http.MethodGet, scheme+"://"+address+"/accept", nil)
			// The fields are small, as the limit is on the list of all of them.
			for i := 0; i < headerSize/1000; i++ {
				req.Header.Set("X-Padding-"+strings.Repeat("a", i+1), strings.Repeat("b", 900))
			}
			resp, err := transport.RoundTrip(req)
			if err == nil {
				resp.Body.Close()
			}
			return err
		}
		if err := get(50 << 10); err != nil {
			t.Errorf("tls=%v: a header list of 50 KiB: %v", useTLS, err)
		}
		// The server announces its limit in its settings, and the client
		// refuses to send more.
		if err := get(200 << 10); err == nil || !strings.Contains(err.Error(), "larger than peer's advertised limit") {
			t.Errorf("tls=%v: a header list of 200 KiB: error = %v", useTLS, err)
		}
	}
}

func TestAuthTimeoutsAreAggregatedPerClient(t *testing.T) {
	dir := t.TempDir()
	access := dir + "/access.log"
	clock := logtest.NewClock(time.Date(2026, 12, 2, 23, 16, 1, 0, time.UTC))
	log, err := logging.OpenWithClock(logging.Config{Level: slog.LevelInfo, Access: logging.AccessConfig{Enabled: true, File: access}}, io.Discard, clock)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	port := listentest.FreePort(t)
	g, err := Open(Options{Field: "listen", Scheme: "HTTP", Route: "(agent)", AuthTimeout: testAuthTimeout}, listed(t, local(port)), log)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- g.Serve(ctx, NewServer(http.HandlerFunc(authHandler), authLimits(), log), false) }()
	defer func() {
		cancel()
		<-done
	}()
	waitDialable(t, local(port))
	for i := 0; i < 4; i++ {
		conn, err := net.Dial("tcp", local(port))
		if err != nil {
			t.Fatal(err)
		}
		closedWithin(t, conn, 3*time.Second)
		conn.Close()
	}
	logged := func() string { data, _ := os.ReadFile(access); return string(data) }
	waitLogged(t, logged, `error="closed: no accepted request within 200ms"`)
	time.Sleep(testAuthTimeout) // Let the others time out too.
	if n := strings.Count(logged(), "\n"); n != 1 {
		t.Fatalf("%d lines before the window ends:\n%s", n, logged())
	}
	clock.Advance(10 * time.Second)
	want := ` 127.0.0.1 - - - route=(agent) error="closed: no accepted request within 200ms" (3 more events happened)` + "\n"
	if got := logged(); !strings.HasSuffix(got, want) || strings.Count(got, "\n") != 2 {
		t.Errorf("log = %q, want a summary that ends with %q", got, want)
	}
}
