package reverse

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"http-proxy/internal/advanced"
	"http-proxy/internal/peerhttp"
)

// connectProxy starts a proxy that answers every CONNECT with reply, and
// returns its URL.
func connectProxy(t *testing.T, reply string) *url.URL {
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
			go func() {
				defer c.Close()
				if _, err := http.ReadRequest(bufio.NewReader(c)); err == nil {
					io.WriteString(c, reply)
				}
			}()
		}
	}()
	u, err := url.Parse("http://" + ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestDialReverseLimitsTheProxyResponse(t *testing.T) {
	dial := func(reply string) error {
		conn, err := dialReverse(context.Background(), "tcp", "agent.example:80", nil, false, connectProxy(t, reply), 5*time.Second, advanced.TCPConfig{})
		if err == nil {
			conn.Close()
		}
		return err
	}
	for name, tc := range map[string]struct{ reply, want string }{
		"long header":           {"HTTP/1.1 200 OK\r\nX-Padding: " + strings.Repeat("a", 70<<10) + "\r\n\r\n", "proxy CONNECT: response headers larger than 64 KiB"},
		"many headers":          {"HTTP/1.1 200 OK\r\n" + strings.Repeat("X-Padding: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n", 2000) + "\r\n", "proxy CONNECT: response headers larger than 64 KiB"},
		"endless status":        {"HTTP/1.1 200 " + strings.Repeat("a", 1<<20), "proxy CONNECT: response headers larger than 64 KiB"},
		"refusal with a reason": {"HTTP/1.1 403 " + strings.Repeat("\x01\"\\\u4e16", 500) + "\r\nContent-Length: 0\r\n\r\n", "proxy CONNECT: 403 Forbidden"},
		"unknown status":        {"HTTP/1.1 599 whatever the proxy says\r\nContent-Length: 0\r\n\r\n", "proxy CONNECT: 599"},
		"malformed status line": {"\x01\x02\xff\"BOGUS\r\n\r\n", "proxy CONNECT: malformed HTTP response"},
	} {
		if err := dial(tc.reply); err == nil || err.Error() != tc.want {
			t.Errorf("%s: error = %v, want %q", name, err, tc.want)
		}
	}
	// Headers that fit are accepted.
	if err := dial("HTTP/1.1 200 OK\r\nX-Padding: " + strings.Repeat("a", 60<<10) + "\r\n\r\n"); err != nil {
		t.Errorf("headers of 60 KiB: %v", err)
	}
}

// statusServer is an HTTP/2 server without TLS that answers every request with
// the :status pseudo-header status, and with padding bytes of other headers. It
// returns its address.
func statusServer(t *testing.T, status string, padding int) string {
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
			go serveStatus(c, status, padding)
		}
	}()
	return ln.Addr().String()
}

func serveStatus(c net.Conn, status string, padding int) {
	defer c.Close()
	if _, err := io.ReadFull(c, make([]byte, len(http2.ClientPreface))); err != nil {
		return
	}
	fr := http2.NewFramer(c, c)
	fr.WriteSettings()
	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	for {
		frame, err := fr.ReadFrame()
		if err != nil {
			return
		}
		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				fr.WriteSettingsAck()
			}
		case *http2.HeadersFrame:
			block.Reset()
			enc.WriteField(hpack.HeaderField{Name: ":status", Value: status})
			for i := 0; i < padding/100; i++ {
				enc.WriteField(hpack.HeaderField{Name: fmt.Sprintf("x-padding-%d", i), Value: strings.Repeat("a", 80)})
			}
			chunk := block.Bytes()
			first := true
			for len(chunk) > 0 {
				n := min(len(chunk), 10000)
				end := n == len(chunk)
				if first {
					fr.WriteHeaders(http2.HeadersFrameParam{StreamID: f.StreamID, BlockFragment: chunk[:n], EndHeaders: end, EndStream: true})
					first = false
				} else {
					fr.WriteContinuation(f.StreamID, end, chunk[:n])
				}
				chunk = chunk[n:]
			}
		}
	}
}

func TestPeerStatusIsNotLogged(t *testing.T) {
	// The reply says 401, padded with zeros, which HTTP/2 clients keep in
	// Response.Status.
	address := statusServer(t, "0000000401", 0)
	for name, tc := range map[string]struct {
		status, want string
	}{
		"padded": {"0000000401", `the reverse proxy rejected the credentials for "agent" (401 Unauthorized)`},
		"other":  {"0000000503", "registration failed: 503 Service Unavailable"},
		"custom": {"299", "registration failed: 299"},
	} {
		address := statusServer(t, tc.status, 0)
		_, _, err := runOnce(context.Background(), ClientOptions{Address: "http://" + address, Username: "agent", Password: "x", ConnectTimeout: 5 * time.Second})
		if err == nil || err.Error() != tc.want {
			t.Errorf("%s: registration error = %v, want %q", name, err, tc.want)
		}
	}

	// Dial reports the status of an agent that refuses a tunnel.
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	cc, err := (&http2.Transport{}).NewClientConn(conn)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	s := NewServer(nil, time.Second, nil)
	defer s.Close()
	s.sessions["agent"] = &session{cc: cc, conn: newCarrier(io.NopCloser(strings.NewReader("")), io.Discard), done: make(chan struct{})}
	if _, err := s.Dial(context.Background(), "agent", "example.com:80"); err == nil || err.Error() != "reverse CONNECT: 401 Unauthorized" {
		t.Errorf("Dial error = %v", err)
	}
}

func TestHTTP2ClientsLimitResponseHeaders(t *testing.T) {
	tr, err := linkTransport(&http.HTTP2Config{})
	if err != nil {
		t.Fatal(err)
	}
	if tr.MaxHeaderListSize != peerhttp.MaxHeaderBytes || peerhttp.MaxHeaderBytes != 64<<10 {
		t.Errorf("MaxHeaderListSize = %d", tr.MaxHeaderListSize)
	}
	// The registration client refuses a reply with more headers than that. A
	// reply that is accepted ends the link, as this server sends no more.
	for padding, wantErr := range map[int]string{
		10 << 10:  `connection closed`,
		200 << 10: "",
	} {
		address := statusServer(t, "200", padding)
		_, _, err := runOnce(context.Background(), ClientOptions{Address: "http://" + address, Username: "agent", Password: "x", ConnectTimeout: 5 * time.Second})
		if wantErr == "" && (err == nil || strings.Contains(err.Error(), "registration failed")) {
			t.Errorf("padding %d: error = %v, want the transport to refuse the headers", padding, err)
		}
		if wantErr != "" && (err == nil || err.Error() != wantErr) {
			t.Errorf("padding %d: error = %v, want %q", padding, err, wantErr)
		}
	}
}

func TestAgentListenerDoesNotLogNamesThatCannotBeUsernames(t *testing.T) {
	log, out, clock := testLoggerClock(t)
	s := NewServer(func(u, p string) (string, bool) { return "agent", false }, time.Second, log)
	defer s.Close()
	attempt := func(user string) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "https://example/", nil)
		r.ProtoMajor, r.Proto = 2, "HTTP/2.0"
		r.SetBasicAuth(user, "wrong")
		s.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("status %d", w.Code)
		}
	}
	for _, user := range []string{"Evil User", "evil\nuser", strings.Repeat("a", 5000), "ok1", "ok1", "ok1"} {
		attempt(user)
	}
	got := fixedDurations(out.String())
	for _, leaked := range []string{"Evil", "evil", "aaaa"} {
		if strings.Contains(got, leaked) {
			t.Errorf("the log has %q:\n%s", leaked, got)
		}
	}
	// Each kind of failure has one line, and then it is counted.
	if n := strings.Count(got, "\n"); n != 2 ||
		!strings.Contains(got, ` 401 sent=13 received=0 duration=0s route=(agent) error="authentication failed: invalid username"`) ||
		!strings.Contains(got, ` route=(agent) error="authentication failed as \"ok1\""`) {
		t.Fatalf("log:\n%s", got)
	}
	clock.Advance(10 * time.Second)
	for _, want := range []string{
		` 192.0.2.1 - - 401 route=(agent) error="authentication failed: invalid username" (2 more events happened)`,
		` 192.0.2.1 - - 401 route=(agent) error="authentication failed as \"ok1\"" (2 more events happened)`,
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no summary %q in\n%s", want, out)
		}
	}
}

func TestAgentListenerReportsMalformedCredentialsAndAggregatesRejections(t *testing.T) {
	log, out, clock := testLoggerClock(t)
	s := NewServer(func(u, p string) (string, bool) { return "agent", false }, time.Second, log)
	defer s.Close()
	serve := func(method, header string) int {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, "https://example/", nil)
		r.ProtoMajor, r.Proto = 2, "HTTP/2.0"
		if method != http.MethodPost {
			r.ProtoMajor, r.Proto = 1, "HTTP/1.1"
		}
		if header != "" {
			r.Header.Set("Authorization", header)
		}
		s.Handler().ServeHTTP(w, r)
		return w.Code
	}
	for _, header := range []string{"Basic !!!", "Basic !!!", "Basic bm8gY29sb24=", "", "", "Bearer x"} {
		if code := serve(http.MethodPost, header); code != http.StatusUnauthorized {
			t.Fatalf("%q: status %d", header, code)
		}
	}
	for i := 0; i < 4; i++ {
		if code := serve(http.MethodGet, ""); code != http.StatusHTTPVersionNotSupported {
			t.Fatalf("status %d", code)
		}
	}
	// The first of each kind has its own line.
	got := fixedDurations(out.String())
	for _, want := range []string{
		` 401 sent=13 received=0 duration=0s route=(agent) error="invalid credentials"`,
		` 401 sent=13 received=0 duration=0s route=(agent) error="no credentials"`,
		` 505 sent=21 received=0 duration=0s route=(agent) error="HTTP/2 POST required"`,
	} {
		if strings.Count(got, want) != 1 {
			t.Errorf("want one line with %q in\n%s", want, got)
		}
	}
	if n := strings.Count(got, "\n"); n != 3 {
		t.Errorf("%d lines:\n%s", n, got)
	}
	clock.Advance(10 * time.Second)
	for _, want := range []string{
		` 192.0.2.1 - - 401 route=(agent) error="invalid credentials" (2 more events happened)`,
		` 192.0.2.1 - - 401 route=(agent) error="no credentials" (2 more events happened)`,
		` 192.0.2.1 - - 505 route=(agent) error="HTTP/2 POST required" (3 more events happened)`,
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no summary %q in\n%s", want, out)
		}
	}
}

func TestErrorKeyDropsTheLocalAddress(t *testing.T) {
	reset := func(port int) error {
		return fmt.Errorf("wrapped: %w", &net.OpError{
			Op: "read", Net: "tcp",
			Source: &net.TCPAddr{IP: net.IPv4(10, 0, 0, 2), Port: port},
			Addr:   &net.TCPAddr{IP: net.IPv4(10, 0, 0, 9), Port: 8443},
			Err:    errors.New("read: connection reset by peer"),
		})
	}
	a, b := reset(51234), reset(51235)
	if a.Error() == b.Error() {
		t.Fatal("the errors do not differ")
	}
	want := "wrapped: read tcp 10.0.0.9:8443: read: connection reset by peer"
	if errorKey(a) != want || errorKey(b) != want {
		t.Errorf("keys = %q, %q, want %q", errorKey(a), errorKey(b), want)
	}
	refused := &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.IPv4(10, 0, 0, 9), Port: 8443}, Err: errors.New("connect: connection refused")}
	if errorKey(refused) != refused.Error() || errorKey(errors.New("plain")) != "plain" {
		t.Errorf("keys changed errors that have no local address")
	}
}

func TestRunAggregatesFailuresThatDifferInTheLocalPort(t *testing.T) {
	logger, logs, clock := testLoggerClock(t)
	var n atomic.Int32
	// A server that accepts and resets the connection, so that every attempt
	// fails with a read error that names a new local port.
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
			n.Add(1)
			c.(*net.TCPConn).SetLinger(0)
			c.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	address := "http://" + ln.Addr().String()
	Run(ctx, func() ClientOptions {
		return ClientOptions{Address: address, Username: "agent", Password: "x", ConnectTimeout: time.Second, RetryDelay: 20 * time.Millisecond, Log: logger}
	})
	if n.Load() < 4 {
		t.Fatalf("only %d attempts", n.Load())
	}
	// The local port is new for each attempt. Without it, a failure is logged
	// in full once, however many attempts it took. Different kinds of failure,
	// such as a reset on read and on write, are logged once each.
	port := regexp.MustCompile(`127\.0\.0\.1:\d+->`)
	seen := map[string]bool{}
	full := 0
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		full++
		key := port.ReplaceAllString(line[strings.Index(line, "["):], "")
		if seen[key] {
			t.Errorf("the same failure is logged twice, apart from the port:\n%s", logs)
		}
		seen[key] = true
	}
	if int32(full) >= n.Load() {
		t.Errorf("%d lines for %d attempts:\n%s", full, n.Load(), logs)
	}
	clock.Advance(time.Minute)
	if got := logs.String(); !regexp.MustCompile(`\[warn\] connection to `+regexp.QuoteMeta(address)+` failed: [^;]*\(\d+ more events? happened\)`).MatchString(got) ||
		regexp.MustCompile(`127\.0\.0\.1:\d+->[^;]*\(\d+ more`).MatchString(got) {
		t.Errorf("no summary, or one with the local address:\n%s", got)
	}
}

func TestDialRefusesMoreThan64KiBOfHeadersFromAnAgent(t *testing.T) {
	address := statusServer(t, "200", 200<<10)
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := linkTransport(&http.HTTP2Config{})
	if err != nil {
		t.Fatal(err)
	}
	cc, err := tr.NewClientConn(conn)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	s := NewServer(nil, time.Second, nil)
	defer s.Close()
	s.sessions["agent"] = &session{cc: cc, conn: newCarrier(io.NopCloser(strings.NewReader("")), io.Discard), done: make(chan struct{})}
	if c, err := s.Dial(context.Background(), "agent", "example.com:80"); err == nil {
		c.Close()
		t.Error("Dial accepted headers of 200 KiB from the agent")
	}
}

func TestAgentLinkRefusesMoreThan64KiBOfRequestHeaders(t *testing.T) {
	var password atomic.Value
	password.Store("secret")
	s, ts, roots := registrationServer(t, &password, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, func() ClientOptions {
			return ClientOptions{Address: ts.URL, Username: "agent", Password: "secret", Roots: roots, RetryDelay: 20 * time.Millisecond, Handler: tunnelHandler}
		})
	}()
	defer func() {
		cancel()
		<-done
	}()
	waitConnected(t, s)
	s.mu.Lock()
	sess := s.sessions["agent"]
	s.mu.Unlock()
	send := func(size int) error {
		req, _ := http.NewRequest(http.MethodConnect, "http://example.com:80", nil)
		req.Host = "example.com:80"
		for i := 0; i < size/1000; i++ {
			req.Header.Set(fmt.Sprintf("X-Padding-%d", i), strings.Repeat("b", 900))
		}
		resp, err := sess.cc.RoundTrip(req)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	if err := send(10 << 10); err != nil {
		t.Errorf("headers of 10 KiB: %v", err)
	}
	// The agent announces its limit, and the reverse proxy does not send more.
	if err := send(200 << 10); err == nil || !strings.Contains(err.Error(), "larger than peer's advertised limit") {
		t.Errorf("headers of 200 KiB: error = %v", err)
	}
}

// A proxy that takes the connection and never answers does not hold the agent
// when it is stopped, or when its options change, or when its time is up.
func TestDialReverseEndsWhenTheContextEndsDuringTheProxyHandshake(t *testing.T) {
	stalled, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stalled.Close() })
	go func() {
		for {
			c, err := stalled.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	proxyURL, err := url.Parse("http://" + stalled.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	for name, timeout := range map[string]time.Duration{"with a timeout": time.Minute, "without a timeout": 0} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			result := make(chan error, 1)
			go func() {
				conn, err := dialReverse(ctx, "tcp", "agent.example:80", nil, false, proxyURL, timeout, advanced.TCPConfig{})
				if err == nil {
					conn.Close()
				}
				result <- err
			}()
			select {
			case err := <-result:
				t.Fatalf("dialReverse returned %v before the context ended", err)
			case <-time.After(200 * time.Millisecond):
			}
			cancel()
			select {
			case err := <-result:
				if !errors.Is(err, context.Canceled) {
					t.Errorf("error = %v, want the cancellation", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("dialReverse did not return after the context ended")
			}
		})
	}
}

// The same through the agent: the connect time ends the attempt, and the error
// says that time was up.
func TestRunOnceEndsWhenTheConnectTimeIsUpDuringTheProxyHandshake(t *testing.T) {
	stalled, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stalled.Close() })
	go func() {
		for {
			c, err := stalled.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	proxyURL, err := url.Parse("http://" + stalled.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, _, err = runOnce(context.Background(), ClientOptions{Address: "http://agent-target.example:80", Username: "agent", Password: "secret", ProxyURL: proxyURL, ConnectTimeout: 300 * time.Millisecond})
	if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("error = %v, want the deadline", err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("took %v", took)
	}
}
