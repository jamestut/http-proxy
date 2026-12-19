package reverse

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"http-proxy/internal/deadline"
	"http-proxy/internal/logging/logtest"
	"http-proxy/internal/proxy"
)

func TestRegistrationStreamsReplacementAndRemoval(t *testing.T) {
	s := NewServer(func(u, p string) (string, bool) { return u, p == "secret" }, time.Second, nil)
	defer s.Close()
	ts := httptest.NewUnstartedServer(s.Handler())
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			t.Errorf("unexpected method: %s", r.Method)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		buf := make([]byte, 128)
		for {
			n, err := r.Body.Read(buf)
			if n > 0 {
				w.Write(buf[:n])
				w.(http.Flusher).Flush()
			}
			if err != nil {
				return
			}
		}
	})
	opts := func() ClientOptions {
		return ClientOptions{Address: ts.URL, Username: "agent", Password: "secret", Roots: roots, RetryDelay: time.Millisecond * 10, Handler: handler}
	}
	start := func() (context.CancelFunc, <-chan error) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- Run(ctx, opts) }()
		return cancel, done
	}
	cancel1, done1 := start()
	defer cancel1()
	waitDial := func() {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			c, err := s.Dial(ctx, "agent", "example.com:80")
			cancel()
			if err == nil {
				c.Close()
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("agent did not connect: %v", err)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	waitDial()
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			c, err := s.Dial(ctx, "agent", "example.com:80")
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			if _, err = c.Write([]byte("hello")); err != nil {
				t.Error(err)
				return
			}
			b := make([]byte, 5)
			if _, err = io.ReadFull(c, b); err != nil || string(b) != "hello" {
				t.Errorf("echo: %q %v", b, err)
			}
		}()
	}
	wg.Wait()
	cancel2, done2 := start()
	defer cancel2()
	select {
	case err := <-done1:
		if err != nil {
			t.Fatalf("old agent: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("old agent not terminated")
	}
	waitDial()
	s.Remove("agent")
	select {
	case err := <-done2:
		if err != nil {
			t.Fatalf("new agent: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("new agent not terminated")
	}
}

func TestRegistrationAuthenticationAndProtocol(t *testing.T) {
	s := NewServer(func(u, p string) (string, bool) { return u, p == "secret" }, time.Second, nil)
	defer s.Close()
	ts := httptest.NewUnstartedServer(s.Handler())
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}
	defer client.CloseIdleConnections()
	req := agentRequest(ts.URL)
	req.SetBasicAuth("agent", "wrong")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %s", resp.Status)
	}
	for name, change := range map[string]func(*http.Request){
		"GET":                 func(r *http.Request) { r.Method = http.MethodGet },
		"another path":        func(r *http.Request) { r.URL.Path = "/" },
		"absolute target":     func(r *http.Request) { r.URL.Scheme, r.URL.Host = "http", "example" },
		"HTTP/1.0":            func(r *http.Request) { r.ProtoMinor = 0 },
		"HTTP/2":              func(r *http.Request) { r.ProtoMajor, r.ProtoMinor = 2, 0 },
		"no Upgrade":          func(r *http.Request) { r.Header.Del("Upgrade") },
		"another protocol":    func(r *http.Request) { r.Header.Set("Upgrade", "websocket") },
		"no Connection":       func(r *http.Request) { r.Header.Del("Connection") },
		"Connection: closing": func(r *http.Request) { r.Header.Set("Connection", "close") },
	} {
		w, r := httptest.NewRecorder(), agentRequest("")
		r.SetBasicAuth("agent", "secret")
		change(r)
		s.Handler().ServeHTTP(w, r)
		wantUpgrade := linkProtocol
		if r.ProtoMajor == 2 {
			wantUpgrade = ""
		}
		if w.Code != http.StatusUpgradeRequired || w.Header().Get("Connection") != "close" || w.Header().Get("Upgrade") != wantUpgrade {
			t.Errorf("%s: status = %d, headers = %v", name, w.Code, w.Header())
		}
	}
}

func TestIsAgentRequest(t *testing.T) {
	for _, tc := range []struct {
		head string
		want bool
	}{
		{"POST /_reverse/register HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: reverse-agent-h2\r\n\r\n", true},
		{"POST /_reverse/register HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: other, Reverse-Agent-H2\r\n\r\n", true},
		{"POST /_reverse/register HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", false},
		{"POST /_reverse/register HTTP/1.1\r\nHost: h\r\n\r\n", false},
		{"GET /_reverse/register HTTP/1.1\r\nHost: h\r\nUpgrade: reverse-agent-h2\r\n\r\n", false},
		{"POST /_reverse/register/ HTTP/1.1\r\nHost: h\r\nUpgrade: reverse-agent-h2\r\n\r\n", false},
		{"POST http://h/_reverse/register HTTP/1.1\r\nHost: h\r\nUpgrade: reverse-agent-h2\r\n\r\n", false},
		{"CONNECT h:443 HTTP/1.1\r\nHost: h:443\r\nUpgrade: reverse-agent-h2\r\n\r\n", false},
	} {
		r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(tc.head)))
		if err != nil {
			t.Fatal(err)
		}
		if got := IsAgentRequest(r); got != tc.want {
			t.Errorf("%q: %v, want %v", tc.head, got, tc.want)
		}
	}
}

func TestRegistrationTimeoutIncludesResponse(t *testing.T) {
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	start := time.Now()
	_, _, err := runOnce(context.Background(), ClientOptions{Address: ts.URL, Roots: roots, ConnectTimeout: 100 * time.Millisecond})
	if err == nil || time.Since(start) > time.Second {
		t.Fatalf("registration timeout: %v after %v", err, time.Since(start))
	}
}

func TestReplacementDoesNotWaitForOldAgent(t *testing.T) {
	s := NewServer(func(u, p string) (string, bool) { return u, p == "secret" }, 2*time.Second, nil)
	defer s.Close()
	client, server := net.Pipe()
	oldConn := newLinkConn(client)
	done := make(chan struct{})
	go func() {
		(&http2.Server{}).ServeConn(server, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })})
		close(done)
	}()
	cc, err := (&http2.Transport{AllowHTTP: true}).NewClientConn(oldConn)
	if err != nil {
		t.Fatal(err)
	}
	s.sessions["agent"] = &session{cc: cc, conn: oldConn, done: done}
	ts := httptest.NewUnstartedServer(s.Handler())
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		result <- Run(ctx, func() ClientOptions {
			return ClientOptions{Address: ts.URL, Username: "agent", Password: "secret", Roots: roots, RetryDelay: 10 * time.Millisecond, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			})}
		})
	}()
	deadline := time.Now().Add(time.Second)
	for {
		attempt, cancelAttempt := context.WithTimeout(context.Background(), 100*time.Millisecond)
		c, err := s.Dial(attempt, "agent", "example.com:80")
		if err == nil {
			c.Close()
			cancelAttempt()
			break
		}
		cancelAttempt()
		if time.Now().After(deadline) {
			t.Fatalf("replacement delayed: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.Remove("agent")
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("agent did not exit")
	}
}

func TestDialCancelsStalledConnect(t *testing.T) {
	s := NewServer(nil, time.Second, nil)
	client, server := net.Pipe()
	c := newLinkConn(client)
	done := make(chan struct{})
	requestDone := make(chan struct{})
	go func() {
		(&http2.Server{}).ServeConn(server, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done(); close(requestDone) })})
		close(done)
	}()
	cc, err := (&http2.Transport{AllowHTTP: true}).NewClientConn(c)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { cc.Close(); c.Close(); <-done }()
	s.sessions["agent"] = &session{cc: cc, conn: c, done: done}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := s.Dial(ctx, "agent", "example.com:80"); err == nil {
		t.Fatal("expected cancellation")
	}
	select {
	case <-requestDone:
	case <-time.After(time.Second):
		t.Fatal("agent request was not canceled")
	}
}

func TestDialUsesConnectTimeout(t *testing.T) {
	s := NewServer(nil, time.Second, nil)
	s.SetConnectTimeout(150 * time.Millisecond)
	client, server := net.Pipe()
	c := newLinkConn(client)
	done := make(chan struct{})
	go func() {
		(&http2.Server{}).ServeConn(server, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })})
		close(done)
	}()
	cc, err := (&http2.Transport{AllowHTTP: true}).NewClientConn(c)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { cc.Close(); c.Close(); <-done }()
	s.sessions["agent"] = &session{cc: cc, conn: c, done: done}
	// The agent never answers, and the caller does not give up.
	start := time.Now()
	conn, err := s.Dial(context.Background(), "agent", "example.com:80")
	if err == nil {
		conn.Close()
		t.Fatal("a tunnel opened that the agent never answered")
	}
	if d := time.Since(start); d < 100*time.Millisecond || d > 5*time.Second {
		t.Fatalf("Dial gave up after %v, want about 150ms", d)
	}
}

func TestDialStopsAtTheDeadlineTheRequestHasLeft(t *testing.T) {
	s := NewServer(nil, time.Second, nil)
	s.SetConnectTimeout(time.Minute)
	client, server := net.Pipe()
	c := newLinkConn(client)
	done := make(chan struct{})
	go func() {
		(&http2.Server{}).ServeConn(server, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })})
		close(done)
	}()
	cc, err := (&http2.Transport{AllowHTTP: true}).NewClientConn(c)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { cc.Close(); c.Close(); <-done }()
	s.sessions["agent"] = &session{cc: cc, conn: c, done: done}
	// The agent never answers. An earlier dial of the same request used up
	// most of the time, so the limit of Dial itself is not the one that ends it.
	start := time.Now()
	ctx := deadline.With(context.Background(), time.Now().Add(150*time.Millisecond))
	conn, err := s.Dial(ctx, "agent", "example.com:80")
	if err == nil {
		conn.Close()
		t.Fatal("a tunnel opened that the agent never answered")
	}
	if d := time.Since(start); d < 100*time.Millisecond || d > 5*time.Second {
		t.Fatalf("Dial gave up after %v, want about 150ms", d)
	}
}

// Closing a link ends a write that waits for the peer to read, also over TLS,
// where closing sends a message first.
func TestLinkConnCloseUnblocksWrite(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		t.Run(fmt.Sprintf("tls=%t", useTLS), func(t *testing.T) {
			links := make(chan *linkConn, 1)
			ts := httptest.NewUnstartedServer(upgradeHandler(func(c *linkConn) {
				links <- c
				<-c.done
			}))
			if useTLS {
				ts.StartTLS()
			} else {
				ts.Start()
			}
			defer ts.Close()
			var conn net.Conn
			var err error
			if useTLS {
				conn, err = tls.Dial("tcp", ts.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true})
			} else {
				conn, err = net.Dial("tcp", ts.Listener.Addr().String())
			}
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			peer := newLinkConn(conn)
			if status, err := register(context.Background(), peer, "h", "agent", "secret"); err != nil || status != http.StatusSwitchingProtocols {
				t.Fatalf("register = %d, %v", status, err)
			}
			c := <-links
			written := make(chan error, 1)
			go func() {
				_, err := c.Write(make([]byte, 64<<20))
				written <- err
			}()
			select {
			case err := <-written:
				t.Fatalf("a large write did not block: %v", err)
			case <-time.After(200 * time.Millisecond):
			}
			start := time.Now()
			c.Close()
			if took := time.Since(start); took > 2*time.Second {
				t.Errorf("Close took %v", took)
			}
			select {
			case err := <-written:
				if err == nil {
					t.Error("the write worked")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("the write did not stop")
			}
		})
	}
}

// The first bytes of the link can arrive in the same packet as the message
// before it, on either side.
func TestLinkKeepsWhatArrivesWithTheUpgrade(t *testing.T) {
	got := make(chan string, 1)
	address := startH2CServer(t, upgradeHandler(func(c *linkConn) {
		buf := make([]byte, 5)
		_, _ = io.ReadFull(c, buf)
		got <- string(buf)
	}))
	conn, err := net.Dial("tcp", strings.TrimPrefix(address, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var out bytes.Buffer
	r := agentRequest(address)
	if err := r.Write(&out); err != nil {
		t.Fatal(err)
	}
	out.WriteString("first")
	if _, err := conn.Write(out.Bytes()); err != nil {
		t.Fatal(err)
	}
	select {
	case first := <-got:
		if first != "first" {
			t.Errorf("the link starts with %q", first)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the bytes after the request were lost")
	}

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		if _, err := http.ReadRequest(bufio.NewReader(server)); err == nil {
			_, _ = io.WriteString(server, acceptUpgrade+"first")
			_, _ = io.WriteString(server, " then")
		}
	}()
	c := newLinkConn(client)
	if status, err := register(context.Background(), c, "h", "agent", "secret"); err != nil || status != http.StatusSwitchingProtocols {
		t.Fatalf("register = %d, %v", status, err)
	}
	buf := make([]byte, 10)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "first then" {
		t.Errorf("the link starts with %q, %v", buf, err)
	}
}

func TestRemoveDoesNotWaitForUnresponsiveAgent(t *testing.T) {
	s := NewServer(nil, time.Second, nil)
	client, server := net.Pipe()
	c := newLinkConn(client)
	done := make(chan struct{})
	go func() {
		(&http2.Server{}).ServeConn(server, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })})
		close(done)
	}()
	cc, err := (&http2.Transport{AllowHTTP: true}).NewClientConn(c)
	if err != nil {
		t.Fatal(err)
	}
	s.sessions["agent"] = &session{cc: cc, conn: c, done: done}
	removed := make(chan struct{})
	go func() { s.Remove("agent"); close(removed) }()
	select {
	case <-removed:
	case <-time.After(300 * time.Millisecond):
		t.Fatal("Remove waited for unresponsive agent")
	}
	if _, err := s.Dial(context.Background(), "agent", "example.com:80"); err == nil {
		t.Fatal("removed agent is still registered")
	}
	s.Close()
}

type gatedWriter struct {
	http.ResponseWriter
	reached chan struct{}
	release chan struct{}
	once    sync.Once
}

func (w *gatedWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	w.once.Do(func() { close(w.reached); <-w.release })
	return http.NewResponseController(w.ResponseWriter).Hijack()
}

func TestRegistrationRechecksAuthenticationAfterSetup(t *testing.T) {
	var allowed atomic.Bool
	allowed.Store(true)
	logger, logs := testLogger(t)
	s := NewServer(func(u, p string) (string, bool) { return u, allowed.Load() && p == "secret" }, time.Second, logger)
	defer s.Close()
	reached, release := make(chan struct{}), make(chan struct{})
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.Handler().ServeHTTP(&gatedWriter{ResponseWriter: w, reached: reached, release: release}, r)
	}))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, func() ClientOptions {
			return ClientOptions{Address: ts.URL, Username: "agent", Password: "secret", Roots: roots, RetryDelay: time.Second}
		})
	}()
	select {
	case <-reached:
	case <-time.After(time.Second):
		t.Fatal("registration did not start")
	}
	allowed.Store(false)
	removed := make(chan struct{})
	go func() { s.Remove("agent"); close(removed) }()
	select {
	case <-removed:
	case <-time.After(time.Second):
		t.Fatal("registration blocked removal")
	}
	close(release)
	waitForLog(t, logs, `"POST /_reverse/register HTTP/1.1" 101 sent=0 received=0 duration=0s route=(agent) error="the credentials changed while the agent connected"`, 1)
	if _, err := s.Dial(context.Background(), "agent", "example.com:80"); err == nil {
		t.Fatal("revoked registration installed")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("client did not stop")
	}
}

func TestRunLogsConnectionFailures(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := "https://" + ln.Addr().String()
	ln.Close()
	logger, logs, clock := testLoggerClock(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer time.AfterFunc(200*time.Millisecond, cancel).Stop()
	if err := Run(ctx, func() ClientOptions {
		return ClientOptions{Address: address, Username: "edge", ConnectTimeout: time.Second, RetryDelay: 20 * time.Millisecond, Log: logger}
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run error = %v", err)
	}
	checkRetryWarnings(t, logs, clock, "connection to "+address+" failed: ")
}

// checkRetryWarnings checks that a client that retried many times within a
// minute logged its failure once, in full, and then once more, as a count, when
// the minute ended. The prefix starts the message of the warning.
func checkRetryWarnings(t *testing.T, logs *safeBuffer, clock *logtest.Clock, prefix string) {
	t.Helper()
	first := regexp.MustCompile(`(?m)^\S+ \[warn\] ` + regexp.QuoteMeta(prefix) + `.*; retrying in 20ms$`)
	if got := logs.String(); len(first.FindAllString(got, -1)) != 1 {
		t.Fatalf("logs = %q, want one warning that starts with %q", got, prefix)
	}
	clock.Advance(time.Minute)
	summary := regexp.MustCompile(`(?m)^\S+ \[warn\] ` + regexp.QuoteMeta(prefix) + `[^;]* \((\d+) more events happened\)$`)
	m := summary.FindStringSubmatch(logs.String())
	if m == nil || m[1] == "0" {
		t.Fatalf("logs = %q, want a summary of the later warnings", logs.String())
	}
}

type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestClientVerifiesServerCertificate(t *testing.T) {
	var registrations atomic.Int32
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { registrations.Add(1) }))
	ts.EnableHTTP2 = true
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.StartTLS()
	defer ts.Close()
	trusted := x509.NewCertPool()
	trusted.AddCert(ts.Certificate())
	// With the system CAs, macOS verifies through the OS, which reports an
	// untrusted certificate as an OSStatus error rather than
	// x509.UnknownAuthorityError. Both arrive wrapped in
	// tls.CertificateVerificationError.
	var verification *tls.CertificateVerificationError
	var unknownAuthority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	for _, tc := range []struct {
		name    string
		address string
		roots   *x509.CertPool
		want    any
	}{
		{"system CAs only", ts.URL, nil, &verification},
		{"other CA", ts.URL, x509.NewCertPool(), &unknownAuthority},
		// The test certificate is valid for 127.0.0.1 and example.com, not localhost.
		{"wrong host name", strings.Replace(ts.URL, "127.0.0.1", "localhost", 1), trusted, &hostname},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := runOnce(context.Background(), ClientOptions{Address: tc.address, Username: "agent", Password: "secret", Roots: tc.roots, ConnectTimeout: time.Second})
			if !errors.As(err, tc.want) {
				t.Fatalf("error = %v, want %T", err, tc.want)
			}
		})
	}
	if n := registrations.Load(); n != 0 {
		t.Fatalf("server received %d registrations from an unverified client", n)
	}
}

func startH2CServer(t *testing.T, handler http.Handler) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)
	protocols.SetUnencryptedHTTP2(true)
	srv := &http.Server{
		Handler:   handler,
		Protocols: protocols,
		ErrorLog:  log.New(io.Discard, "", 0),
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		srv.Close()
		<-done
	})
	return "http://" + ln.Addr().String()
}

func echoConnectHandler(t *testing.T) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			t.Errorf("unexpected method: %s", r.Method)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		buf := make([]byte, 128)
		for {
			n, err := r.Body.Read(buf)
			if n > 0 {
				w.Write(buf[:n])
				w.(http.Flusher).Flush()
			}
			if err != nil {
				return
			}
		}
	})
}

func verifyEchoDial(t *testing.T, s *Server, name string) {
	t.Helper()
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			c, err := s.Dial(ctx, name, "example.com:80")
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			if _, err = c.Write([]byte("hello")); err != nil {
				t.Error(err)
				return
			}
			b := make([]byte, 5)
			if _, err = io.ReadFull(c, b); err != nil || string(b) != "hello" {
				t.Errorf("echo: %q %v", b, err)
			}
		}()
	}
	wg.Wait()
}

func TestH2CRegistrationDialDataAndRemove(t *testing.T) {
	s := NewServer(func(u, p string) (string, bool) { return u, p == "secret" }, time.Second, nil)
	defer s.Close()
	address := startH2CServer(t, s.Handler())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, func() ClientOptions {
			return ClientOptions{
				Address:    address,
				Username:   "agent",
				Password:   "secret",
				RetryDelay: 10 * time.Millisecond,
				Handler:    echoConnectHandler(t),
			}
		})
	}()

	waitConnected(t, s)
	verifyEchoDial(t, s, "agent")

	s.Remove("agent")
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("agent exited with error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("agent did not exit after Remove")
	}
}

func TestH2CViaHTTPConnectProxy(t *testing.T) {
	s := NewServer(func(u, p string) (string, bool) { return u, p == "secret" }, time.Second, nil)
	defer s.Close()
	address := startH2CServer(t, s.Handler())
	targetURL, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}

	var connectTarget atomic.Value
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("proxyuser:proxypass"))
	var badAuth atomic.Bool
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Proxy-Authorization") != wantAuth {
			badAuth.Store(true)
			http.Error(w, "proxy auth required", http.StatusProxyAuthRequired)
			return
		}
		connectTarget.Store(r.Host)
		upstream, err := net.DialTimeout("tcp", r.Host, 2*time.Second)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			upstream.Close()
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		clientConn, br, err := hj.Hijack()
		if err != nil {
			upstream.Close()
			return
		}
		if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
			upstream.Close()
			clientConn.Close()
			return
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = io.Copy(upstream, br)
			if tc, ok := upstream.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			} else {
				_ = upstream.Close()
			}
		}()
		go func() {
			defer wg.Done()
			_, _ = io.Copy(clientConn, upstream)
			if tc, ok := clientConn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			} else {
				_ = clientConn.Close()
			}
		}()
		wg.Wait()
		_ = upstream.Close()
		_ = clientConn.Close()
	}))
	defer proxy.Close()

	proxyURL, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxyURL.User = url.UserPassword("proxyuser", "proxypass")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, func() ClientOptions {
			return ClientOptions{
				Address:    address,
				Username:   "agent",
				Password:   "secret",
				ProxyURL:   proxyURL,
				RetryDelay: 10 * time.Millisecond,
				Handler:    echoConnectHandler(t),
			}
		})
	}()

	waitConnected(t, s)
	if badAuth.Load() {
		t.Fatal("proxy did not receive expected Proxy-Authorization")
	}
	if got, _ := connectTarget.Load().(string); got != targetURL.Host {
		t.Fatalf("proxy CONNECT target = %q, want %q", got, targetURL.Host)
	}
	verifyEchoDial(t, s, "agent")

	s.Remove("agent")
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("agent exited with error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("agent did not exit after Remove")
	}
}

func TestRegistrationWithAnotherServerFailsAndRetries(t *testing.T) {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler:   http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }),
		Protocols: protocols,
		ErrorLog:  log.New(io.Discard, "", 0),
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ln)
	}()
	defer func() {
		srv.Close()
		<-done
	}()

	address := "http://" + ln.Addr().String()
	connected, stopped, err := runOnce(context.Background(), ClientOptions{
		Address:        address,
		Username:       "agent",
		Password:       "secret",
		ConnectTimeout: time.Second,
	})
	if err == nil || err.Error() != "registration failed: 200 OK" || connected || stopped {
		t.Fatalf("runOnce = (%v, %v, %v), want (false, false, the status)", connected, stopped, err)
	}

	logger, logs, clock := testLoggerClock(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// A deadline would race with the one of a dial, which then fails with a timeout.
	defer time.AfterFunc(250*time.Millisecond, cancel).Stop()
	if err := Run(ctx, func() ClientOptions {
		return ClientOptions{
			Address:        address,
			Username:       "agent",
			Password:       "secret",
			ConnectTimeout: time.Second,
			RetryDelay:     20 * time.Millisecond,
			Log:            logger,
		}
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run error = %v, want context.Canceled", err)
	}
	checkRetryWarnings(t, logs, clock, "connection to "+address+" failed: ")
}

func TestRequestWithoutUpgradeRejected(t *testing.T) {
	s := NewServer(func(u, p string) (string, bool) { return u, p == "secret" }, time.Second, nil)
	defer s.Close()
	address := startH2CServer(t, s.Handler())

	client := &http.Client{Transport: &http.Transport{}}
	req, err := http.NewRequest(http.MethodPost, address, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth("agent", "secret")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusUpgradeRequired {
		t.Fatalf("status = %d, want %d (body: %q)", resp.StatusCode, http.StatusUpgradeRequired, body)
	}
	if !strings.Contains(string(body), "agent upgrade required") {
		t.Fatalf("body = %q, want %q", body, "agent upgrade required")
	}
}

func TestInvalidAddressSchemeRejected(t *testing.T) {
	const wantErr = "reverse proxy address must be an HTTP or HTTPS URL"
	for _, address := range []string{
		"ftp://example.com",
		"ws://example.com",
		"http://",
		"https://",
		"",
	} {
		connected, stopped, err := runOnce(context.Background(), ClientOptions{
			Address:  address,
			Username: "agent",
			Password: "secret",
		})
		if connected || stopped || err == nil || err.Error() != wantErr {
			t.Errorf("runOnce(%q) = (%v, %v, %v), want (false, false, %q)", address, connected, stopped, err, wantErr)
		}
	}
}

func TestDialReportsABlockedDestinationOnlyFor403(t *testing.T) {
	for _, tc := range []struct {
		status  int
		blocked bool
		text    string
	}{
		{http.StatusForbidden, true, `reverse agent "agent": blocked by routing rule`},
		{http.StatusBadGateway, false, "reverse CONNECT: 502 Bad Gateway"},
		{http.StatusUnauthorized, false, "reverse CONNECT: 401 Unauthorized"},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			s := NewServer(func(u, p string) (string, bool) { return u, p == "secret" }, time.Second, nil)
			defer s.Close()
			address := startH2CServer(t, s.Handler())
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go Run(ctx, func() ClientOptions {
				return ClientOptions{
					Address:    address,
					Username:   "agent",
					Password:   "secret",
					RetryDelay: 10 * time.Millisecond,
					// waitConnected probes with example.com:80.
					Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.Host == "example.com:80" {
							echoConnectHandler(t).ServeHTTP(w, r)
							return
						}
						w.WriteHeader(tc.status)
					}),
				}
			})
			waitConnected(t, s)
			dialCtx, dialCancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer dialCancel()
			_, err := s.Dial(dialCtx, "agent", "refused.example:80")
			if err == nil || err.Error() != tc.text {
				t.Fatalf("err = %v, want %q", err, tc.text)
			}
			if got := errors.Is(err, proxy.ErrBlocked); got != tc.blocked {
				t.Fatalf("errors.Is(err, proxy.ErrBlocked) = %v, want %v", got, tc.blocked)
			}
		})
	}
}
