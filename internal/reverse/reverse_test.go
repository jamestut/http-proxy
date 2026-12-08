package reverse

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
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
	client := &http.Client{Transport: &http2.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}
	req, _ := http.NewRequest(http.MethodPost, ts.URL, nil)
	req.SetBasicAuth("agent", "wrong")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %s", resp.Status)
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "https://example/", nil)
	r.SetBasicAuth("agent", "secret")
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusHTTPVersionNotSupported {
		t.Fatalf("HTTP/1 status = %d", w.Code)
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
	oldConn := newCarrier(client, client)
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
	c := newCarrier(client, client)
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
	c := newCarrier(client, client)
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
	c := newCarrier(client, client)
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

func TestCarrierCloseUnblocksFlowControlledWrite(t *testing.T) {
	started := make(chan struct{})
	closed := make(chan struct{})
	writeDone := make(chan struct{})
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		c := newCarrier(r.Body, flushWriter{w, w.(http.Flusher)})
		go func() { close(started); _, _ = c.Write(make([]byte, 32<<20)); close(writeDone) }()
		<-started
		select {
		case <-writeDone:
			t.Error("large write did not block")
		case <-time.After(100 * time.Millisecond):
		}
		c.Close()
		close(closed)
	}))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	client := &http.Client{Transport: &http2.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}
	resp, err := client.Post(ts.URL, "application/octet-stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("close blocked on flow-controlled write")
	}
	select {
	case <-writeDone:
	case <-time.After(time.Second):
		t.Fatal("write did not stop")
	}
}

func TestRemoveDoesNotWaitForUnresponsiveAgent(t *testing.T) {
	s := NewServer(nil, time.Second, nil)
	client, server := net.Pipe()
	c := newCarrier(client, client)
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

func (w *gatedWriter) Flush() {
	w.once.Do(func() { close(w.reached); <-w.release })
	w.ResponseWriter.(http.Flusher).Flush()
}
func (w *gatedWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func TestRegistrationRechecksAuthenticationAfterSetup(t *testing.T) {
	var allowed atomic.Bool
	allowed.Store(true)
	s := NewServer(func(u, p string) (string, bool) { return u, allowed.Load() && p == "secret" }, time.Second, nil)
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
	time.Sleep(100 * time.Millisecond)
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
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := Run(ctx, func() ClientOptions {
		return ClientOptions{Address: address, Username: "edge", ConnectTimeout: time.Second, RetryDelay: 20 * time.Millisecond, Log: logger}
	}); !errors.Is(err, context.DeadlineExceeded) {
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

func TestH2CHittingHTTP1ServerFailsAndRetries(t *testing.T) {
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
	if err == nil || connected || stopped {
		t.Fatalf("runOnce = (%v, %v, %v), want (false, false, non-nil error)", connected, stopped, err)
	}

	logger, logs, clock := testLoggerClock(t)

	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	if err := Run(ctx, func() ClientOptions {
		return ClientOptions{
			Address:        address,
			Username:       "agent",
			Password:       "secret",
			ConnectTimeout: time.Second,
			RetryDelay:     20 * time.Millisecond,
			Log:            logger,
		}
	}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Run error = %v, want context.DeadlineExceeded", err)
	}
	checkRetryWarnings(t, logs, clock, "connection to "+address+" failed: ")
}

func TestHTTP1RequestToH2CServerRejected(t *testing.T) {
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
	if resp.StatusCode != http.StatusHTTPVersionNotSupported {
		t.Fatalf("status = %d, want %d (body: %q)", resp.StatusCode, http.StatusHTTPVersionNotSupported, body)
	}
	if !strings.Contains(string(body), "HTTP/2 POST required") {
		t.Fatalf("body = %q, want %q", body, "HTTP/2 POST required")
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
