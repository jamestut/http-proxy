package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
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

	"http-proxy/internal/logging"
)

type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// waitFor returns the first output line that matches pattern.
func (b *logBuffer) waitFor(t *testing.T, pattern string) string {
	t.Helper()
	re := regexp.MustCompile(pattern)
	deadline := time.Now().Add(5 * time.Second)
	for {
		for _, line := range strings.Split(b.String(), "\n") {
			if re.MatchString(line) {
				return line
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no log line matches %s:\n%s", pattern, b.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func accessLogger(t *testing.T, accessEnabled bool) (*logging.Logger, *logBuffer) {
	t.Helper()
	out := new(logBuffer)
	l, err := logging.Open(logging.Config{Level: slog.LevelInfo, Access: logging.AccessConfig{Enabled: accessEnabled}}, out)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l, out
}

func loggedProxy(t *testing.T, cfg *Config, log *logging.Logger) *httptest.Server {
	t.Helper()
	var current atomic.Pointer[Config]
	current.Store(cfg)
	ts := httptest.NewServer(NewProxyHandler(&current, log))
	t.Cleanup(ts.Close)
	return ts
}

const stamp = `^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}(Z|[+-]\d{2}:\d{2}) `

func TestAccessLogPlainHTTP(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		fmt.Fprint(w, "response")
	}))
	defer origin.Close()
	log, out := accessLogger(t, true)
	server := loggedProxy(t, &Config{Auth: &AuthConfig{Credentials: []Credential{{Username: "alice", Password: "hunter2"}}}}, log)
	proxyURL, _ := url.Parse(server.URL)
	proxyURL.User = url.UserPassword("alice", "hunter2")
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	defer client.CloseIdleConnections()
	resp, err := client.Post(origin.URL+"/path?x=1", "text/plain", strings.NewReader("abc"))
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	want := stamp + `127\.0\.0\.1:\d+ alice "POST ` + regexp.QuoteMeta(origin.URL) + `/path\?x=1 HTTP/1\.1" 200 sent=8 received=3 duration=\S+ route=\(direct\)$`
	out.waitFor(t, want)
	if strings.Contains(out.String(), "hunter2") || strings.Contains(out.String(), base64.StdEncoding.EncodeToString([]byte("alice:hunter2"))) {
		t.Errorf("credentials in the log:\n%s", out)
	}
	if strings.Contains(out.String(), "[warn]") {
		t.Errorf("successful request warned:\n%s", out)
	}
}

func TestAccessLogHidesURLPassword(t *testing.T) {
	log, out := accessLogger(t, true)
	server := loggedProxy(t, &Config{}, log)
	conn, err := net.Dial("tcp", strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "GET http://bob:s3cret@127.0.0.1:1/ HTTP/1.1\r\nHost: 127.0.0.1:1\r\nProxy-Authorization: Basic %s\r\n\r\n", base64.StdEncoding.EncodeToString([]byte("bob:s3cret")))
	if resp, err := http.ReadResponse(bufio.NewReader(conn), nil); err != nil || resp.StatusCode != 502 {
		t.Fatalf("response: %v, %v", resp, err)
	}
	out.waitFor(t, stamp+`\S+ - "GET http://bob:xxxxx@127\.0\.0\.1:1/ HTTP/1\.1" 502 `)
	if strings.Contains(out.String(), "s3cret") {
		t.Errorf("password in the log:\n%s", out)
	}
}

func TestFailedRequestIsOnlyInAccessLog(t *testing.T) {
	t.Run("access log disabled", func(t *testing.T) {
		log, out := accessLogger(t, false)
		server := loggedProxy(t, &Config{}, log)
		proxyURL, _ := url.Parse(server.URL)
		client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
		defer client.CloseIdleConnections()
		resp, err := client.Get("http://127.0.0.1:1/missing")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 502 {
			t.Fatalf("status %d", resp.StatusCode)
		}
		if out.String() != "" {
			t.Errorf("failed request wrote to main log:\n%s", out)
		}
	})

	t.Run("access log enabled", func(t *testing.T) {
		log, out := accessLogger(t, true)
		server := loggedProxy(t, &Config{}, log)
		conn, err := net.Dial("tcp", strings.TrimPrefix(server.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprint(conn, "CONNECT 127.0.0.1:1 HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n")
		if resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: "CONNECT"}); err != nil || resp.StatusCode != 502 {
			t.Fatalf("response: %v, %v", resp, err)
		}
		out.waitFor(t, stamp+`127\.0\.0\.1:\d+ - "CONNECT 127\.0\.0\.1:1 HTTP/1\.1" 502 sent=24 received=0 duration=\S+ route=\(direct\) error="dial tcp 127\.0\.0\.1:1: `)
		if strings.Contains(out.String(), "[warn]") || strings.Contains(out.String(), "request failed:") {
			t.Errorf("failed request wrote to main log:\n%s", out)
		}
	})
}

func TestAuthenticationFailureAndRejectionsAreInAccessLog(t *testing.T) {
	log, out := accessLogger(t, true)
	server := loggedProxy(t, &Config{Auth: &AuthConfig{Credentials: []Credential{{Username: "alice", Password: "secret"}}}}, log)
	proxyURL, _ := url.Parse(server.URL)

	// Missing credentials.
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	defer client.CloseIdleConnections()
	resp, err := client.Get("http://127.0.0.1:1/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	out.waitFor(t, stamp+`127\.0\.0\.1:\d+ - "GET http://127\.0\.0\.1:1/ HTTP/1\.1" 407 sent=30 received=0 duration=\S+ route=\(undef\) error="no credentials"$`)

	// Wrong password logs attempted username without password.
	proxyURL.User = url.UserPassword("alice", "wrong")
	client2 := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	defer client2.CloseIdleConnections()
	resp, err = client2.Get("http://127.0.0.1:1/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	out.waitFor(t, stamp+`127\.0\.0\.1:\d+ - "GET http://127\.0\.0\.1:1/ HTTP/1\.1" 407 sent=30 received=0 duration=\S+ route=\(undef\) error="authentication failed as \\"alice\\""$`)

	// 400 rejection records reason.
	conn, err := net.Dial("tcp", strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "GET ftp://example.com/ HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Basic %s\r\n\r\n", base64.StdEncoding.EncodeToString([]byte("alice:secret")))
	resp, err = http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("unexpected status %d", resp.StatusCode)
	}
	out.waitFor(t, stamp+`127\.0\.0\.1:\d+ alice "GET ftp://example\.com/ HTTP/1\.1" 400 sent=\d+ received=0 duration=\S+ route=\(undef\) error="expected an absolute HTTP URL"$`)
	if strings.Contains(out.String(), "[warn]") || strings.Contains(out.String(), "wrong") || strings.Contains(out.String(), "secret") {
		t.Errorf("unexpected output:\n%s", out)
	}
}

func TestAccessLogConnectHTTP1ByteCounts(t *testing.T) {
	target := testEcho(t)
	log, out := accessLogger(t, true)
	server := loggedProxy(t, &Config{}, log)
	conn, err := net.Dial("tcp", strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\npipelined", target, target)
	br := bufio.NewReader(conn)
	if resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"}); err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT response: %v %v", resp, err)
	}
	got := make([]byte, len("pipelined"))
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatal(err)
	}
	// Only the open line is logged while the tunnel is open.
	out.waitFor(t, stamp+`127\.0\.0\.1:\d+ - "CONNECT `+regexp.QuoteMeta(target)+` HTTP/1\.1" 200 open route=\(direct\)$`)
	if strings.Count(out.String(), "\n") != 1 {
		t.Fatalf("more than the open line before the tunnel closed:\n%s", out)
	}
	conn.Close()
	out.waitFor(t, stamp+`127\.0\.0\.1:\d+ - "CONNECT `+regexp.QuoteMeta(target)+` HTTP/1\.1" 200 sent=9 received=9 duration=\S+ route=\(direct\)$`)
}

func TestAccessLogConnectHTTP2ByteCounts(t *testing.T) {
	target := testEcho(t)
	log, out := accessLogger(t, true)
	var cfg atomic.Pointer[Config]
	cfg.Store(&Config{})
	ts := httptest.NewUnstartedServer(NewProxyHandler(&cfg, log))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()
	tr := &http2.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} // Test server uses an ephemeral self-signed certificate.
	defer tr.CloseIdleConnections()
	reader, writer := io.Pipe()
	req, _ := http.NewRequest("CONNECT", ts.URL, reader)
	req.Host = target
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := tr.RoundTrip(req.WithContext(ctx))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if _, err := writer.Write([]byte("h2 tunnel")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("h2 tunnel"))
	if _, err := io.ReadFull(resp.Body, got); err != nil {
		t.Fatal(err)
	}
	// Only the open line is logged while the tunnel is open.
	out.waitFor(t, stamp+`127\.0\.0\.1:\d+ - "CONNECT `+regexp.QuoteMeta(target)+` HTTP/2\.0" 200 open route=\(direct\)$`)
	if strings.Count(out.String(), "\n") != 1 {
		t.Fatalf("more than the open line before the tunnel closed:\n%s", out)
	}
	writer.Close()
	resp.Body.Close()
	out.waitFor(t, stamp+`127\.0\.0\.1:\d+ - "CONNECT `+regexp.QuoteMeta(target)+` HTTP/2\.0" 200 sent=9 received=9 duration=\S+ route=\(direct\)$`)
}

func TestAccessLogNamesTheUpstream(t *testing.T) {
	cfg, err := loadTestConfig(t, `{"upstreams":{"office":{"host":"http://127.0.0.1:1"}},"defaults":{"ip":"office"}}`)
	if err != nil {
		t.Fatal(err)
	}
	log, out := accessLogger(t, true)
	var current atomic.Pointer[Config]
	current.Store(cfg)
	handler := NewReverseProxyHandler(&current, func(context.Context, string, string) (net.Conn, error) {
		return nil, fmt.Errorf("reverse agent %q is not connected", "office")
	}, log)
	req := httptest.NewRequest("GET", "http://203.0.113.5/", nil)
	req.RemoteAddr = ""
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 502 {
		t.Fatalf("status %d", rec.Code)
	}
	// A request without a client address, like those inside the agent's tunnel.
	out.waitFor(t, stamp+`- - "GET http://203\.0\.113\.5/ HTTP/1\.1" 502 sent=24 received=0 duration=\S+ route=office error="reverse agent \\"office\\" is not connected"$`)
	if strings.Contains(out.String(), "[warn]") {
		t.Errorf("failed request warned:\n%s", out)
	}
}

func TestClientGivingUpIsNotAWarning(t *testing.T) {
	release := make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-release }))
	defer origin.Close()
	defer close(release)
	log, out := accessLogger(t, true)
	server := loggedProxy(t, &Config{}, log)
	proxyURL, _ := url.Parse(server.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()
	req, _ := http.NewRequestWithContext(ctx, "GET", origin.URL+"/slow", nil)
	if resp, err := client.Do(req); err == nil {
		resp.Body.Close()
		t.Fatal("request was not cancelled")
	}
	// The error is in the access log, and warnings are written before it.
	out.waitFor(t, stamp+`127\.0\.0\.1:\d+ - "GET `+regexp.QuoteMeta(origin.URL)+`/slow HTTP/1\.1" 502 .* error="context canceled"$`)
	if strings.Contains(out.String(), "[warn]") {
		t.Errorf("a cancelled request warned:\n%s", out)
	}
}
