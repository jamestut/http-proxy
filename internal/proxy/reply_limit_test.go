package proxy

import (
	"bufio"
	"context"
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

	"http-proxy/internal/peerhttp"
)

// rawOrigin answers every connection with reply, byte for byte.
func rawOrigin(t *testing.T, reply string) string {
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
				buf := make([]byte, 4096)
				_, _ = c.Read(buf)
				_, _ = io.WriteString(c, reply)
			}()
		}
	}()
	return ln.Addr().String()
}

// holdingOrigin is like rawOrigin, but keeps the connection open after the
// reply until the proxy closes it.
func holdingOrigin(t *testing.T, reply string) string {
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
				buf := make([]byte, 4096)
				_, _ = c.Read(buf)
				_, _ = io.WriteString(c, reply)
				_, _ = io.Copy(io.Discard, c)
			}()
		}
	}()
	return ln.Addr().String()
}

// The destination of a plain HTTP request is a peer like any other: its reply
// may not have more than 64 KiB of headers, and the access log does not repeat
// what it sent.
func TestPlainHTTPReplyHeaderLimit(t *testing.T) {
	for _, tc := range []struct {
		name, reply, want string
	}{
		{"headers within the limit", "HTTP/1.1 200 OK\r\nX-Big: " + strings.Repeat("a", peerhttp.MaxHeaderBytes-200) + "\r\nContent-Length: 0\r\n\r\n", ""},
		{"headers over the limit", "HTTP/1.1 200 OK\r\nX-Big: " + strings.Repeat("a", peerhttp.MaxHeaderBytes+1) + "\r\nContent-Length: 0\r\n\r\n", "response headers larger than 64 KiB"},
		{"many headers over the limit", "HTTP/1.1 200 OK\r\n" + strings.Repeat("X-Ab: cd\r\n", peerhttp.MaxHeaderBytes/10+100) + "Content-Length: 0\r\n\r\n", "response headers larger than 64 KiB"},
		{"malformed reply", "SECRETBYTES not http at all\r\n\r\n", "malformed HTTP response"},
		{"header without colon", "HTTP/1.1 200 OK\r\nSECRETBYTES no colon here\r\n\r\n", "malformed HTTP response"},
		{"header that starts with a space", "HTTP/1.1 200 OK\r\n SECRETBYTES: x\r\n\r\n", "malformed HTTP response"},
		{"bad content length", "HTTP/1.1 200 OK\r\nContent-Length: SECRETBYTES\r\n\r\n", "malformed HTTP response"},
		{"two content lengths", "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: SECRETBYTES\r\n\r\nx", "malformed HTTP response"},
		{"the text of the transport's limit", "HTTP/1.1 200 OK\r\nserver response headers exceeded\r\n\r\n", "malformed HTTP response"},
		{"unsupported transfer encoding", "HTTP/1.1 200 OK\r\nTransfer-Encoding: SECRETBYTES\r\n\r\n", "malformed HTTP response"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			origin := rawOrigin(t, tc.reply)
			log, out := accessLogger(t, true)
			server := loggedProxy(t, &Config{}, log)
			proxyURL, _ := url.Parse(server.URL)
			client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
			defer client.CloseIdleConnections()
			resp, err := client.Get("http://" + origin + "/")
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if tc.want == "" {
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("status = %d, want 200", resp.StatusCode)
				}
				out.waitFor(t, ` 200 sent=\d+ received=0 duration=\S+ route=\(direct\)$`)
				return
			}
			if resp.StatusCode != http.StatusBadGateway || string(body) != "proxy connection failed\n" {
				t.Fatalf("response = %d %q", resp.StatusCode, body)
			}
			out.waitFor(t, ` 502 sent=\d+ received=0 duration=\S+ route=\(direct\) error="`+tc.want+`"$`)
			if strings.Contains(out.String(), "SECRETBYTES") || strings.Contains(out.String(), "aaaa") {
				t.Errorf("the log has what the peer sent:\n%s", out)
			}
		})
	}
}

// A failure that is not about what the destination sent keeps its own text.
func TestPlainHTTPFailuresThatAreNotTheReplyKeepTheirText(t *testing.T) {
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refused := closed.Addr().String()
	closed.Close()
	hangup := rawOrigin(t, "")
	for _, tc := range []struct {
		name, origin, want string
	}{
		{"connection refused", refused, `error="dial tcp 127\.0\.0\.1:\d+: connect: connection refused"$`},
		{"closed without a reply", hangup, `error="net/http: HTTP/1\.x transport connection broken: EOF"$|error="EOF"$`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log, out := accessLogger(t, true)
			server := loggedProxy(t, &Config{}, log)
			proxyURL, _ := url.Parse(server.URL)
			client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
			defer client.CloseIdleConnections()
			resp, err := client.Get("http://" + tc.origin + "/")
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadGateway {
				t.Fatalf("status = %d", resp.StatusCode)
			}
			out.waitFor(t, ` 502 sent=\d+ received=0 duration=\S+ route=\(direct\) `+tc.want)
		})
	}
}

// The text of a failed CONNECT to an upstream, which says what the upstream
// replied without repeating it, is what the log has for a plain HTTP request
// that goes through the upstream.
func TestPlainHTTPThroughUpstreamKeepsTheTextOfAFailedConnect(t *testing.T) {
	for _, tc := range []struct{ name, reply, want string }{
		{"malformed", "SECRETBYTES not http\r\n\r\n", `upstream CONNECT failed: malformed HTTP response`},
		{"refused", "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n", `upstream CONNECT failed: 502 Bad Gateway`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstreamURL, err := url.Parse("http://" + rawOrigin(t, tc.reply))
			if err != nil {
				t.Fatal(err)
			}
			name := "office"
			cfg := &Config{Upstreams: map[string]*Upstream{name: {URL: upstreamURL}}, policy: policy{defaults: rawDefaults{IP: UpstreamRoute(name)}}}
			log, out := accessLogger(t, true)
			server := loggedProxy(t, cfg, log)
			proxyURL, _ := url.Parse(server.URL)
			client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
			defer client.CloseIdleConnections()
			resp, err := client.Get("http://192.0.2.1/")
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadGateway {
				t.Fatalf("status = %d", resp.StatusCode)
			}
			out.waitFor(t, ` 502 sent=\d+ received=0 duration=\S+ route=office error="`+tc.want+`"$`)
			if strings.Contains(out.String(), "SECRETBYTES") {
				t.Errorf("the log has what the peer sent:\n%s", out)
			}
		})
	}
}

// A reply that fails after its headers, in the body or the trailer, is logged
// with the status the client got and without what the destination sent.
func TestPlainHTTPReplyBodyFailures(t *testing.T) {
	for _, tc := range []struct {
		name, reply, want string
	}{
		{"malformed trailer", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\nSECRETBYTES no colon\r\n\r\n", "read upstream response: malformed HTTP response"},
		{"bad chunk length", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nSECRETBYTES\r\n", "read upstream response: malformed HTTP response"},
		{"cut off body", "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc", "read upstream response: unexpected EOF"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			origin := rawOrigin(t, tc.reply)
			log, out := accessLogger(t, true)
			server := loggedProxy(t, &Config{}, log)
			proxyURL, _ := url.Parse(server.URL)
			client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
			defer client.CloseIdleConnections()
			resp, err := client.Get("http://" + origin + "/")
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			out.waitFor(t, ` 200 sent=\d+ received=0 duration=\S+ route=\(direct\) error="`+tc.want+`"$`)
			if strings.Contains(out.String(), "SECRETBYTES") {
				t.Errorf("the log has what the peer sent:\n%s", out)
			}
		})
	}
}

// An error of the client's request body is the client's, and keeps its text
// even if the destination has sent part of a reply by then.
func TestPlainHTTPRequestBodyErrorKeepsItsTextAfterTheDestinationReplied(t *testing.T) {
	origin := holdingOrigin(t, "HTTP/1.1 2")
	log, out := accessLogger(t, true)
	server := loggedProxy(t, &Config{}, log)
	conn, err := net.Dial("tcp", strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	request := "POST http://" + origin + "/ HTTP/1.1\r\nHost: " + origin + "\r\nTransfer-Encoding: chunked\r\n\r\n"
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatal(err)
	}
	// The destination has sent its bytes once it has the request line, and the
	// body then breaks.
	time.Sleep(200 * time.Millisecond)
	if _, err := io.WriteString(conn, "Z\r\n"); err != nil {
		t.Fatal(err)
	}
	out.waitFor(t, ` error="[^"]*invalid byte in chunk length"$`)
	if strings.Contains(out.String(), "malformed HTTP response") {
		t.Errorf("the client's error was taken for the destination's:\n%s", out)
	}
}

// scriptedConn is a connection that has the bytes of a reply, and then fails to
// read as the connection of an HTTP/2 tunnel does when its stream is reset or
// its link is lost.
type scriptedConn struct {
	net.Conn
	reply string
	err   error
	mu    sync.Mutex
	// written is closed by the first write, as the reply follows the request.
	written chan struct{}
	once    sync.Once
}

func newScriptedConn(reply string, err error) *scriptedConn {
	return &scriptedConn{reply: reply, err: err, written: make(chan struct{})}
}

func (c *scriptedConn) Read(p []byte) (int, error) {
	<-c.written
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reply == "" {
		return 0, c.err
	}
	n := copy(p, c.reply)
	c.reply = c.reply[n:]
	return n, nil
}

func (c *scriptedConn) Write(p []byte) (int, error) {
	c.once.Do(func() { close(c.written) })
	return len(p), nil
}

func (c *scriptedConn) Close() error {
	c.once.Do(func() { close(c.written) })
	return nil
}

func (c *scriptedConn) LocalAddr() net.Addr              { return tunnelAddr("local") }
func (c *scriptedConn) RemoteAddr() net.Addr             { return tunnelAddr("remote") }
func (c *scriptedConn) SetDeadline(time.Time) error      { return nil }
func (c *scriptedConn) SetReadDeadline(time.Time) error  { return nil }
func (c *scriptedConn) SetWriteDeadline(time.Time) error { return nil }

// A plain HTTP request that goes through a tunnel of HTTP/2, to an agent or an
// upstream, can fail because the stream is reset or the link ends while the
// reply is read. That is a failure of the tunnel, and the log says so, in the
// words of the tunnel and without what a peer put in them.
func TestPlainHTTPThroughATunnelThatFailsKeepsTheTunnelsError(t *testing.T) {
	cfg, err := ParseConfig([]byte(`{"upstreams":{"a":{"auth":{"type":"basic","username":"alice","password":"secret"}}},"defaults":{"ip":"a"}}`), "config.json", Reverse)
	if err != nil {
		t.Fatal(err)
	}
	const header = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n"
	for _, tc := range []struct {
		name  string
		err   error
		want  string // the text of the error in the log
		noWay string // what must not be in the log
	}{
		{"stream reset", http2.StreamError{StreamID: 1, Code: http2.ErrCodeInternal, Cause: errors.New("received from peer")}, `stream error: stream ID 1; INTERNAL_ERROR`, "received from peer"},
		{"stream reset with a header of the peer", http2.StreamError{StreamID: 1, Code: http2.ErrCodeProtocol, Cause: errors.New(`invalid header field name "SECRETBYTES"`)}, `stream error: stream ID 1; PROTOCOL_ERROR`, "SECRETBYTES"},
		{"link closed", errors.New("http2: client connection force closed via ClientConn.Close"), `http2: client connection force closed via ClientConn.Close`, ""},
		{"agent disconnected", errors.New("client disconnected"), `client disconnected`, ""},
		{"goaway", http2.GoAwayError{LastStreamID: 1, ErrCode: http2.ErrCodeNo, DebugData: "SECRETBYTES"}, `http2: server sent GOAWAY and closed the connection; LastStreamID=1, ErrCode=NO_ERROR, debug=\"\"`, "SECRETBYTES"},
	} {
		for _, stage := range []struct{ name, reply, status, prefix string }{
			{"in the headers", header + "X-A: b", "502", ""},
			{"in the body", header + "\r\nabc", "200", "read upstream response: "},
		} {
			t.Run(tc.name+"/"+stage.name, func(t *testing.T) {
				log, out := accessLogger(t, true)
				var current atomic.Pointer[Config]
				current.Store(cfg)
				handler := NewReverseProxyHandler(&current, func(context.Context, string, string) (net.Conn, error) {
					return newScriptedConn(stage.reply, tc.err), nil
				}, log)
				server := httptest.NewServer(handler)
				defer server.Close()
				proxyURL, _ := url.Parse(server.URL)
				client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
				defer client.CloseIdleConnections()
				resp, err := client.Get("http://192.0.2.1/")
				if err == nil {
					_, _ = io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
				}
				out.waitFor(t, ` `+stage.status+` sent=\d+ received=0 duration=\S+ route=a error="[^"]*`+regexp.QuoteMeta(stage.prefix)+`[^"]*`+regexp.QuoteMeta(tc.want)+`"$`)
				if strings.Contains(out.String(), "malformed HTTP response") {
					t.Errorf("the failure of the tunnel was taken for a malformed reply:\n%s", out)
				}
				if tc.noWay != "" && strings.Contains(out.String(), tc.noWay) {
					t.Errorf("the log has %q:\n%s", tc.noWay, out)
				}
			})
		}
	}
}

// The same through a real HTTP/2 upstream, which resets the stream of the
// tunnel while the reply is on its way. What HTTP/2 reports for that depends
// on when the reset arrives, so the test only checks that it is not taken for a
// reply that does not parse.
func TestPlainHTTPThroughH2CUpstreamThatResetsTheStream(t *testing.T) {
	const header = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n"
	for _, stage := range []struct{ name, reply, status, prefix string }{
		{"in the headers", header + "X-A: b", "502", ""},
		{"in the body", header + "\r\nabc", "200", "read upstream response: "},
	} {
		t.Run(stage.name, func(t *testing.T) {
			protocols := new(http.Protocols)
			protocols.SetUnencryptedHTTP2(true)
			upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				// The reply follows the request.
				_, _ = bufio.NewReader(r.Body).ReadString('\n')
				_, _ = io.WriteString(w, stage.reply)
				w.(http.Flusher).Flush()
				panic(http.ErrAbortHandler)
			}))
			upstream.Config.Protocols = protocols
			upstream.Config.ErrorLog = log.New(io.Discard, "", 0)
			upstream.Start()
			defer upstream.Close()
			upstreamURL, err := url.Parse(upstream.URL)
			if err != nil {
				t.Fatal(err)
			}
			name := "up"
			cfg := &Config{Upstreams: map[string]*Upstream{name: {URL: upstreamURL, H2C: true}}, policy: policy{defaults: rawDefaults{IP: UpstreamRoute(name)}}}
			logger, out := accessLogger(t, true)
			server := loggedProxy(t, cfg, logger)
			proxyURL, _ := url.Parse(server.URL)
			client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
			defer client.CloseIdleConnections()
			resp, err := client.Get("http://192.0.2.1/")
			if err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
			out.waitFor(t, ` `+stage.status+` sent=\d+ received=0 duration=\S+ route=up error="[^"]+"$`)
			if strings.Contains(out.String(), "malformed HTTP response") {
				t.Errorf("the failure of the tunnel was taken for a malformed reply:\n%s", out)
			}
		})
	}
}
