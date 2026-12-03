package proxy

import (
	"bytes"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// The target of a CONNECT is host:port. Go accepts user information, a path
// and a query in it and keeps only the host and port, which would make the
// proxy dial a destination that is not what the request line says.
func TestConnectTargetThatIsNotHostPortIsRejected(t *testing.T) {
	log, out := accessLogger(t, true)
	server := httptest.NewServer(destinationHandler(t, log))
	defer server.Close()
	for _, target := range []string{
		"alice:s3cret@example.com:443",
		"alice@example.com:443",
		"example.com:443/x",
		"example.com:443?x=1",
		"alice:s3cret@example.com:443/x?y=1",
	} {
		resp := rawExchange(t, server, "CONNECT "+target+" HTTP/1.1\r\nHost: x\r\n\r\n")
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusBadRequest || string(body) != "invalid destination\n" {
			t.Errorf("%q: response = %d %q", target, resp.StatusCode, body)
		}
	}
	out.waitFor(t, `"CONNECT alice:xxxxx@example.com:443/x\?y=1 HTTP/1.1" 400 sent=\d+ received=0 duration=\S+ route=\(undef\) error="invalid destination: CONNECT requires host:port"$`)
	if got := strings.Count(out.String(), `error="invalid destination: CONNECT requires host:port"`); got != 5 {
		t.Errorf("%d lines with the reason, want 5:\n%s", got, out)
	}
	if strings.Contains(out.String(), "s3cret") {
		t.Errorf("the password is in the log:\n%s", out)
	}
}

// h2ConnectStatus sends a CONNECT with the given :authority to the HTTP/2
// server, by hand because the HTTP/2 client refuses an authority that is not a
// valid Host header, and returns the status of the reply.
func h2ConnectStatus(t *testing.T, server *httptest.Server, authority string) int {
	t.Helper()
	conn, err := tls.Dial("tcp", server.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}) // The test server has a self-signed certificate.
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	framer := http2.NewFramer(conn, conn)
	framer.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	if err := framer.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	var block bytes.Buffer
	encoder := hpack.NewEncoder(&block)
	for _, field := range []hpack.HeaderField{{Name: ":method", Value: http.MethodConnect}, {Name: ":authority", Value: authority}} {
		if err := encoder.WriteField(field); err != nil {
			t.Fatal(err)
		}
	}
	if err := framer.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block.Bytes(), EndHeaders: true, EndStream: true}); err != nil {
		t.Fatal(err)
	}
	for {
		frame, err := framer.ReadFrame()
		if err != nil {
			t.Fatal(err)
		}
		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				if err := framer.WriteSettingsAck(); err != nil {
					t.Fatal(err)
				}
			}
		case *http2.MetaHeadersFrame:
			status, err := strconv.Atoi(f.PseudoValue("status"))
			if err != nil {
				t.Fatal(err)
			}
			return status
		case *http2.RSTStreamFrame:
			t.Fatalf("HTTP/2 stream reset: %v", f.ErrCode)
		}
	}
}

// A password in the target of a CONNECT must not reach the log, whether the
// request is refused for its credentials or for its target, and whether it
// comes over HTTP/1 or HTTP/2. HTTP/2 does not parse the :authority of a
// CONNECT, so the proxy sees the password there as it is sent.
func TestPasswordInConnectTargetIsNeverLogged(t *testing.T) {
	for _, tc := range []struct {
		name   string
		auth   *AuthConfig
		status int
		error  string
	}{
		{"no credentials", &AuthConfig{Credentials: []Credential{{Username: "alice", Password: "secret"}}}, http.StatusProxyAuthRequired, `no credentials`},
		{"invalid target", nil, http.StatusBadRequest, `invalid destination: CONNECT requires host:port`},
	} {
		for _, proto := range []string{"HTTP/1.1", "HTTP/2.0"} {
			t.Run(tc.name+"/"+proto, func(t *testing.T) {
				// Each protocol has its own log, as failed logins from a client
				// within a window are aggregated.
				log, out := accessLogger(t, true)
				handler := destinationHandler(t, log).(*proxyHandler)
				handler.current.Store(&Config{Auth: tc.auth})
				const target = "bob:s3cret@example.com:443"
				var status int
				if proto == "HTTP/1.1" {
					server := httptest.NewServer(handler)
					defer server.Close()
					status = rawExchange(t, server, "CONNECT "+target+" HTTP/1.1\r\nHost: x\r\n\r\n").StatusCode
				} else {
					server := httptest.NewUnstartedServer(handler)
					server.EnableHTTP2 = true
					server.StartTLS()
					defer server.Close()
					status = h2ConnectStatus(t, server, target)
				}
				if status != tc.status {
					t.Errorf("status = %d, want %d", status, tc.status)
				}
				out.waitFor(t, ` "CONNECT bob:xxxxx@example\.com:443 `+regexp.QuoteMeta(proto)+`" `+strconv.Itoa(tc.status)+` .* error="`+tc.error+`"$`)
				if strings.Contains(out.String(), "s3cret") {
					t.Errorf("the password is in the log:\n%s", out)
				}
			})
		}
	}
}

// A scoped IPv6 target is refused for what it is. Go unescapes the %25 of the
// target in r.Host, which must not make it look like a target that is not
// host:port.
func TestScopedIPv6ConnectTargetHasItsOwnReason(t *testing.T) {
	const reason = `invalid destination: scoped IPv6 destinations are not supported`
	for _, proto := range []string{"HTTP/1.1", "HTTP/2.0"} {
		t.Run(proto, func(t *testing.T) {
			log, out := accessLogger(t, true)
			handler := destinationHandler(t, log)
			var status int
			if proto == "HTTP/1.1" {
				server := httptest.NewServer(handler)
				defer server.Close()
				status = rawExchange(t, server, "CONNECT [fe80::1%25en0]:80 HTTP/1.1\r\nHost: x\r\n\r\n").StatusCode
			} else {
				server := httptest.NewUnstartedServer(handler)
				server.EnableHTTP2 = true
				server.StartTLS()
				defer server.Close()
				status = h2ConnectStatus(t, server, "[fe80::1%25en0]:80")
			}
			if status != http.StatusBadRequest {
				t.Errorf("status = %d, want 400", status)
			}
			out.waitFor(t, ` "CONNECT \[fe80::1%25en0\]:80 `+regexp.QuoteMeta(proto)+`" 400 .* error="`+reason+`"$`)
		})
	}
}

// A password in a target that is not a CONNECT and not an absolute URL is not
// logged either, whether the request is forwarded as a path or rejected.
func TestPasswordInOtherTargetsIsNeverLogged(t *testing.T) {
	for _, tc := range []struct{ target, host, line string }{
		// Rejected because the destination is not valid, before anything is dialed.
		{"//alice:s3cret@example.com/", "a..b", `"GET //alice:xxxxx@example.com/ HTTP/1.1"`},
		{"http:alice:s3cret@example.com/", "x", `"GET http:xxxxx@example.com/ HTTP/1.1"`},
	} {
		log, out := accessLogger(t, true)
		server := httptest.NewServer(destinationHandler(t, log))
		resp := rawExchange(t, server, "GET "+tc.target+" HTTP/1.1\r\nHost: "+tc.host+"\r\n\r\n")
		io.Copy(io.Discard, resp.Body)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", tc.target, resp.StatusCode)
		}
		out.waitFor(t, regexp.QuoteMeta(tc.line)+` 400 `)
		if strings.Contains(out.String(), "s3cret") {
			t.Errorf("%s: the password is in the log:\n%s", tc.target, out)
		}
		server.Close()
	}
}
