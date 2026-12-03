package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/net/http2"

	"http-proxy/internal/logging"
	"http-proxy/internal/logging/logtest"
)

func TestClientDestinationRules(t *testing.T) {
	label63 := strings.Repeat("a", 63)
	name253 := strings.Join([]string{label63, label63, label63, strings.Repeat("a", 61)}, ".")
	if len(name253) != 253 {
		t.Fatalf("test name has %d bytes", len(name253))
	}
	for _, tc := range []struct {
		authority, port string
		want            string // the error, or empty if the destination is valid
	}{
		{"example.com:443", "", ""},
		{"example.com", "80", ""},
		{"Example.COM.:443", "", ""},
		{"_dmarc.example.com:443", "", ""},
		{"xn--bcher-kva.example:443", "", ""},
		{"203.0.113.9:80", "", ""},
		{"[2001:db8::1]:443", "", ""},
		{"[2001:db8::1]", "80", ""},
		{"1.2.3:80", "", ""},
		{name253 + ":80", "", ""},
		{name253 + ".:80", "", ""},
		{label63 + ".example:80", "", ""},

		{"b\u00fccher.example:443", "", "invalid destination: host name must be ASCII; use its punycode form (xn--...)"},
		{"\xff.example:443", "", "invalid destination: host name must be ASCII; use its punycode form (xn--...)"},
		{name253 + "a:80", "", "invalid destination: host name is longer than 253 bytes"},
		{strings.Repeat("a.", 200) + "com:80", "", "invalid destination: host name is longer than 253 bytes"},
		{"a..example:80", "", "invalid destination: host name has an empty label"},
		{".example:80", "", "invalid destination: host name has an empty label"},
		{"example..:80", "", "invalid destination: host name has an empty label"},
		{"..:80", "", "invalid destination: host name has an empty label"},
		{label63 + "a.example:80", "", "invalid destination: host name has a label longer than 63 bytes"},
		{"exa mple.com:80", "", `invalid destination: host name contains a character other than letters, digits, "-", "_", or "."`},
		{"exa\x00mple.com:80", "", `invalid destination: host name contains a character other than letters, digits, "-", "_", or "."`},
		{"example.com/x:80", "", `invalid destination: host name contains a character other than letters, digits, "-", "_", or "."`},
		{"a%41.example:80", "", `invalid destination: host name contains a character other than letters, digits, "-", "_", or "."`},
		{"[2001:db8::g]:80", "", "invalid destination: invalid authority"},
		{"[fe80::1%en0]:80", "", "invalid destination: scoped IPv6 destinations are not supported"},
		{"example.com", "", "invalid destination: invalid authority"},
		{":80", "", "invalid destination: invalid authority"},
		{"example.com:0", "", "invalid destination: invalid port"},
		{"example.com:http", "", "invalid destination: invalid port"},
		{"a::b", "80", "invalid destination: invalid authority"},

		// Brackets are for IPv6 addresses, and only for them.
		{"[example.com]:443", "", "invalid destination: invalid authority"},
		{"[example.com]", "80", "invalid destination: invalid authority"},
		{"[127.0.0.1]:80", "", "invalid destination: invalid authority"},
		{"[]:80", "", "invalid destination: invalid authority"},
		{"[example.com", "80", "invalid destination: invalid authority"},
		{"example.com]", "80", "invalid destination: invalid authority"},
		{"]]example.com[[", "80", "invalid destination: invalid authority"},
		{"[[2001:db8::1]]", "80", "invalid destination: invalid authority"},
		{"[[2001:db8::1]]:80", "", "invalid destination: invalid authority"},
		{"[2001:db8::1]x:80", "", "invalid destination: invalid authority"},
		{"example[.com:80", "", "invalid destination: invalid authority"},
		{"2001:db8::1:80", "", "invalid destination: invalid authority"},
		{"[::ffff:127.0.0.1]:80", "", ""},
		{"[[2001:db8::1]:443", "", "invalid destination: invalid authority"},
		{"[[::1]", "80", "invalid destination: invalid authority"},
		{"[foo:bar]:443", "", "invalid destination: invalid authority"},
		{"[:]:443", "", "invalid destination: invalid authority"},
		{"[127.0.0.1:80]:443", "", "invalid destination: invalid authority"},
		{"[a:b]:80", "", "invalid destination: invalid authority"},
		{"[example.com:80]", "443", "invalid destination: invalid authority"},
		{"[2001:db8::1]:80]", "", "invalid destination: invalid authority"},
		{"[fe80::1%en0]", "80", "invalid destination: scoped IPv6 destinations are not supported"},
		{"[fe80::1%en[0]:80", "", "invalid destination: invalid authority"},
		{"[fe80::1%[]:80", "", "invalid destination: invalid authority"},
		{"[2001:db8::1]:80:90", "", "invalid destination: invalid authority"},
		{"[::1]:80:90", "", "invalid destination: invalid authority"},
		{"[::1]::80", "", "invalid destination: invalid authority"},
		{"example.com:80:90", "", "invalid destination: invalid authority"},

		// A port is digits, without a sign or leading zeros.
		{"example.com:+80", "", "invalid destination: invalid port"},
		{"example.com:00080", "", "invalid destination: invalid port"},
		{"example.com:080", "", "invalid destination: invalid port"},
		{"example.com:-80", "", "invalid destination: invalid port"},
		{"example.com:8 0", "", "invalid destination: invalid port"},
		{"example.com:65536", "", "invalid destination: invalid port"},
		{"example.com:", "", "invalid destination: invalid port"},
		{"[2001:db8::1]:+80", "", "invalid destination: invalid port"},
		{"example.com:65535", "", ""},
		{"example.com:1", "", ""},
	} {
		target, err := clientDestination(tc.authority, tc.port)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("clientDestination(%q) error: %v", tc.authority, err)
		case tc.want != "" && (err == nil || err.Error() != tc.want):
			t.Errorf("clientDestination(%q) = %q, %v; want error %q", tc.authority, target, err, tc.want)
		}
	}
}

// destinationHandler returns a handler that fails the test if it looks up a
// name or opens a connection.
func destinationHandler(t *testing.T, log *logging.Logger) http.Handler {
	t.Helper()
	var current atomic.Pointer[Config]
	current.Store(&Config{})
	return &proxyHandler{
		current: &current,
		log:     log,
		lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
			t.Errorf("looked up %q", host)
			return nil, fmt.Errorf("lookup")
		},
		netDial: func(_ context.Context, _, address string) (net.Conn, error) {
			t.Errorf("dialed %q", address)
			return nil, fmt.Errorf("dial")
		},
	}
}

// rawExchange sends request to the proxy at server and returns the response.
func rawExchange(t *testing.T, server *httptest.Server, request string) *http.Response {
	t.Helper()
	conn, err := net.Dial("tcp", strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func TestInvalidDestinationsAreRejectedWithTheReasonInTheAccessLog(t *testing.T) {
	log, out := accessLogger(t, true)
	server := httptest.NewServer(destinationHandler(t, log))
	defer server.Close()
	for _, tc := range []struct{ request, error string }{
		{"GET http://b\u00fccher.example/ HTTP/1.1\r\nHost: x\r\n\r\n",
			`invalid destination: host name must be ASCII; use its punycode form \(xn--\.\.\.\)`},
		{"CONNECT " + strings.Repeat("a", 64) + ".example:443 HTTP/1.1\r\nHost: x\r\n\r\n",
			`invalid destination: host name has a label longer than 63 bytes`},
		{"CONNECT a..example:443 HTTP/1.1\r\nHost: x\r\n\r\n",
			`invalid destination: host name has an empty label`},
		{"CONNECT exa$mple.com:443 HTTP/1.1\r\nHost: x\r\n\r\n",
			`invalid destination: host name contains a character other than letters, digits, \\"-\\", \\"_\\", or \\"\.\\"`},
		{"CONNECT example.com HTTP/1.1\r\nHost: example.com\r\n\r\n",
			`invalid destination: invalid authority`},
		{"CONNECT /x HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
			`invalid destination: CONNECT requires host:port`},
		{"GET http://" + strings.Repeat("a", 300) + "/ HTTP/1.1\r\nHost: x\r\n\r\n",
			`invalid destination: host name is longer than 253 bytes`},
		{"GET http://a..example/ HTTP/1.1\r\nHost: x\r\n\r\n",
			`invalid destination: host name has an empty label`},
		{"CONNECT example.com:00080 HTTP/1.1\r\nHost: x\r\n\r\n",
			`invalid destination: invalid port`},
		{"GET http://example.com:00080/ HTTP/1.1\r\nHost: x\r\n\r\n",
			`invalid destination: invalid port`},
		{"GET /x HTTP/1.1\r\nHost: [example.com\r\n\r\n",
			`invalid destination: invalid authority`},
		{"GET /x HTTP/1.1\r\nHost: ]]example.com[[\r\n\r\n",
			`invalid destination: invalid authority`},
	} {
		resp := rawExchange(t, server, tc.request)
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusBadRequest || string(body) != "invalid destination\n" {
			t.Errorf("%.40q: response = %d %q", tc.request, resp.StatusCode, body)
		}
		out.waitFor(t, ` 400 sent=\d+ received=0 duration=\S+ route=\(undef\) error="`+tc.error+`"$`)
	}
	if strings.Contains(out.String(), `error="invalid destination"`) {
		t.Errorf("a line has the reply instead of the reason:\n%s", out)
	}
}

func TestUsernameThatCannotBeAUsernameIsNotLogged(t *testing.T) {
	log, out := accessLogger(t, true)
	server := loggedProxy(t, &Config{Auth: &AuthConfig{Credentials: []Credential{{Username: "alice", Password: "secret"}}}}, log)
	login := func(user string) {
		auth := base64.StdEncoding.EncodeToString([]byte(user + ":wrong"))
		resp := rawExchange(t, server, "GET http://127.0.0.1:1/ HTTP/1.1\r\nHost: x\r\nProxy-Authorization: Basic "+auth+"\r\n\r\n")
		if resp.StatusCode != http.StatusProxyAuthRequired {
			t.Fatalf("status = %d", resp.StatusCode)
		}
	}
	for _, user := range []string{"Alice", "al ice", "alice-1", "", strings.Repeat("a", 64), strings.Repeat("a", 30000), "caf\u00e9", "\"quoted\"", "evil\nnewline"} {
		login(user)
	}
	login("bob")
	out.waitFor(t, ` 407 .* route=\(undef\) error="authentication failed as \\"bob\\""$`)
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	// A name of the right format is logged, and the names that are not are not.
	// The first failure of each kind in a window has its own line.
	if len(lines) != 2 || !regexp.MustCompile(` 407 sent=30 received=0 duration=\S+ route=\(undef\) error="authentication failed: invalid username"$`).MatchString(lines[0]) {
		t.Fatalf("log:\n%s", out)
	}
	for _, leaked := range []string{"Alice", "al ice", "alice-1", "caf", "evil", "newline", "aaaa"} {
		if strings.Contains(out.String(), leaked) {
			t.Errorf("the log has %q:\n%s", leaked, out)
		}
	}
}

func TestAuthFailuresAreAggregatedPerClient(t *testing.T) {
	out := new(logBuffer)
	clock := logtest.NewClock(time.Date(2026, 12, 2, 23, 16, 1, 0, time.UTC))
	log, err := logging.OpenWithClock(logging.Config{Level: slog.LevelInfo, Access: logging.AccessConfig{Enabled: true}}, out, clock)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	server := loggedProxy(t, &Config{Auth: &AuthConfig{Credentials: []Credential{{Username: "alice", Password: "secret"}}}}, log)
	for i := 0; i < 5; i++ {
		resp := rawExchange(t, server, "GET http://127.0.0.1:1/ HTTP/1.1\r\nHost: x\r\n\r\n")
		if resp.StatusCode != http.StatusProxyAuthRequired {
			t.Fatalf("status = %d", resp.StatusCode)
		}
	}
	for _, user := range []string{"alice", "alice", "BOB", "BOB"} {
		auth := base64.StdEncoding.EncodeToString([]byte(user + ":wrong"))
		rawExchange(t, server, "GET http://127.0.0.1:1/ HTTP/1.1\r\nHost: x\r\nProxy-Authorization: Basic "+auth+"\r\n\r\n")
	}
	// The log is written when the response is. Wait for the last line.
	out.waitFor(t, `error="authentication failed: invalid username"$`)
	if n := strings.Count(out.String(), "\n"); n != 3 {
		t.Fatalf("%d lines before the window ends:\n%s", n, out)
	}
	clock.Advance(10 * time.Second)
	for _, want := range []string{
		stamp + `127\.0\.0\.1 - - 407 route=\(undef\) error="no credentials" \(4 more events happened\)$`,
		stamp + `127\.0\.0\.1 - - 407 route=\(undef\) error="authentication failed as \\"alice\\"" \(1 more event happened\)$`,
		stamp + `127\.0\.0\.1 - - 407 route=\(undef\) error="authentication failed: invalid username" \(1 more event happened\)$`,
	} {
		out.waitFor(t, want)
	}
}

func TestConnectH1ReadsAtMost64KiBOfHeaders(t *testing.T) {
	serve := func(t *testing.T, reply func(w io.Writer)) net.Conn {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			if _, err := http.ReadRequest(bufio.NewReader(server)); err != nil {
				return
			}
			reply(server)
		}()
		t.Cleanup(func() { client.Close() })
		return client
	}
	end := time.Now().Add(10 * time.Second)

	// Headers that do not fit.
	conn := serve(t, func(w io.Writer) {
		io.WriteString(w, "HTTP/1.1 200 OK\r\nX-Padding: "+strings.Repeat("a", 70<<10)+"\r\n\r\n")
	})
	if _, err := connectH1(context.Background(), conn, nil, "example.com:443", end); err == nil || err.Error() != "upstream CONNECT failed: response headers larger than 64 KiB" {
		t.Errorf("long header: error = %v", err)
	}
	// A status line that never ends.
	conn = serve(t, func(w io.Writer) {
		io.WriteString(w, "HTTP/1.1 200 "+strings.Repeat("a", 1<<20))
	})
	if _, err := connectH1(context.Background(), conn, nil, "example.com:443", end); err == nil || err.Error() != "upstream CONNECT failed: response headers larger than 64 KiB" {
		t.Errorf("long status line: error = %v", err)
	}
	// A reply that is not HTTP is reported without what the peer sent.
	conn = serve(t, func(w io.Writer) {
		io.WriteString(w, "\x01\x02\xff\"BOGUS\r\n\r\n")
	})
	if _, err := connectH1(context.Background(), conn, nil, "example.com:443", end); err == nil || err.Error() != "upstream CONNECT failed: malformed HTTP response" {
		t.Errorf("malformed status line: error = %v", err)
	}
	// Headers that fit, followed by far more tunnel data than the limit, which
	// may be in the same write.
	tunnel := bytes.Repeat([]byte("0123456789abcdef"), 40<<10)
	conn = serve(t, func(w io.Writer) {
		io.WriteString(w, "HTTP/1.1 200 Connection Established\r\nX-Padding: "+strings.Repeat("a", 60<<10)+"\r\n\r\n"+string(tunnel))
	})
	tc, err := connectH1(context.Background(), conn, nil, "example.com:443", end)
	if err != nil {
		t.Fatalf("headers of 60 KiB: %v", err)
	}
	got, err := io.ReadAll(io.LimitReader(tc, int64(len(tunnel))))
	if err != nil || !bytes.Equal(got, tunnel) {
		t.Errorf("tunnel data: %d of %d bytes, %v", len(got), len(tunnel), err)
	}
}

func TestUpstreamHTTP2ClientLimitsResponseHeaders(t *testing.T) {
	address := startH2CServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		size := 1 << 10
		if r.Host == "big.example:443" {
			size = 200 << 10
		}
		// Many small fields, each within the limit of a single one.
		for i := 0; i < size/100; i++ {
			w.Header().Add(fmt.Sprintf("X-Padding-%d", i), strings.Repeat("a", 90))
		}
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}), false, nil)
	dial := func() *http2.ClientConn {
		conn, err := net.Dial("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		cc, err := upstreamTransport(&Config{}, true).NewClientConn(conn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cc.Close() })
		return cc
	}
	end := time.Now().Add(5 * time.Second)
	conn, err := connectH2(context.Background(), dial(), nil, "small.example:443", end)
	if err != nil {
		t.Fatalf("small headers: %v", err)
	}
	conn.Close()
	if conn, err := connectH2(context.Background(), dial(), nil, "big.example:443", end); err == nil {
		conn.Close()
		t.Error("headers of 200 KiB were accepted")
	}
	if got := upstreamTransport(&Config{}, false).MaxHeaderListSize; got != 64<<10 {
		t.Errorf("MaxHeaderListSize = %d", got)
	}
}

func TestAuthFailedNamesOnlyPossibleUsernames(t *testing.T) {
	for user, want := range map[string]string{
		"alice":                 `authentication failed as "alice"`,
		"a1":                    `authentication failed as "a1"`,
		strings.Repeat("a", 63): `authentication failed as "` + strings.Repeat("a", 63) + `"`,
		"":                      "authentication failed: invalid username",
		"Alice":                 "authentication failed: invalid username",
		"a-b":                   "authentication failed: invalid username",
		strings.Repeat("a", 64): "authentication failed: invalid username",
		"\xff":                  "authentication failed: invalid username",
		regexp.QuoteMeta("a.b"): "authentication failed: invalid username",
	} {
		if got := AuthFailed(user).Error(); got != want {
			t.Errorf("AuthFailed(%q) = %q, want %q", user, got, want)
		}
	}
}

func TestParseBasic(t *testing.T) {
	enc := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	for _, tc := range []struct {
		header, user, pass string
		err                error
	}{
		{"Basic " + enc("alice:secret"), "alice", "secret", nil},
		{"basic " + enc("alice:se:cret"), "alice", "se:cret", nil},
		{"BASIC " + enc(":"), "", "", nil},
		{"", "", "", ErrNoCredentials},
		{"Bearer abc", "", "", ErrNoCredentials},
		{"Basic", "", "", ErrNoCredentials},
		{"Basic !!!not-base64", "", "", ErrInvalidCredentials},
		{"Basic " + enc("no colon"), "", "", ErrInvalidCredentials},
	} {
		user, pass, err := ParseBasic(tc.header)
		if user != tc.user || pass != tc.pass || err != tc.err {
			t.Errorf("ParseBasic(%q) = %q, %q, %v; want %q, %q, %v", tc.header, user, pass, err, tc.user, tc.pass, tc.err)
		}
	}
}

func TestAuthFailedDoesNotKeepTheCredentials(t *testing.T) {
	decoded := "alice:" + strings.Repeat("p", 48<<10)
	username, _, _ := strings.Cut(decoded, ":")
	ev, ok := AuthFailed(username).(*logging.Event)
	if !ok || ev.Detail != "alice" || unsafe.StringData(ev.Detail) == unsafe.StringData(decoded) {
		t.Errorf("the detail of the event shares memory with the credentials: %+v", ev)
	}
}

func TestUpstreamConnectFailureNamesTheStatusStandardText(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	go func() {
		defer server.Close()
		http.ReadRequest(bufio.NewReader(server))
		io.WriteString(server, "HTTP/1.1 502 whatever "+strings.Repeat("a", 1000)+"\r\nContent-Length: 0\r\n\r\n")
	}()
	_, err := connectH1(context.Background(), client, nil, "example.com:443", time.Now().Add(5*time.Second))
	if err == nil || err.Error() != "upstream CONNECT failed: 502 Bad Gateway" {
		t.Errorf("connectH1 error = %v", err)
	}
	address := startH2CServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusProxyAuthRequired) }), false, nil)
	_, err = connectH2(context.Background(), h2cClient(t, address), nil, "example.com:443", time.Now().Add(5*time.Second))
	if err == nil || err.Error() != "upstream CONNECT failed: 407 Proxy Authentication Required" {
		t.Errorf("connectH2 error = %v", err)
	}
}

// The same rules apply to HTTP/2, where the :authority is not parsed.
func TestInvalidDestinationsOverHTTP2(t *testing.T) {
	log, out := accessLogger(t, true)
	server := httptest.NewUnstartedServer(destinationHandler(t, log))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	for _, tc := range []struct{ authority, error string }{
		{"[example.com]:443", `invalid destination: invalid authority`},
		{"[[2001:db8::1]]:443", `invalid destination: invalid authority`},
		{"]]example.com[[:443", `invalid destination: invalid authority`},
		{"example.com:00443", `invalid destination: invalid port`},
		{"example.com:+443", `invalid destination: invalid port`},
	} {
		if got := h2ConnectStatus(t, server, tc.authority); got != http.StatusBadRequest {
			t.Errorf("%q: status = %d, want 400", tc.authority, got)
		}
		out.waitFor(t, ` "CONNECT `+regexp.QuoteMeta(tc.authority)+` HTTP/2\.0" 400 .* error="`+tc.error+`"$`)
	}
}
