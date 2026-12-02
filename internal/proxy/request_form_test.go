package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"http-proxy/internal/advanced"
	"http-proxy/internal/configfile"
	"http-proxy/internal/listen"
	"http-proxy/internal/listen/listentest"
)

func TestHTTPRequestForms(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/path" || r.URL.RawQuery != "x=1" {
			t.Errorf("origin URL = %s, want /path?x=1", r.URL)
		}
		fmt.Fprint(w, "response")
	}))
	defer origin.Close()

	originURL, err := url.Parse(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	var current atomic.Pointer[Config]
	current.Store(&Config{})
	handler := NewProxyHandler(&current, nil)

	for _, tc := range []struct {
		name string
		url  *url.URL
		host string
	}{
		{
			name: "absolute URL",
			url:  &url.URL{Scheme: "http", Host: originURL.Host, Path: "/path", RawQuery: "x=1"},
			host: originURL.Host,
		},
		{
			name: "origin form with Host",
			url:  &url.URL{Path: "/path", RawQuery: "x=1"},
			host: originURL.Host,
		},
		{
			name: "HTTPS absolute URL rejected",
			url:  &url.URL{Scheme: "https", Host: originURL.Host, Path: "/path", RawQuery: "x=1"},
			host: originURL.Host,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := &http.Request{Method: http.MethodGet, URL: tc.url, Host: tc.host, Header: make(http.Header)}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			if tc.name == "HTTPS absolute URL rejected" {
				if w.Code != http.StatusBadRequest {
					t.Fatalf("response = %d, want 400", w.Code)
				}
				return
			}
			if w.Code != http.StatusOK || w.Body.String() != "response" {
				t.Fatalf("response = %d %q, want 200 %q", w.Code, w.Body.String(), "response")
			}
		})
	}
}

func TestHTTP2OriginFormRequestUsesAuthority(t *testing.T) {
	var originHits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		if r.URL.RequestURI() != "/path?x=1" {
			t.Errorf("origin URL = %s, want /path?x=1", r.URL)
		}
		fmt.Fprint(w, "response")
	}))
	defer origin.Close()
	originURL, err := url.Parse(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(originURL.Host)
	if err != nil {
		t.Fatal(err)
	}
	authority := net.JoinHostPort("localhost", port)

	var current atomic.Pointer[Config]
	current.Store(&Config{})
	server := httptest.NewUnstartedServer(NewProxyHandler(&current, nil))
	server.EnableHTTP2 = true
	if err := listen.PreserveHTTP2Scheme(server.Config); err != nil {
		t.Fatal(err)
	}
	server.StartTLS()
	defer server.Close()

	for _, tc := range []struct {
		name       string
		scheme     string
		wantStatus int
		wantBody   string
		wantHits   int32
	}{
		{
			name:       "http scheme forwarded",
			scheme:     "http",
			wantStatus: http.StatusOK,
			wantBody:   "response",
			wantHits:   1,
		},
		{
			name:       "https scheme rejected",
			scheme:     "https",
			wantStatus: http.StatusBadRequest,
			wantHits:   0,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := originHits.Load()
			status, body := rawHTTP2Request(t, server, tc.scheme, authority)
			if status != tc.wantStatus {
				t.Fatalf("status = %d (body %q), want %d", status, body, tc.wantStatus)
			}
			if tc.wantBody != "" && body != tc.wantBody {
				t.Fatalf("body = %q, want %q", body, tc.wantBody)
			}
			if hits := originHits.Load() - before; hits != tc.wantHits {
				t.Fatalf("origin hits = %d, want %d", hits, tc.wantHits)
			}
		})
	}
}

func TestHTTP1TLSOriginFormRequest(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "response")
	}))
	defer origin.Close()
	originURL, err := url.Parse(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	var current atomic.Pointer[Config]
	current.Store(&Config{})
	server := httptest.NewTLSServer(NewProxyHandler(&current, nil))
	defer server.Close()

	conn, err := tls.Dial("tcp", strings.TrimPrefix(server.URL, "https://"), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}}) // Test server certificate.
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(conn, "GET /path?x=1 HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", originURL.Host); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK || string(body) != "response" {
		t.Fatalf("response = %d %q, error %v", resp.StatusCode, body, err)
	}
}

func rawHTTP2Request(t *testing.T, server *httptest.Server, scheme, authority string) (int, string) {
	t.Helper()
	conn, err := tls.Dial("tcp", server.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}) // Test server certificate.
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if conn.ConnectionState().NegotiatedProtocol != "h2" {
		t.Fatal("HTTP/2 was not negotiated")
	}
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
	for _, field := range []hpack.HeaderField{
		{Name: ":method", Value: http.MethodGet},
		{Name: ":scheme", Value: scheme},
		{Name: ":authority", Value: authority},
		{Name: ":path", Value: "/path?x=1"},
	} {
		if err := encoder.WriteField(field); err != nil {
			t.Fatal(err)
		}
	}
	if err := framer.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block.Bytes(), EndHeaders: true, EndStream: true}); err != nil {
		t.Fatal(err)
	}
	var status int
	var body strings.Builder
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
			if _, err := fmt.Sscanf(f.PseudoValue("status"), "%d", &status); err != nil {
				t.Fatal(err)
			}
		case *http2.DataFrame:
			_, _ = body.Write(f.Data())
			if f.StreamEnded() {
				return status, body.String()
			}
		case *http2.RSTStreamFrame:
			t.Fatalf("HTTP/2 stream reset: %v", f.ErrCode)
		case *http2.GoAwayFrame:
			t.Fatalf("HTTP/2 connection closed: %v", f.ErrCode)
		}
	}
}

func TestTLSListenerHTTP2AndHTTP1Forms(t *testing.T) {
	var originHits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		if r.URL.RequestURI() != "/path?x=1" {
			t.Errorf("origin URL = %s, want /path?x=1", r.URL)
		}
		fmt.Fprint(w, "response")
	}))
	defer origin.Close()
	originURL, err := url.Parse(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	echoAddr := testEcho(t)

	// Borrow httptest's self-signed TLS certificate for the real listen.Group server.
	certSource := httptest.NewTLSServer(nil)
	cert := certSource.TLS.Certificates[0]
	certSource.Close()

	port := listentest.FreePort(t)
	addr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(port))
	g, err := listen.Open(listen.Options{Field: "listen", Scheme: "HTTPS"}, configfile.Listen{Addrs: []netip.AddrPort{addr}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var current atomic.Pointer[Config]
	current.Store(&Config{})
	srv := listen.NewServer(NewProxyHandler(&current, nil), advanced.ListenersConfig{
		HeaderTimeout: advanced.DefaultHeaderTimeout,
		IdleTimeout:   advanced.DefaultIdleTimeout,
		PingIdle:      advanced.DefaultPingIdle,
		PingTimeout:   advanced.DefaultPingTimeout,
	}, nil)
	srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- g.Serve(ctx, srv, true) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	proxyAddr := addr.String()
	h2Tr := &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
			return (&tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}}).DialContext(ctx, network, proxyAddr)
		},
	}
	defer h2Tr.CloseIdleConnections()

	// HTTP/2 over TLS with :scheme=http is forwarded.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+originURL.Host+"/path?x=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h2Tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("h2 http scheme: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK || string(body) != "response" {
		t.Fatalf("h2 http scheme: status=%d body=%q err=%v", resp.StatusCode, body, err)
	}

	// HTTP/2 over TLS with :scheme=https is rejected with 400 and never dials the origin.
	before := originHits.Load()
	req, err = http.NewRequestWithContext(ctx, http.MethodGet, "https://"+originURL.Host+"/path?x=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err = h2Tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("h2 https scheme: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("h2 https scheme: status=%d (body %q), want 400", resp.StatusCode, body)
	}
	if hits := originHits.Load() - before; hits != 0 {
		t.Fatalf("h2 https scheme: origin hits=%d, want 0", hits)
	}

	// HTTP/2 CONNECT over TLS continues to tunnel bytes.
	pr, pw := io.Pipe()
	connReq, err := http.NewRequestWithContext(ctx, http.MethodConnect, "https://"+echoAddr, pr)
	if err != nil {
		t.Fatal(err)
	}
	connReq.Host = echoAddr
	connResp, err := h2Tr.RoundTrip(connReq)
	if err != nil {
		t.Fatalf("h2 CONNECT: %v", err)
	}
	if connResp.StatusCode != http.StatusOK {
		connResp.Body.Close()
		pw.Close()
		t.Fatalf("h2 CONNECT: status=%d, want 200", connResp.StatusCode)
	}
	if _, err := io.WriteString(pw, "hello"); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 5)
	if _, err := io.ReadFull(connResp.Body, got); err != nil || string(got) != "hello" {
		t.Fatalf("h2 CONNECT echo: %q %v", got, err)
	}
	pw.Close()
	connResp.Body.Close()

	// HTTP/1.1 origin-form over TLS continues to work.
	h1Conn, err := tls.Dial("tcp", proxyAddr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer h1Conn.Close()
	_ = h1Conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(h1Conn, "GET /path?x=1 HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", originURL.Host); err != nil {
		t.Fatal(err)
	}
	h1Resp, err := http.ReadResponse(bufio.NewReader(h1Conn), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	h1Body, err := io.ReadAll(h1Resp.Body)
	h1Resp.Body.Close()
	if err != nil || h1Resp.StatusCode != http.StatusOK || string(h1Body) != "response" {
		t.Fatalf("h1 TLS origin-form: status=%d body=%q err=%v", h1Resp.StatusCode, h1Body, err)
	}
}
