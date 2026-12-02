package proxy

import (
	"bufio"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"

	"http-proxy/internal/listen"
	"http-proxy/internal/logging"
)

// proxyHandler holds upstream HTTP/2 connections for the currently active snapshot.
type proxyHandler struct {
	current *atomic.Pointer[Config]
	dial    func(context.Context, string, string) (net.Conn, error)
	log     *logging.Logger
	mu      sync.Mutex
	config  *Config
	pools   map[string]*upstreamPool
}

type upstreamPool struct {
	mu   sync.Mutex
	conn *http2.ClientConn
}

// NewProxyHandler returns a handler that routes requests by the current
// configuration. It writes the access log and request failures to log, which
// may be nil.
func NewProxyHandler(current *atomic.Pointer[Config], log *logging.Logger) http.Handler {
	return &proxyHandler{current: current, log: log}
}

// NewReverseProxyHandler is like NewProxyHandler, but sends requests routed
// to an upstream through dial instead of connecting to the upstream.
func NewReverseProxyHandler(current *atomic.Pointer[Config], dial func(context.Context, string, string) (net.Conn, error), log *logging.Logger) http.Handler {
	return &proxyHandler{current: current, dial: dial, log: log}
}

func (p *proxyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	info := newRequestInfo(r)
	defer p.finish(info)
	cfg := p.current.Load()
	// A reply before the request is accepted closes the connection, so that an
	// unauthenticated client cannot hold it open.
	if cfg == nil {
		listen.CloseAfterReply(w)
		info.reject(w, "proxy unavailable", http.StatusServiceUnavailable)
		return
	}
	user, ok := proxyAuthorized(r, cfg.Auth)
	if !ok {
		listen.CloseAfterReply(w)
		w.Header().Set("Proxy-Authenticate", `Basic realm="http-proxy", charset="UTF-8"`)
		info.reject(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	}
	listen.MarkAccepted(r.Context())
	info.user = user
	if r.Method == http.MethodConnect {
		p.serveConnect(w, r, cfg, info)
		return
	}
	p.serveHTTP(w, r, cfg, info)
}

// finish writes the access log line of a request, and a warning if it failed.
func (p *proxyHandler) finish(info *requestInfo) {
	record := info.record()
	if info.failed() {
		p.log.RequestFailed(record)
	}
	p.log.Access(record)
}

// requestInfo collects what the access log says about one request.
type requestInfo struct {
	start          time.Time
	client, user   string
	line           string
	status         int
	sent, received int64
	// body counts the request body of a plain HTTP request, which the
	// transport reads on another goroutine.
	body atomic.Int64

	mu      sync.Mutex
	route   string
	err     error
	failure bool
}

func newRequestInfo(r *http.Request) *requestInfo {
	return &requestInfo{start: time.Now(), client: r.RemoteAddr, line: requestLine(r)}
}

// requestLine returns the request line as the client sent it, without any
// password in the URL.
func requestLine(r *http.Request) string {
	target := r.RequestURI
	if r.URL != nil && r.URL.User != nil && r.URL.Scheme != "" {
		target = r.URL.Redacted()
	}
	return r.Method + " " + target + " " + r.Proto
}

// reject answers with an error status and counts the body that was written.
func (i *requestInfo) reject(w http.ResponseWriter, message string, status int) {
	i.status = status
	counter := &countingResponseWriter{ResponseWriter: w}
	http.Error(counter, message, status)
	i.sent += counter.n
}

// countingResponseWriter counts the bytes written to the body.
type countingResponseWriter struct {
	http.ResponseWriter
	n int64
}

func (w *countingResponseWriter) Write(b []byte) (int, error) {
	n, err := w.ResponseWriter.Write(b)
	w.n += int64(n)
	return n, err
}

func (w *countingResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// setRoute records where the request was sent: "direct" or an upstream name.
func (i *requestInfo) setRoute(route *string) {
	if i == nil {
		return
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if route == nil {
		i.route = "direct"
	} else {
		i.route = *route
	}
}

// fail records why the request failed. It is logged as a warning, unless the
// client gave up on the request, which is only worth the access log.
func (i *requestInfo) fail(r *http.Request, err error) {
	if r.Context().Err() != nil {
		i.note(err)
		return
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	i.err, i.failure = err, true
}

// note records an error that is not worth a warning, such as a client that
// went away, in the access log.
func (i *requestInfo) note(err error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.err == nil {
		i.err = err
	}
}

func (i *requestInfo) failed() bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.failure
}

func (i *requestInfo) record() logging.AccessRecord {
	i.mu.Lock()
	defer i.mu.Unlock()
	return logging.AccessRecord{
		Client: i.client, User: i.user, Request: i.line, Status: i.status,
		Sent: i.sent, Received: i.received + i.body.Load(),
		Duration: time.Since(i.start), Route: i.route, Err: i.err,
	}
}

// countingReader counts the bytes read from a request body.
type countingReader struct {
	io.ReadCloser
	n *atomic.Int64
}

func (r countingReader) Read(b []byte) (int, error) {
	n, err := r.ReadCloser.Read(b)
	r.n.Add(int64(n))
	return n, err
}

// trackingReader remembers how reading ended, to tell a failing upstream
// from a failing client.
type trackingReader struct {
	io.Reader
	err error
}

func (r *trackingReader) Read(b []byte) (int, error) {
	n, err := r.Reader.Read(b)
	if err != nil {
		r.err = err
	}
	return n, err
}

// proxyAuthorized reports whether the request carries a valid credential, and
// the user it belongs to. The user is empty if no authentication is required.
func proxyAuthorized(r *http.Request, auth *AuthConfig) (string, bool) {
	if auth == nil {
		return "", true
	}
	header := r.Header.Get("Proxy-Authorization")
	scheme, encoded, found := strings.Cut(header, " ")
	if !found || !strings.EqualFold(scheme, "Basic") {
		return "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return "", false
	}
	username, password, ok := strings.Cut(string(decoded), ":")
	if !ok {
		return "", false
	}
	valid := 0
	for _, cred := range auth.Credentials {
		valid |= subtle.ConstantTimeCompare([]byte(username), []byte(cred.Username)) & subtle.ConstantTimeCompare([]byte(password), []byte(cred.Password))
	}
	if valid != 1 {
		return "", false
	}
	return username, true
}

func (p *proxyHandler) serveHTTP(w http.ResponseWriter, r *http.Request, cfg *Config, info *requestInfo) {
	if r.URL == nil {
		info.reject(w, "expected an absolute HTTP URL", http.StatusBadRequest)
		return
	}
	out := r.Clone(r.Context())
	if out.URL.Scheme == "" && out.URL.Host == "" && strings.HasPrefix(out.URL.Path, "/") {
		// Go does not expose the HTTP/2 target scheme, so path-form requests use HTTP.
		out.URL.Scheme = "http"
		out.URL.Host = r.Host
	}
	if out.URL.Scheme != "http" || out.URL.Host == "" {
		info.reject(w, "expected an absolute HTTP URL", http.StatusBadRequest)
		return
	}
	target, err := clientDestination(out.URL.Host, "80")
	if err != nil {
		info.reject(w, "invalid destination", http.StatusBadRequest)
		return
	}
	transport := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return p.dialTarget(ctx, cfg, target, info)
		},
	}
	defer transport.CloseIdleConnections()
	out.RequestURI = ""
	out.Header = r.Header.Clone()
	stripHopHeaders(out.Header)
	out.Header.Del("Proxy-Authorization")
	out.Header.Del("Proxy-Authenticate")
	out.Close = false
	if out.Body != nil && out.Body != http.NoBody {
		out.Body = countingReader{out.Body, &info.body}
	}
	resp, err := transport.RoundTrip(out)
	if err != nil {
		info.fail(r, err)
		info.reject(w, "proxy connection failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	stripHopHeaders(resp.Header)
	for key, values := range resp.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(resp.StatusCode)
	info.status = resp.StatusCode
	body := &trackingReader{Reader: resp.Body}
	sent, err := io.Copy(&flushingWriter{w: w}, body)
	info.sent = sent
	if body.err != nil && body.err != io.EOF {
		info.fail(r, fmt.Errorf("read upstream response: %w", body.err))
	} else if err != nil {
		info.note(err)
	}
}

func stripHopHeaders(h http.Header) {
	for _, value := range h.Values("Connection") {
		for _, field := range strings.Split(value, ",") {
			h.Del(strings.TrimSpace(field))
		}
	}
	for _, field := range []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"} {
		h.Del(field)
	}
}

func (p *proxyHandler) serveConnect(w http.ResponseWriter, r *http.Request, cfg *Config, info *requestInfo) {
	target, err := clientDestination(r.Host, "")
	if err != nil {
		info.reject(w, "invalid destination", http.StatusBadRequest)
		return
	}
	upstream, err := p.dialTarget(r.Context(), cfg, target, info)
	if err != nil {
		info.fail(r, err)
		info.reject(w, "proxy connection failed", http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	if r.ProtoMajor == 1 {
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			info.fail(r, errors.New("the connection cannot be hijacked"))
			info.reject(w, "tunnel unavailable", http.StatusInternalServerError)
			return
		}
		client, buffered, err := hijacker.Hijack()
		if err != nil {
			info.fail(r, fmt.Errorf("hijack connection: %w", err))
			return
		}
		defer client.Close()
		if _, err := buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			info.note(err)
			return
		}
		if err := buffered.Flush(); err != nil {
			info.note(err)
			return
		}
		info.status = http.StatusOK
		info.received, info.sent = relay(r.Context(), upstream, client, buffered.Reader, client)
		return
	}
	if r.ProtoMajor != 2 {
		info.reject(w, "unsupported protocol", http.StatusHTTPVersionNotSupported)
		return
	}
	w.WriteHeader(http.StatusOK)
	info.status = http.StatusOK
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	// The HTTP handler API cannot end only the response side of an HTTP/2
	// stream while continuing to read its request body.
	info.received, info.sent = relay(r.Context(), upstream, r.Body, r.Body, &flushingWriter{w: w})
}

type flushingWriter struct{ w http.ResponseWriter }

func (w *flushingWriter) Write(b []byte) (int, error) {
	n, err := w.w.Write(b)
	if f, ok := w.w.(http.Flusher); ok {
		f.Flush()
	}
	return n, err
}

type closeWriter interface{ CloseWrite() error }

// relay preserves half-closes so protocols that wait for EOF can return a
// response. It returns the bytes received from and sent to the client.
func relay(ctx context.Context, upstream net.Conn, downstream io.Closer, fromClient io.Reader, toClient io.Writer) (received, sent int64) {
	stop := context.AfterFunc(ctx, func() { _ = upstream.Close(); _ = downstream.Close() })
	defer stop()
	done := make(chan struct{})
	go func() {
		var err error
		received, err = io.Copy(upstream, fromClient)
		if cw, ok := upstream.(closeWriter); ok && err == nil {
			_ = cw.CloseWrite()
		} else {
			_ = upstream.Close()
			_ = downstream.Close()
		}
		close(done)
	}()
	sent, err := io.Copy(toClient, upstream)
	if cw, ok := downstream.(closeWriter); ok && err == nil {
		_ = cw.CloseWrite()
	} else {
		_ = downstream.Close()
		_ = upstream.Close()
	}
	<-done
	_ = downstream.Close()
	_ = upstream.Close()
	return received, sent
}

func clientDestination(authority, defaultPort string) (string, error) {
	target, err := destination(authority, defaultPort)
	if err != nil {
		return "", err
	}
	host, _, _ := net.SplitHostPort(target)
	if strings.Contains(host, ":") && strings.Contains(host, "%") {
		return "", errors.New("scoped IPv6 destinations are not supported")
	}
	return target, nil
}

func destination(authority, defaultPort string) (string, error) {
	host, port, err := net.SplitHostPort(authority)
	if err != nil && defaultPort != "" {
		if strings.Contains(authority, ":") && !(strings.HasPrefix(authority, "[") && strings.HasSuffix(authority, "]")) {
			return "", err
		}
		host, port = strings.Trim(authority, "[]"), defaultPort
		err = nil
	}
	if err != nil || host == "" {
		return "", errors.New("invalid authority")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", errors.New("invalid port")
	}
	return net.JoinHostPort(host, port), nil
}

// dialTarget connects to target by the routing rules, and records the route
// in info, which may be nil.
func (p *proxyHandler) dialTarget(ctx context.Context, cfg *Config, target string, info *requestInfo) (net.Conn, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return p.dialRoute(ctx, cfg, cfg.RouteIP(addr), target, info)
	}
	if route := cfg.RouteDomain(host); route != nil {
		return p.dialRoute(ctx, cfg, route, target, info)
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	var last error
	for _, addr := range addrs {
		route := cfg.RouteIP(addr)
		conn, err := p.dialRoute(ctx, cfg, route, net.JoinHostPort(addr.String(), port), info)
		if err == nil {
			return conn, nil
		}
		last = err
		// A selected proxy failure must never become an implicit direct fallback.
		if route != nil || ctx.Err() != nil {
			break
		}
	}
	if last == nil {
		last = errors.New("no addresses")
	}
	return nil, last
}

func (p *proxyHandler) dialRoute(ctx context.Context, cfg *Config, route *string, target string, info *requestInfo) (net.Conn, error) {
	info.setRoute(route)
	if route == nil {
		return (&net.Dialer{Timeout: 30 * time.Second}).DialContext(ctx, "tcp", target)
	}
	up := cfg.Upstreams[*route]
	if up == nil {
		return nil, errors.New("unknown upstream")
	}
	if p.dial != nil {
		return p.dial(ctx, *route, target)
	}
	return p.dialUpstream(ctx, cfg, *route, up, target)
}

func (p *proxyHandler) pool(cfg *Config, name string) *upstreamPool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.current.Load() != cfg {
		return &upstreamPool{}
	}
	if p.config != cfg {
		p.config, p.pools = cfg, make(map[string]*upstreamPool)
	}
	if p.pools[name] == nil {
		p.pools[name] = &upstreamPool{}
	}
	return p.pools[name]
}

func (p *proxyHandler) dialUpstream(ctx context.Context, cfg *Config, name string, up *Upstream, target string) (net.Conn, error) {
	pool := p.pool(cfg, name)
	pool.mu.Lock()
	if pool.conn != nil && pool.conn.CanTakeNewRequest() {
		cc := pool.conn
		pool.mu.Unlock()
		p.log.Debugf("reusing the HTTP/2 connection to upstream %q", name)
		return connectH2(ctx, cc, up.Auth, target)
	}
	address, err := destination(up.URL.Host, map[bool]string{true: "443", false: "80"}[up.URL.Scheme == "https"])
	if err != nil {
		pool.mu.Unlock()
		return nil, err
	}
	dialCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	dialer := &net.Dialer{}
	conn, err := dialer.DialContext(dialCtx, "tcp", address)
	if err != nil {
		pool.mu.Unlock()
		return nil, err
	}
	if up.URL.Scheme == "https" {
		tlsConn := tls.Client(conn, &tls.Config{RootCAs: up.Roots, ServerName: up.URL.Hostname(), NextProtos: []string{"h2", "http/1.1"}, MinVersion: tls.VersionTLS12})
		if err = tlsConn.HandshakeContext(dialCtx); err != nil {
			conn.Close()
			pool.mu.Unlock()
			return nil, err
		}
		conn = tlsConn
		if tlsConn.ConnectionState().NegotiatedProtocol == "h2" {
			cc, err := (&http2.Transport{IdleConnTimeout: 30 * time.Second}).NewClientConn(conn)
			if err != nil {
				conn.Close()
				pool.mu.Unlock()
				return nil, err
			}
			pool.conn = cc
			pool.mu.Unlock()
			p.log.Debugf("connected to upstream %q over HTTP/2", name)
			return connectH2(ctx, cc, up.Auth, target)
		}
	} else if up.H2C {
		cc, err := (&http2.Transport{AllowHTTP: true, IdleConnTimeout: 30 * time.Second}).NewClientConn(conn)
		if err != nil {
			conn.Close()
			pool.mu.Unlock()
			return nil, err
		}
		pool.conn = cc
		pool.mu.Unlock()
		p.log.Debugf("connected to upstream %q over HTTP/2 (h2c)", name)
		return connectH2(ctx, cc, up.Auth, target)
	}
	pool.mu.Unlock()
	return connectH1(ctx, conn, up.Auth, target)
}

func setUpstreamAuth(h http.Header, auth *Credential) {
	if auth != nil {
		h.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(auth.Username+":"+auth.Password)))
	}
}

func connectH1(ctx context.Context, conn net.Conn, auth *Credential, target string) (net.Conn, error) {
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: target}, Host: target, Header: make(http.Header)}
	setUpstreamAuth(req.Header, auth)
	if err := req.Write(conn); err != nil {
		conn.Close()
		return nil, err
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, req)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		conn.Close()
		return nil, fmt.Errorf("upstream CONNECT failed: %d", resp.StatusCode)
	}
	_ = conn.SetDeadline(time.Time{})
	return &bufferedConn{Conn: conn, reader: reader}, nil
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.reader.Read(b) }
func (c *bufferedConn) CloseWrite() error {
	if cw, ok := c.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return nil
}

func connectH2(ctx context.Context, cc *http2.ClientConn, auth *Credential, target string) (net.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	timer := time.AfterFunc(30*time.Second, cancel)
	reader, writer := io.Pipe()
	req := (&http.Request{Method: http.MethodConnect, URL: &url.URL{Host: target}, Host: target, Header: make(http.Header), Body: reader}).WithContext(ctx)
	setUpstreamAuth(req.Header, auth)
	resp, err := cc.RoundTrip(req)
	timer.Stop()
	if err != nil {
		cancel()
		reader.Close()
		writer.Close()
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		cancel()
		resp.Body.Close()
		writer.Close()
		return nil, fmt.Errorf("upstream CONNECT failed: %d", resp.StatusCode)
	}
	return &h2Tunnel{reader: resp.Body, writer: writer, cancel: cancel}, nil
}

type h2Tunnel struct {
	reader io.ReadCloser
	writer *io.PipeWriter
	cancel context.CancelFunc
}

func (c *h2Tunnel) Read(b []byte) (int, error)       { return c.reader.Read(b) }
func (c *h2Tunnel) Write(b []byte) (int, error)      { return c.writer.Write(b) }
func (c *h2Tunnel) Close() error                     { c.cancel(); _ = c.writer.Close(); return c.reader.Close() }
func (c *h2Tunnel) CloseWrite() error                { return c.writer.Close() }
func (c *h2Tunnel) LocalAddr() net.Addr              { return tunnelAddr("h2-local") }
func (c *h2Tunnel) RemoteAddr() net.Addr             { return tunnelAddr("h2-upstream") }
func (c *h2Tunnel) SetDeadline(time.Time) error      { return nil }
func (c *h2Tunnel) SetReadDeadline(time.Time) error  { return nil }
func (c *h2Tunnel) SetWriteDeadline(time.Time) error { return nil }

type tunnelAddr string

func (a tunnelAddr) Network() string { return "h2" }
func (a tunnelAddr) String() string  { return string(a) }
