package proxy

import (
	"bufio"
	"context"
	"crypto/subtle"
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

	"http-proxy/internal/authlimit"
	"http-proxy/internal/deadline"
	"http-proxy/internal/inflight"
	"http-proxy/internal/listen"
	"http-proxy/internal/logging"
	"http-proxy/internal/peerhttp"
)

// proxyHandler holds upstream HTTP/2 connections for the currently active snapshot.
type proxyHandler struct {
	current *atomic.Pointer[Config]
	dial    func(context.Context, string, string) (net.Conn, error)
	// netDial opens TCP connections to destinations and upstreams. It is
	// net.Dialer.DialContext unless a test replaces it.
	netDial func(ctx context.Context, network, address string) (net.Conn, error)
	// lookup resolves host names, and wait starts the timer that staggers
	// connection attempts. They are net.DefaultResolver and time.NewTimer
	// unless a test replaces them.
	lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	wait   func(d time.Duration) (fire <-chan time.Time, stop func())
	// afterFunc starts the timer that writes the open line of a plain HTTP
	// request. It is time.AfterFunc unless a test replaces it.
	afterFunc func(d time.Duration, f func()) (stop func())
	// now is the clock of the Via tokens. It is time.Now unless a test
	// replaces it.
	now func() time.Time
	// via outlives the configuration, so that a reload keeps the tokens.
	via viaTokens
	log *logging.Logger
	// authLimit limits the failed logins of clients. It may be nil.
	authLimit *authlimit.Limiter
	// active counts the requests that ServeHTTP has not finished.
	active inflight.Counter
	// reportedLost is set when a warning has said that requests are lost.
	reportedLost atomic.Bool
	mu           sync.Mutex
	config       *Config
	pools        map[string]*upstreamPool
}

// openDelay is how long the response of a plain HTTP request may run before
// the access log gets the open line of the request.
const openDelay = 5 * time.Second

// Handler is the HTTP handler of a proxy. The program that serves it calls
// WaitIdle once its connections are closed, so that the requests that were
// running write their access log lines before the log is closed.
type Handler interface {
	http.Handler
	// SetAuthLimiter limits the failed logins of clients by limiter. It is
	// called before the handler serves requests.
	SetAuthLimiter(limiter *authlimit.Limiter)
	// WaitIdle waits until every request that ServeHTTP started has
	// returned, or until deadline. If requests are still running then, it
	// logs one warning and returns anyway. A deadline that has passed, such
	// as one that waiting for the connections used up, still gets the
	// warning. The event says when the requests had to end, such as "at
	// shutdown", and completes the sentence "N requests were still running
	// <event>". It is called when the warning is written, so that it can
	// tell what has happened while WaitIdle waited. The warning says that the
	// access log lines of the requests are lost if the event is
	// inflight.AtShutdown, and that they are written when the requests end
	// otherwise. Requests are reported as lost at most once: a call for
	// inflight.AtShutdown returns at once after one that has reported them.
	//
	// A request counts from the moment it enters ServeHTTP. The HTTP/2
	// server does not wait for its stream handlers when a connection closes,
	// so a stream whose handler goroutine has started but has not yet entered
	// ServeHTTP is not counted, and its access log line can be lost without
	// a warning. Its context is already canceled then, so the request fails
	// at once and the client gets no response either.
	WaitIdle(event func() string, deadline time.Time)
}

// NewProxyHandler returns a handler that routes requests by the current
// configuration. It writes the access log and shutdown warnings to log, which
// may be nil.
func NewProxyHandler(current *atomic.Pointer[Config], log *logging.Logger) Handler {
	return &proxyHandler{current: current, log: log}
}

// NewReverseProxyHandler is like NewProxyHandler, but sends requests routed
// to an upstream through dial instead of connecting to the upstream.
func NewReverseProxyHandler(current *atomic.Pointer[Config], dial func(context.Context, string, string) (net.Conn, error), log *logging.Logger) Handler {
	return &proxyHandler{current: current, dial: dial, log: log}
}

func (p *proxyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.active.Begin()
	// The request counts as running until its lines are written.
	defer p.active.End()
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
	user, routes, err := proxyAuthorized(r, cfg.Auth)
	// A request without credentials is not a login, and many clients send one
	// before they log in.
	if cfg.Auth != nil && !errors.Is(err, ErrNoCredentials) {
		if wait, blocked := p.authLimit.Attempt(r.RemoteAddr, err != nil); blocked {
			listen.CloseAfterReply(w)
			authlimit.SetRetryAfter(w.Header(), wait)
			info.note(authlimit.ErrBlocked)
			info.reject(w, authlimit.Message, http.StatusTooManyRequests)
			return
		}
	}
	if err != nil {
		listen.CloseAfterReply(w)
		w.Header().Set("Proxy-Authenticate", `Basic realm="http-proxy", charset="UTF-8"`)
		info.note(err)
		info.reject(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	}
	listen.MarkAccepted(r.Context())
	info.user = user
	cfg = cfg.withRoutes(routes)
	if r.Method == http.MethodConnect {
		p.serveConnect(w, r, cfg, info)
		return
	}
	p.serveHTTP(w, r, cfg, info)
}

// finish writes the access log line of a request. The line follows the open
// line if there was one, even if the access log has been disabled since.
// Holding the lock while the lines are written keeps the open line of a request
// from being written after its closing line.
func (p *proxyHandler) finish(info *requestInfo) {
	info.mu.Lock()
	defer info.mu.Unlock()
	info.finished = true
	if info.stopOpen != nil {
		info.stopOpen()
	}
	record := info.recordLocked()
	if info.opened {
		p.log.AccessAfterOpen(record)
	} else {
		p.log.Access(record)
	}
}

// announce writes the open line of a request that is still running, if the
// access log is enabled and the request has not finished. At most one open
// line is written for a request.
func (p *proxyHandler) announce(info *requestInfo) {
	info.mu.Lock()
	defer info.mu.Unlock()
	if info.finished || info.opened {
		return
	}
	info.opened = p.log.AccessOpen(info.openRecordLocked())
}

// announceLater writes the open line of a request if it is still running after
// openDelay.
func (p *proxyHandler) announceLater(info *requestInfo) {
	after := p.afterFunc
	if after == nil {
		after = func(d time.Duration, f func()) (stop func()) {
			t := time.AfterFunc(d, f)
			return func() { t.Stop() }
		}
	}
	stop := after(openDelay, func() { p.announce(info) })
	info.mu.Lock()
	defer info.mu.Unlock()
	info.stopOpen = stop
}

// SetAuthLimiter implements Handler.
func (p *proxyHandler) SetAuthLimiter(limiter *authlimit.Limiter) {
	p.authLimit = limiter
}

// WaitIdle implements Handler.
func (p *proxyHandler) WaitIdle(event func() string, deadline time.Time) {
	if event() == inflight.AtShutdown && p.reportedLost.Load() {
		return
	}
	n := p.active.Wait(deadline)
	if n == 0 {
		return
	}
	what := event()
	// At shutdown the log is closed once the program has waited, so the lines
	// are lost. When only a connection ended, the program keeps running and the
	// requests write their lines when they end.
	subject, fate := "its access log line", "is written when it ends"
	verb := "request was"
	if n != 1 {
		subject, verb = "their access log lines", "requests were"
		fate = "are written when they end"
	}
	if what == inflight.AtShutdown {
		p.reportedLost.Store(true)
		fate = "is lost"
		if n != 1 {
			fate = "are lost"
		}
	}
	p.log.Warnf("%d %s still running %s; %s %s", n, verb, what, subject, fate)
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

	mu    sync.Mutex
	route string
	err   error
	// opened is set when the open line was written, and finished when the
	// request is over. stopOpen cancels the timer of the open line.
	opened, finished bool
	stopOpen         func()
}

func newRequestInfo(r *http.Request) *requestInfo {
	return &requestInfo{start: time.Now(), client: r.RemoteAddr, line: logging.RequestLine(r)}
}

// reject answers with an error status and counts the body that was written.
func (i *requestInfo) reject(w http.ResponseWriter, message string, status int) {
	i.status = status
	i.note(errors.New(message))
	i.sent += listen.WriteError(w, message, status)
}

// rejectDial answers a request whose destination could not be reached: with
// 403 if a routing rule blocks the destination, and 502 for any other reason.
func (i *requestInfo) rejectDial(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrBlocked) {
		i.reject(w, ErrBlocked.Error(), http.StatusForbidden)
		return
	}
	i.reject(w, "proxy connection failed", http.StatusBadGateway)
}

// setRoute records where the request was sent: "(direct)", "(blocked)", or an
// upstream name.
func (i *requestInfo) setRoute(route Route) {
	if i == nil {
		return
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	i.route = route.String()
}

// note records why the request failed in the access log, keeping the first
// error if one was already recorded.
func (i *requestInfo) note(err error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.err == nil {
		i.err = err
	}
}

// openRecordLocked returns the part of the access record that is known while
// the request runs, which another goroutine may be updating. The caller holds
// i.mu.
func (i *requestInfo) openRecordLocked() logging.AccessRecord {
	return logging.AccessRecord{Client: i.client, User: i.user, Request: i.line, Status: i.status, Route: i.route}
}

// recordLocked returns the access record. The caller holds i.mu.
func (i *requestInfo) recordLocked() logging.AccessRecord {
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

// failureRecorder remembers the error of a read, other than the end of the
// body.
type failureRecorder struct {
	io.ReadCloser
	failure *atomic.Pointer[error]
}

func (r *failureRecorder) Read(b []byte) (int, error) {
	n, err := r.ReadCloser.Read(b)
	if err != nil && err != io.EOF {
		r.failure.Store(&err)
	}
	return n, err
}

// roundTripError is the error of a failed round trip for the log. dial and
// body are the errors of the connection to the destination and of reading the
// request body, if there were any, and conn is the connection to the
// destination, if it was made. The dial error is not about the destination's
// reply and has its own wording, so it is logged as it is, as is the error of
// the client's body. Any other error happened writing the request or reading
// the reply.
func roundTripError(err error, dial, body *error, conn *peerhttp.ReplyWatch) error {
	// The error of the dial has its own words and has been through
	// peerhttp.ConnError. An error of the request body is the client's, and its
	// parse errors quote what the client sent.
	if dial != nil && peerhttp.Caused(err, *dial) {
		return peerhttp.ConnError(err)
	}
	if body != nil && peerhttp.Caused(err, *body) {
		return peerhttp.RequestError(err)
	}
	return peerhttp.TransportError(err, conn)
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

// proxyAuthorized reports the authenticated user and the route set of their
// credential, or why authentication failed. Both are empty if no authentication
// is required, and the route set is empty if the credential names none.
func proxyAuthorized(r *http.Request, auth *AuthConfig) (user, routes string, err error) {
	if auth == nil {
		return "", "", nil
	}
	username, password, err := ParseBasic(r.Header.Get("Proxy-Authorization"))
	if err != nil {
		return "", "", err
	}
	valid := 0
	for _, cred := range auth.Credentials {
		match := subtle.ConstantTimeCompare([]byte(username), []byte(cred.Username)) & subtle.ConstantTimeCompare([]byte(password), []byte(cred.Password))
		if match == 1 && cred.Routes != nil {
			routes = *cred.Routes
		}
		valid |= match
	}
	if valid != 1 {
		return "", "", AuthFailed(username)
	}
	return username, routes, nil
}

// ParseBasic parses the value of a Proxy-Authorization or Authorization header
// that carries Basic credentials. The error is ErrNoCredentials if the header
// is missing or uses another scheme, and ErrInvalidCredentials if it is
// malformed. The programs use it for every listener, so that they report the
// same failure alike.
func ParseBasic(header string) (username, password string, err error) {
	scheme, encoded, found := strings.Cut(header, " ")
	if !found || !strings.EqualFold(scheme, "Basic") {
		return "", "", ErrNoCredentials
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return "", "", ErrInvalidCredentials
	}
	username, password, ok := strings.Cut(string(decoded), ":")
	if !ok {
		return "", "", ErrInvalidCredentials
	}
	return username, password, nil
}

// The errors of a failed authentication. They are logging events, so that the
// access log aggregates the failures that peers can repeat.
var (
	// ErrNoCredentials is the error of a request that has no credentials.
	ErrNoCredentials = logging.NewEvent(logging.KindNoCredentials, "", "no credentials")
	// ErrInvalidCredentials is the error of a request whose credentials are
	// malformed.
	ErrInvalidCredentials = logging.NewEvent(logging.KindInvalidCredentials, "", "invalid credentials")
)

// AuthFailed returns the error of a login by username that does not match a
// credential. The access log never has a name that is not a possible username,
// which a peer could use to fill the log.
func AuthFailed(username string) error {
	if !ValidUsername(username) {
		return logging.NewEvent(logging.KindInvalidUsername, "", "authentication failed: invalid username")
	}
	// The name is a piece of the decoded credentials, which hold the password
	// too, so keep a copy of the name only.
	username = strings.Clone(username)
	return logging.NewEvent(logging.KindAuthFailed, username, fmt.Sprintf("authentication failed as %q", username))
}

func (p *proxyHandler) serveHTTP(w http.ResponseWriter, r *http.Request, cfg *Config, info *requestInfo) {
	if r.URL == nil || listen.IsHTTP2HTTPS(r.Context()) {
		info.reject(w, "expected an absolute HTTP URL", http.StatusBadRequest)
		return
	}
	out := r.Clone(r.Context())
	if out.URL.Scheme == "" && out.URL.Host == "" && strings.HasPrefix(out.URL.Path, "/") {
		// Path-form requests (including HTTP/2 over h2c, where Go does not expose :scheme) use HTTP.
		out.URL.Scheme = "http"
		out.URL.Host = r.Host
	}
	if out.URL.Scheme != "http" || out.URL.Host == "" {
		info.reject(w, "expected an absolute HTTP URL", http.StatusBadRequest)
		return
	}
	target, err := clientDestination(out.URL.Host, "80")
	if err != nil {
		info.note(err)
		info.reject(w, "invalid destination", http.StatusBadRequest)
		return
	}
	var viaToken string
	if !cfg.DisableLoopDetection {
		current, previous := p.viaTokens()
		if viaContains(r.Header, current, previous) {
			info.reject(w, "request loop detected", http.StatusLoopDetected)
			return
		}
		viaToken = current
	}
	// How an error of the round trip arose decides what the log says about it,
	// see peerhttp.TransportError.
	var (
		dialFailure, bodyFailure atomic.Pointer[error]
		conn                     atomic.Pointer[peerhttp.ReplyWatch]
	)
	transport := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		// The destination is a peer like any other, see peerhttp.MaxHeaderBytes.
		MaxResponseHeaderBytes: peerhttp.MaxHeaderBytes,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			c, err := p.dialTarget(ctx, cfg, target, info)
			if err != nil {
				dialFailure.Store(&err)
				return nil, err
			}
			watch := &peerhttp.ReplyWatch{Conn: c}
			conn.Store(watch)
			return watch, nil
		},
	}
	defer transport.CloseIdleConnections()
	out.RequestURI = ""
	out.Header = r.Header.Clone()
	stripHopHeaders(out.Header)
	out.Header.Del("Proxy-Authorization")
	out.Header.Del("Proxy-Authenticate")
	// This follows stripHopHeaders, so that a client cannot have the entry
	// removed by naming Via in its Connection header.
	if viaToken != "" {
		out.Header.Add("Via", viaEntry(r, viaToken))
	}
	out.Close = false
	if out.Body != nil && out.Body != http.NoBody {
		out.Body = &failureRecorder{ReadCloser: countingReader{out.Body, &info.body}, failure: &bodyFailure}
	}
	resp, err := transport.RoundTrip(out)
	if err != nil {
		err = roundTripError(err, dialFailure.Load(), bodyFailure.Load(), conn.Load())
		info.note(err)
		info.rejectDial(w, err)
		return
	}
	defer resp.Body.Close()
	stripHopHeaders(resp.Header)
	for key, values := range resp.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	info.status = resp.StatusCode
	w.WriteHeader(resp.StatusCode)
	// The status is sent, as the open line says, and a response that has no
	// body yet is not held back. This is deliberate even though, without a
	// Content-Length from the destination, an empty body is then sent chunked
	// (or until the connection closes, to HTTP/1.0 clients) instead of with
	// "Content-Length: 0". The body is flushed on every write anyway.
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	p.announceLater(info)
	body := &trackingReader{Reader: resp.Body}
	sent, err := io.Copy(&flushingWriter{w: w}, body)
	info.sent = sent
	if body.err != nil && body.err != io.EOF {
		info.note(fmt.Errorf("read upstream response: %w", peerhttp.ReplyError(body.err, conn.Load())))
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

// isHostPort reports whether the target of a CONNECT is only a host and a
// port, as the proxy takes the destination from. Go parses "CONNECT
// user:pass@host:443/path?query" without complaint and keeps just the host and
// port in r.Host, and an HTTP/2 :authority is not parsed at all. The target is
// checked as it was sent, because Go unescapes r.Host. A path, as in "CONNECT
// /x HTTP/1.1", leaves the URL without a host.
func isHostPort(r *http.Request) bool {
	u := r.URL
	return u != nil && u.Host != "" && u.User == nil && u.Path == "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.Opaque == "" &&
		!strings.ContainsAny(r.RequestURI, "@/?#") && !strings.ContainsAny(r.Host, "@/?#")
}

func (p *proxyHandler) serveConnect(w http.ResponseWriter, r *http.Request, cfg *Config, info *requestInfo) {
	if !isHostPort(r) {
		info.note(errors.New("invalid destination: CONNECT requires host:port"))
		info.reject(w, "invalid destination", http.StatusBadRequest)
		return
	}
	target, err := clientDestination(r.Host, "")
	if err != nil {
		info.note(err)
		info.reject(w, "invalid destination", http.StatusBadRequest)
		return
	}
	upstream, err := p.dialTarget(r.Context(), cfg, target, info)
	if err != nil {
		info.note(err)
		info.rejectDial(w, err)
		return
	}
	defer upstream.Close()
	if r.ProtoMajor == 1 {
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			info.note(errors.New("the connection cannot be hijacked"))
			info.reject(w, "tunnel unavailable", http.StatusInternalServerError)
			return
		}
		client, buffered, err := hijacker.Hijack()
		if err != nil {
			info.note(fmt.Errorf("hijack connection: %w", err))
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
		p.announce(info)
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
	p.announce(info)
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

// clientDestination parses the destination that a client asked for, before
// anything is looked up for it. The error says what is wrong with it and
// starts with "invalid destination".
func clientDestination(authority, defaultPort string) (string, error) {
	target, err := destination(authority, defaultPort)
	if err != nil {
		return "", fmt.Errorf("invalid destination: %w", err)
	}
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return "", errors.New("invalid destination: invalid authority")
	}
	if strings.Contains(host, ":") && strings.Contains(host, "%") {
		return "", errors.New("invalid destination: scoped IPv6 destinations are not supported")
	}
	if _, err := netip.ParseAddr(host); err != nil {
		if err := validHostName(host); err != nil {
			return "", fmt.Errorf("invalid destination: %w", err)
		}
	}
	return target, nil
}

// Limits of a host name, from RFC 1035.
const (
	maxHostNameLength  = 253
	maxHostLabelLength = 63
)

// validHostName checks the host name that a client asked for, which is not an IP
// address. It allows what names in DNS can contain, with "_" for the names that
// services use. It does not convert a Unicode name: the client must send its
// punycode form.
func validHostName(host string) error {
	for i := 0; i < len(host); i++ {
		if host[i] >= 0x80 {
			return errors.New("host name must be ASCII; use its punycode form (xn--...)")
		}
	}
	// A name may end in a dot, which is not counted.
	name := strings.TrimSuffix(host, ".")
	if len(name) > maxHostNameLength {
		return fmt.Errorf("host name is longer than %d bytes", maxHostNameLength)
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" {
			return errors.New("host name has an empty label")
		}
		if len(label) > maxHostLabelLength {
			return fmt.Errorf("host name has a label longer than %d bytes", maxHostLabelLength)
		}
	}
	for i := 0; i < len(name); i++ {
		if c := name[i]; !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return errors.New(`host name contains a character other than letters, digits, "-", "_", or "."`)
		}
	}
	return nil
}

func destination(authority, defaultPort string) (string, error) {
	var host, port string
	if rest, ok := strings.CutPrefix(authority, "["); ok {
		// Brackets hold an IPv6 address, which may have a zone, and nothing
		// else. Whether a zone is supported is for the caller to say.
		end := strings.IndexByte(rest, ']')
		if end < 0 {
			return "", errors.New("invalid authority")
		}
		host = rest[:end]
		if addr, err := netip.ParseAddr(host); err != nil || !addr.Is6() || strings.Contains(host, "[") {
			return "", errors.New("invalid authority")
		}
		switch after := rest[end+1:]; {
		case after == "" && defaultPort != "":
			port = defaultPort
		case strings.HasPrefix(after, ":") && !strings.ContainsAny(after[1:], "[]:"):
			port = after[1:]
		default:
			return "", errors.New("invalid authority")
		}
	} else {
		if strings.ContainsAny(authority, "[]") || strings.Count(authority, ":") > 1 {
			return "", errors.New("invalid authority")
		}
		var hasPort bool
		host, port, hasPort = strings.Cut(authority, ":")
		if !hasPort {
			if defaultPort == "" {
				return "", errors.New("invalid authority")
			}
			port = defaultPort
		}
	}
	if host == "" {
		return "", errors.New("invalid authority")
	}
	if !validPort(port) {
		return "", errors.New("invalid port")
	}
	return net.JoinHostPort(host, port), nil
}

// validPort reports whether port is a port number as it is usually written: 1
// to 65535, in digits, without a sign or leading zeros.
func validPort(port string) bool {
	if port == "" || port[0] == '0' || len(port) > 5 {
		return false
	}
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(port)
	return err == nil && n <= 65535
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
	if route := cfg.RouteDomain(host); !route.IsDirect() {
		return p.dialRoute(ctx, cfg, route, target, info)
	}
	return p.dialHost(ctx, cfg, host, port, info)
}

// dialTCP opens a TCP connection to address within limit.
func (p *proxyHandler) dialTCP(ctx context.Context, cfg *Config, address string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, cfg.connectTimeout())
	defer cancel()
	return p.rawDial(ctx, cfg, address)
}

// rawDial opens a TCP connection to address, which only ctx limits, with the
// advanced.tcp settings of cfg.
func (p *proxyHandler) rawDial(ctx context.Context, cfg *Config, address string) (net.Conn, error) {
	if p.netDial != nil {
		return p.netDial(ctx, "tcp", address)
	}
	return cfg.TCP.Dialer().DialContext(ctx, "tcp", address)
}

// dialRoute connects to target by route, which is not looked up again. A
// blocked route fails with ErrBlocked before anything is dialed.
func (p *proxyHandler) dialRoute(ctx context.Context, cfg *Config, route Route, target string, info *requestInfo) (net.Conn, error) {
	info.setRoute(route)
	if route.IsBlocked() {
		return nil, ErrBlocked
	}
	name, ok := route.Upstream()
	if !ok {
		return p.dialTCP(ctx, cfg, target)
	}
	up := cfg.Upstreams[name]
	if up == nil {
		return nil, errors.New("unknown upstream")
	}
	if p.dial != nil {
		return p.dial(ctx, name, target)
	}
	return p.dialUpstream(ctx, cfg, name, up, target)
}

func setUpstreamAuth(h http.Header, auth *Credential) {
	if auth != nil {
		h.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(auth.Username+":"+auth.Password)))
	}
}

// connectH1 asks the upstream proxy on conn to open a tunnel to target. The
// reply must arrive by end.
func connectH1(ctx context.Context, conn net.Conn, auth *Credential, target string, end time.Time) (net.Conn, error) {
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(end)
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: target}, Host: target, Header: make(http.Header)}
	setUpstreamAuth(req.Header, auth)
	if err := req.Write(conn); err != nil {
		conn.Close()
		return nil, err
	}
	resp, reader, err := peerhttp.ReadConnectResponse(conn, req)
	if err != nil {
		conn.Close()
		if errors.Is(err, peerhttp.ErrHeadersTooLarge) || errors.Is(err, peerhttp.ErrMalformedResponse) {
			return nil, fmt.Errorf("upstream CONNECT failed: %w", err)
		}
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		conn.Close()
		return nil, fmt.Errorf("upstream CONNECT failed: %s", peerhttp.Status(resp.StatusCode))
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

// connectH2Hook, if set, is called when the reply to the CONNECT has arrived,
// before the timer is checked. Tests use it to make the timer fire at that
// moment.
var connectH2Hook atomic.Pointer[func()]

// connectH2 opens a tunnel to target on the HTTP/2 connection to an upstream
// proxy. The reply must arrive by end, which does not limit the tunnel.
func connectH2(ctx context.Context, cc *http2.ClientConn, auth *Credential, target string, end time.Time) (net.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	timer, err := deadline.Start(end, cancel)
	if err != nil {
		cancel()
		return nil, err
	}
	reader, writer := io.Pipe()
	req := (&http.Request{Method: http.MethodConnect, URL: &url.URL{Host: target}, Host: target, Header: make(http.Header), Body: reader}).WithContext(ctx)
	setUpstreamAuth(req.Header, auth)
	resp, err := cc.RoundTrip(req)
	// The error of an HTTP/2 connection can quote what the upstream sent.
	err = peerhttp.ConnError(err)
	if hook := connectH2Hook.Load(); hook != nil {
		(*hook)()
	}
	// A timer that fired as the reply arrived has canceled the context of the
	// tunnel, which must not be returned as if it worked.
	if timedOut := timer.Stop(); timedOut {
		cancel()
		reader.Close()
		writer.Close()
		if resp != nil {
			resp.Body.Close()
		}
		if err == nil || errors.Is(err, context.Canceled) {
			err = context.DeadlineExceeded
		}
		return nil, err
	}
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
		return nil, fmt.Errorf("upstream CONNECT failed: %s", peerhttp.Status(resp.StatusCode))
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
