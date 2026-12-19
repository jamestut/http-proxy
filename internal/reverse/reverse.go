package reverse

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"

	"http-proxy/internal/advanced"
	"http-proxy/internal/authlimit"
	"http-proxy/internal/deadline"
	"http-proxy/internal/inflight"
	"http-proxy/internal/listen"
	"http-proxy/internal/logging"
	"http-proxy/internal/peerhttp"
	"http-proxy/internal/proxy"
)

const stopPath = "/_reverse/terminate"

// limitHeader is set on the 503 reply of an agent that refuses a tunnel
// because it has max_tunnels open already, so the reverse proxy can say so.
const (
	limitHeader     = "X-Reverse-Limit"
	limitMaxTunnels = "max_tunnels"
)

// Server manages authenticated reverse connections.
type Server struct {
	auth    func(string, string) (string, bool)
	timeout time.Duration
	replace sync.Mutex
	pending sync.WaitGroup
	// handlers counts the requests of agents that serveHTTP has not finished,
	// see WaitIdle.
	handlers inflight.Counter
	mu       sync.Mutex
	sessions map[string]*session
	closed   bool
	// agentLink tunes the link of each agent that registers afterwards, and
	// limits the tunnels that Dial opens.
	agentLink advanced.AgentLinkConfig
	// connectTimeout is how long Dial may take to open a tunnel.
	connectTimeout time.Duration
	log            *logging.Logger
	// authLimit limits the failed logins of agents. It may be nil.
	authLimit *authlimit.Limiter
}
type session struct {
	cc     *http2.ClientConn
	conn   *linkConn
	done   chan struct{}
	remote string
	// tunnels is how many tunnels are open on the connection. Server.mu
	// guards it.
	tunnels int
	// user and pass are what the agent authenticated with, kept to check them
	// again after the configuration changes. They are never logged.
	user, pass string
}

// NewServer returns a server that logs to log, which may be nil.
func NewServer(auth func(string, string) (string, bool), shutdownTimeout time.Duration, log *logging.Logger) *Server {
	if shutdownTimeout <= 0 {
		shutdownTimeout = advanced.DefaultShutdownTimeout
	}
	return &Server{auth: auth, timeout: shutdownTimeout, sessions: make(map[string]*session), log: log}
}

// SetAuthLimiter limits the failed logins of agents by limiter. It is called
// before the server serves requests.
func (s *Server) SetAuthLimiter(limiter *authlimit.Limiter) {
	s.authLimit = limiter
}

// SetShutdownTimeout configures the time allowed for subsequent terminations.
func (s *Server) SetShutdownTimeout(timeout time.Duration) {
	if timeout <= 0 {
		timeout = advanced.DefaultShutdownTimeout
	}
	s.mu.Lock()
	s.timeout = timeout
	s.mu.Unlock()
}

// SetAgentLink configures the link of the agents that register afterwards:
// the receive windows, and the health checks. The limit on open tunnels
// applies to later calls of Dial, also on connections that exist.
func (s *Server) SetAgentLink(link advanced.AgentLinkConfig) {
	s.mu.Lock()
	s.agentLink = link.WithDefaults()
	s.mu.Unlock()
}

// SetConnectTimeout sets how long Dial has to open a tunnel through an agent.
// It applies to later calls of Dial.
func (s *Server) SetConnectTimeout(timeout time.Duration) {
	s.mu.Lock()
	s.connectTimeout = timeout
	s.mu.Unlock()
}

func (s *Server) Handler() http.Handler { return http.HandlerFunc(s.serveHTTP) }

const agentRoute = "(agent)"

// rejectAccess writes an error reply and records it in the access log.
func rejectAccess(log *logging.Logger, w http.ResponseWriter, r *http.Request, route, message string, status int, closeConn bool, err error) {
	if closeConn {
		listen.CloseAfterReply(w)
	}
	sent := listen.WriteError(w, message, status)
	if err == nil {
		err = errors.New(message)
	}
	log.Access(logging.AccessRecord{
		Client:  r.RemoteAddr,
		Request: logging.RequestLine(r),
		Status:  status,
		Sent:    sent,
		Route:   route,
		Err:     err,
	})
}

// rejectBlocked refuses the login of an agent whose address failed too often.
func (s *Server) rejectBlocked(w http.ResponseWriter, r *http.Request, wait time.Duration) {
	authlimit.SetRetryAfter(w.Header(), wait)
	rejectAccess(s.log, w, r, agentRoute, authlimit.Message, http.StatusTooManyRequests, true, authlimit.ErrBlocked)
}

// WaitIdle waits until every request of an agent that the handler has served
// has returned, or until deadline, which a program that stops calls once its
// listener for agents has closed its connections. An agent's connection is a
// hijacked HTTP/1.1 connection, which http.Server no longer tracks, so shutting
// the server down does not wait for its handler. That handler logs that the
// connection ended, so that line would be lost if the log were closed first. If
// requests are still running at the deadline, it logs one warning and returns.
// event completes the sentence "N requests of agents were still running
// <event>", see proxy.Handler.
func (s *Server) WaitIdle(event func() string, deadline time.Time) {
	if n := s.handlers.Wait(deadline); n == 1 {
		s.log.Warnf("1 request of an agent was still running %s; its log line is lost", event())
	} else if n > 1 {
		s.log.Warnf("%d requests of agents were still running %s; their log lines are lost", n, event())
	}
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	s.handlers.Begin()
	defer s.handlers.End()
	if !canUpgrade(r) {
		if r.ProtoMajor == 1 {
			// HTTP/2 has no such header.
			w.Header().Set("Upgrade", linkProtocol)
		}
		const message = "agent upgrade required"
		rejectAccess(s.log, w, r, agentRoute, message, http.StatusUpgradeRequired, true, logging.NewEvent(logging.KindUpgradeRequired, "", message))
		return
	}
	user, pass, err := proxy.ParseBasic(r.Header.Get("Authorization"))
	if err == nil && s.auth == nil {
		err = proxy.ErrNoCredentials
	}
	if err != nil {
		if !errors.Is(err, proxy.ErrNoCredentials) {
			if wait, blocked := s.authLimit.Attempt(r.RemoteAddr, true); blocked {
				s.rejectBlocked(w, r, wait)
				return
			}
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="reverse"`)
		rejectAccess(s.log, w, r, agentRoute, "unauthorized", http.StatusUnauthorized, true, err)
		return
	}
	s.replace.Lock()
	name, ok := s.auth(user, pass)
	failed := !ok || name == ""
	if wait, blocked := s.authLimit.Attempt(r.RemoteAddr, failed); blocked {
		s.replace.Unlock()
		s.rejectBlocked(w, r, wait)
		return
	}
	if failed {
		s.replace.Unlock()
		w.Header().Set("WWW-Authenticate", `Basic realm="reverse"`)
		rejectAccess(s.log, w, r, agentRoute, "unauthorized", http.StatusUnauthorized, true, proxy.AuthFailed(user))
		return
	}
	listen.MarkAccepted(r.Context())
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		s.replace.Unlock()
		rejectAccess(s.log, w, r, agentRoute, "server closed", http.StatusServiceUnavailable, true, nil)
		return
	}
	link := s.agentLink.WithDefaults()
	s.mu.Unlock()
	s.replace.Unlock()
	conn, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		rejectAccess(s.log, w, r, agentRoute, "connection upgrade unavailable", http.StatusInternalServerError, true, err)
		return
	}
	// From here on, a failure has no reply, and is only in the access log.
	fail := func(err error) {
		s.log.Access(logging.AccessRecord{
			Client:  r.RemoteAddr,
			Request: logging.RequestLine(r),
			Status:  http.StatusSwitchingProtocols,
			Route:   agentRoute,
			Err:     err,
		})
	}
	c := newLinkConn(conn)
	cc, err := openLink(c, rw, link)
	if err != nil {
		c.Close()
		fail(fmt.Errorf("agent link: %w", peerhttp.ConnError(err)))
		return
	}
	s.replace.Lock()
	currentName, valid := s.auth(user, pass)
	s.mu.Lock()
	if closed := s.closed; closed || !valid || currentName != name {
		s.mu.Unlock()
		s.replace.Unlock()
		cc.Close()
		c.Close()
		if closed {
			fail(errors.New("server closed"))
		} else {
			fail(errors.New("the credentials changed while the agent connected"))
		}
		return
	}
	sess := &session{cc: cc, conn: c, done: make(chan struct{}), remote: r.RemoteAddr, user: user, pass: pass}
	old := s.sessions[name]
	s.sessions[name] = sess
	s.mu.Unlock()
	if old != nil {
		s.log.Infof("agent %q connected from %s, replacing its connection from %s", name, sess.remote, old.remote)
		s.stopAsync(old)
	} else {
		s.log.Infof("agent %q connected from %s", name, sess.remote)
	}
	s.replace.Unlock()
	<-c.done
	cc.Close()
	c.Close()
	s.mu.Lock()
	if s.sessions[name] == sess {
		delete(s.sessions, name)
	}
	closed := s.closed
	s.mu.Unlock()
	if !closed {
		s.log.Infof("agent %q from %s disconnected", name, sess.remote)
	}
	close(sess.done)
}

// openLink accepts the registration of an agent on the hijacked connection c,
// and returns the client of the link. rw holds what the server read from the
// connection already.
func openLink(c *linkConn, rw *bufio.ReadWriter, link advanced.AgentLinkConfig) (*http2.ClientConn, error) {
	if err := c.unread(rw.Reader); err != nil {
		return nil, err
	}
	tr, err := linkTransport(&http.HTTP2Config{
		MaxReceiveBufferPerStream:     link.StreamWindow(),
		MaxReceiveBufferPerConnection: clientConnWindow(link.ConnWindow()),
		SendPingTimeout:               link.PingIdle,
		PingTimeout:                   link.PingTimeout,
	})
	if err != nil {
		return nil, err
	}
	if err := c.SetWriteDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return nil, err
	}
	if _, err := rw.WriteString(acceptUpgrade); err != nil {
		return nil, err
	}
	if err := rw.Flush(); err != nil {
		return nil, err
	}
	cc, err := tr.NewClientConn(c)
	if err != nil {
		return nil, err
	}
	if err := c.SetWriteDeadline(time.Time{}); err != nil {
		cc.Close()
		return nil, err
	}
	return cc, nil
}

func (s *Server) stop(sess *session) {
	s.mu.Lock()
	timeout := s.timeout
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	// The link keeps one stream for this request, but the streams of tunnels
	// that have just ended may not be gone yet, so try again while the
	// connection is usable.
	for {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://reverse"+stopPath, nil)
		resp, err := sess.cc.RoundTrip(req)
		if err == nil {
			resp.Body.Close()
			break
		}
		if st := sess.cc.State(); ctx.Err() != nil || st.Closed || st.Closing {
			break
		}
		select {
		case <-sess.done:
		case <-ctx.Done():
		case <-time.After(20 * time.Millisecond):
			continue
		}
		break
	}
	select {
	case <-sess.done:
	case <-ctx.Done():
	}
	sess.cc.Close()
	sess.conn.Close()
}

// stopAsync must be called while holding replace, so Close can safely wait.
func (s *Server) stopAsync(sess *session) {
	s.pending.Add(1)
	go func() { defer s.pending.Done(); s.stop(sess) }()
}
func (s *Server) Remove(name string) {
	s.replace.Lock()
	defer s.replace.Unlock()
	s.mu.Lock()
	sess := s.sessions[name]
	if sess != nil {
		delete(s.sessions, name)
	}
	s.mu.Unlock()
	if sess != nil {
		s.log.Infof("agent %q is no longer configured; asking it to exit", name)
		s.stopAsync(sess)
	}
}

// Revalidate authenticates every connected agent again with the credentials
// it logged in with, and drops the connection of each one that no longer
// matches the agent it registered as. It does not ask them to exit, so they
// reconnect and authenticate again. The reason is logged.
//
// Call it after the authentication function starts to use new credentials.
// An agent that authenticated with the new credentials is kept, because
// registration checks the credentials under the same lock.
func (s *Server) Revalidate(reason string) {
	if s.auth == nil {
		return
	}
	s.replace.Lock()
	var stale map[string]*session
	s.mu.Lock()
	for name, sess := range s.sessions {
		if current, ok := s.auth(sess.user, sess.pass); !ok || current != name {
			if stale == nil {
				stale = make(map[string]*session)
			}
			stale[name] = sess
			delete(s.sessions, name)
		}
	}
	s.mu.Unlock()
	s.replace.Unlock()
	for name, sess := range stale {
		s.log.Infof("disconnecting agent %q from %s: %s", name, sess.remote, reason)
		sess.cc.Close()
		sess.conn.Close()
	}
}
func (s *Server) Close() {
	s.replace.Lock()
	defer s.replace.Unlock()
	s.mu.Lock()
	s.closed = true
	sessions := s.sessions
	s.sessions = make(map[string]*session)
	s.mu.Unlock()
	var wg sync.WaitGroup
	for _, sess := range sessions {
		wg.Add(1)
		go func(sess *session) { defer wg.Done(); s.stop(sess) }(sess)
	}
	wg.Wait()
	s.pending.Wait()
}

// dialHook, if set, is called when Dial has the reply of the agent, before it
// checks its timer. Tests use it to make the timer fire at that moment.
var dialHook atomic.Pointer[func()]

// registerHook is dialHook for the registration of an agent.
var registerHook atomic.Pointer[func()]

// Dial opens a CONNECT stream to target through the named agent. An agent
// may have no more tunnels open than advanced.agent_link.max_tunnels allows,
// and the tunnel's slot is free again when the returned connection is closed.
func (s *Server) Dial(ctx context.Context, name, target string) (net.Conn, error) {
	s.mu.Lock()
	sess := s.sessions[name]
	limit := s.connectTimeout
	maxTunnels := s.agentLink.WithDefaults().MaxTunnels
	if sess != nil && sess.tunnels >= maxTunnels {
		open := sess.tunnels
		s.mu.Unlock()
		return nil, fmt.Errorf("reverse agent %q already has %d open tunnels, the limit of advanced.agent_link.max_tunnels", name, open)
	}
	if sess != nil {
		sess.tunnels++
	}
	s.mu.Unlock()
	if sess == nil {
		return nil, fmt.Errorf("reverse agent %q is not connected", name)
	}
	var released sync.Once
	release := func() {
		released.Do(func() {
			s.mu.Lock()
			sess.tunnels--
			s.mu.Unlock()
		})
	}
	if limit <= 0 {
		limit = advanced.DefaultConnectTimeout
	}
	ctx, cancel := context.WithCancel(ctx)
	// The connection ends by its own limit, or by the time that the request
	// has left if a dial before this one used some of it. A time that has
	// passed fails at once, before anything is sent.
	timer, err := deadline.Start(deadline.Of(ctx, limit), cancel)
	if err != nil {
		cancel()
		release()
		return nil, err
	}
	pr, pw := io.Pipe()
	// The transport closes the request body when the stream has ended, which
	// frees the slot even if the caller never closes the connection.
	req, err := http.NewRequestWithContext(ctx, http.MethodConnect, "http://"+target, &tunnelBody{PipeReader: pr, release: release})
	if err != nil {
		timer.Stop()
		cancel()
		pr.Close()
		pw.Close()
		release()
		return nil, err
	}
	req.Host = target
	resp, err := sess.cc.RoundTrip(req)
	// The error of an HTTP/2 connection can quote what the agent sent.
	err = peerhttp.ConnError(err)
	if hook := dialHook.Load(); hook != nil {
		(*hook)()
	}
	// A timer that fired as the reply arrived has canceled the context of
	// the tunnel, which must not be returned as if it worked.
	if timer.Stop() {
		cancel()
		pr.Close()
		pw.Close()
		if resp != nil {
			resp.Body.Close()
		}
		release()
		if err == nil || errors.Is(err, context.Canceled) {
			err = context.DeadlineExceeded
		}
		return nil, err
	}
	if err != nil {
		expired := ctx.Err() != nil
		cancel()
		pr.Close()
		pw.Close()
		release()
		// A connection that is at the agent's limit of streams does not take
		// another request.
		if st := sess.cc.State(); !expired && !st.Closed && !st.Closing && st.MaxConcurrentStreams > 0 && st.StreamsActive+st.StreamsReserved >= int(st.MaxConcurrentStreams) {
			// The agent keeps one stream for the request to exit.
			return nil, fmt.Errorf("reverse agent %q already has %d open tunnels, the limit of its advanced.agent_link.max_tunnels", name, st.MaxConcurrentStreams-1)
		}
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		cancel()
		resp.Body.Close()
		pw.Close()
		release()
		if resp.Header.Get(limitHeader) == limitMaxTunnels {
			return nil, fmt.Errorf("reverse agent %q refused the tunnel: it has reached the limit of its advanced.agent_link.max_tunnels", name)
		}
		// The agent answers 403 only when its own routing rules block the
		// destination.
		if resp.StatusCode == http.StatusForbidden {
			return nil, fmt.Errorf("reverse agent %q: %w", name, proxy.ErrBlocked)
		}
		return nil, fmt.Errorf("reverse CONNECT: %s", peerhttp.Status(resp.StatusCode))
	}
	return &streamConn{reader: resp.Body, writer: pw, cancel: cancel, release: release}, nil
}

type ClientOptions struct {
	Address, Username, Password string
	ProxyURL                    *url.URL
	Roots                       *x509.CertPool
	ConnectTimeout, RetryDelay  time.Duration
	// AgentLink tunes the link to the reverse proxy. The zero value stands
	// for the defaults.
	AgentLink advanced.AgentLinkConfig
	// TCP is applied to the connection to the reverse proxy, or to the proxy
	// it goes through. The zero value stands for the defaults.
	TCP advanced.TCPConfig
	// Handler serves the requests that arrive on the link. If it also has a
	// WaitIdle(event func() string, deadline time.Time) method, as
	// proxy.Handler does, the client calls it when the link ends, so that the
	// requests that were running on it have returned. They have five seconds.
	// It calls it again, for inflight.ShutdownEvent, when Run returns.
	Handler http.Handler
	// Log receives the client's messages. It may be nil.
	Log *logging.Logger
	// Change, if not nil, ends the connection made with these options as
	// soon as it is triggered, so that Run connects again with the options
	// it then gets. It must not be reused for options that replace these.
	Change *Change

	// shutdown is the context that Run was given. It is set for each attempt, whose
	// own context also ends when Change is triggered. A link that ends because
	// of that is not the end of the agent.
	shutdown context.Context
}

// Change signals that a set of ClientOptions has been replaced by one that
// must be applied by reconnecting.
type Change struct {
	done   chan struct{}
	once   sync.Once
	reason string
}

// NewChange returns a Change that has not been triggered.
func NewChange() *Change { return &Change{done: make(chan struct{})} }

// Trigger marks the change. The reason, such as "agent.address", is logged
// when the client reconnects. Only the first call has an effect.
func (c *Change) Trigger(reason string) {
	c.once.Do(func() {
		c.reason = reason
		close(c.done)
	})
}

// channel returns a channel that is closed when c is triggered. It is nil,
// and so never ready, if c is nil.
func (c *Change) channel() <-chan struct{} {
	if c == nil {
		return nil
	}
	return c.done
}

// triggered returns the reason, and whether c has been triggered.
func (c *Change) triggered() (string, bool) {
	select {
	case <-c.channel():
		return c.reason, true
	default:
		return "", false
	}
}

// idleWaiter is a handler that can wait for its running requests, as
// proxy.Handler does.
type idleWaiter interface {
	WaitIdle(event func() string, deadline time.Time)
}

// Run reconnects until the context is cancelled or the server terminates the
// agent. Then it gives the requests that are still running inflight.ShutdownLimit
// to end, see ClientOptions.Handler.
func Run(ctx context.Context, options func() ClientOptions) error {
	var handler http.Handler
	err := run(ctx, options, &handler)
	if w, ok := handler.(idleWaiter); ok {
		w.WaitIdle(inflight.ShutdownEvent, time.Now().Add(inflight.ShutdownLimit))
	}
	return err
}

// run is Run without the wait at the end. It sets handler to that of the options
// of the latest attempt.
func run(ctx context.Context, options func() ClientOptions, handler *http.Handler) error {
	var reason string
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		opts := options()
		*handler = opts.Handler
		if reason != "" {
			opts.Log.Infof("reconnecting to %s: configuration changed (%s)", opts.Address, reason)
			reason = ""
		}
		connected, stopped, err := runAttempt(ctx, opts)
		if stopped {
			opts.Log.Infof("the reverse proxy asked this agent to exit")
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if r, ok := opts.Change.triggered(); ok {
			reason = r
			continue
		}
		delay := opts.RetryDelay
		if delay <= 0 {
			delay = time.Second
		}
		// The same failure repeats for as long as it lasts, so the log keeps
		// the first warning and counts the others.
		what, next := "failed", fmt.Sprintf("; retrying in %s", delay)
		if connected {
			what, next = "lost", fmt.Sprintf("; reconnecting in %s", delay)
		}
		opts.Log.WarnAggregated(
			fmt.Sprintf("connection to %s %s: %s", opts.Address, what, errorKey(err)),
			fmt.Sprintf("connection to %s %s: %v", opts.Address, what, err), next)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-opts.Change.channel():
			timer.Stop()
			reason, _ = opts.Change.triggered()
		case <-timer.C:
		}
	}
}

// errorKey returns the text of err without the local address of a network
// error, such as "read tcp 10.0.0.2:51234->10.0.0.9:8443: ...". The port is
// new for every connection, so failures that differ only in it are the same.
func errorKey(err error) string {
	text := err.Error()
	var op *net.OpError
	if errors.As(err, &op) && op.Source != nil {
		text = strings.Replace(text, op.Source.String()+"->", "", 1)
	}
	return text
}

// runAttempt runs one connection, ending it when opts.Change is triggered.
func runAttempt(ctx context.Context, opts ClientOptions) (connected, stopped bool, err error) {
	opts.shutdown = ctx
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if changed := opts.Change.channel(); changed != nil {
		go func() {
			select {
			case <-changed:
				cancel()
			case <-ctx.Done():
			}
		}()
	}
	return runOnce(ctx, opts)
}

// runOnce registers with the reverse proxy and serves its requests until the
// connection ends. It reports whether registration succeeded and whether the
// reverse proxy asked the agent to exit.
func runOnce(ctx context.Context, opts ClientOptions) (connected, stopped bool, err error) {
	u, err := url.Parse(opts.Address)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return false, false, errors.New("reverse proxy address must be an HTTP or HTTPS URL")
	}
	useTLS := u.Scheme == "https"
	requestCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	link := opts.AgentLink.WithDefaults()
	port := u.Port()
	if port == "" {
		port = "80"
		if useTLS {
			port = "443"
		}
	}
	tlsConfig := &tls.Config{RootCAs: opts.Roots, MinVersion: tls.VersionTLS12}
	// The connection, with the reply to the registration, is limited by
	// connect_timeout. The timer reports whether it fired, which a canceled
	// context does not tell from a shutdown.
	var timer *deadline.Timer
	if opts.ConnectTimeout > 0 {
		if timer, err = deadline.Start(time.Now().Add(opts.ConnectTimeout), cancel); err != nil {
			return false, false, err
		}
	}
	timedOut := func(err error) error {
		if timer != nil && timer.Stop() && (err == nil || errors.Is(err, context.Canceled)) {
			return context.DeadlineExceeded
		}
		return err
	}
	conn, err := dialReverse(requestCtx, "tcp", net.JoinHostPort(u.Hostname(), port), tlsConfig, useTLS, opts.ProxyURL, opts.ConnectTimeout, opts.TCP)
	if err != nil {
		return false, false, timedOut(err)
	}
	c := newLinkConn(conn)
	defer c.Close()
	status, err := register(requestCtx, c, u.Host, opts.Username, opts.Password)
	if hook := registerHook.Load(); hook != nil {
		(*hook)()
	}
	// A timer that fired as the reply arrived fails the registration too.
	if err = timedOut(err); err != nil {
		return false, false, err
	}
	if status == http.StatusUnauthorized {
		return false, false, fmt.Errorf("the reverse proxy rejected the credentials for %q (%s)", opts.Username, peerhttp.Status(status))
	}
	if status != http.StatusSwitchingProtocols {
		return false, false, fmt.Errorf("registration failed: %s", peerhttp.Status(status))
	}
	opts.Log.Infof("connected to %s as %q", opts.Address, opts.Username)
	exitRequested := make(chan struct{}, 1)
	// exiting is set when the reverse proxy asks the agent to exit, before the
	// reply that may end the link is sent.
	var exiting atomic.Bool
	var open atomic.Int64
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == stopPath {
			// Set before the reply is sent, which may end the link.
			exiting.Store(true)
			w.WriteHeader(http.StatusOK)
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			select {
			case exitRequested <- struct{}{}:
			default:
			}
			return
		}
		// The reverse proxy's address is not the client's.
		r.RemoteAddr = ""
		if opts.Handler == nil {
			rejectAccess(opts.Log, w, r, "", "no handler", http.StatusServiceUnavailable, false, nil)
			return
		}
		// The link allows one stream more than max_tunnels, which is kept for
		// the request to exit, so the limit on tunnels is enforced here.
		if open.Add(1) > int64(link.MaxTunnels) {
			open.Add(-1)
			w.Header().Set(limitHeader, limitMaxTunnels)
			rejectAccess(opts.Log, w, r, "", "too many open tunnels", http.StatusServiceUnavailable, false, nil)
			return
		}
		defer open.Add(-1)
		opts.Handler.ServeHTTP(w, r)
	})
	done := make(chan struct{})
	go func() {
		(&http2.Server{
			ReadIdleTimeout: link.PingIdle,
			PingTimeout:     link.PingTimeout,
			// One more than max_tunnels, so that the request to exit always
			// finds a free stream. The handler enforces max_tunnels.
			MaxConcurrentStreams:         uint32(link.MaxTunnels) + 1,
			MaxUploadBufferPerStream:     int32(link.StreamWindow()),
			MaxUploadBufferPerConnection: int32(link.ConnWindow()),
		}).ServeConn(c, &http2.ServeConnOpts{Handler: handler, BaseConfig: &http.Server{ErrorLog: opts.Log.MainErrorLog(), MaxHeaderBytes: peerhttp.MaxHeaderBytes}})
		// ServeConn returns without waiting for the handlers, which end
		// because the link is closed.
		if w, ok := opts.Handler.(idleWaiter); ok {
			// The event is worked out when the warning is written, as the
			// agent may be told to stop while it waits.
			w.WaitIdle(func() string { return linkEndEvent(ctx, opts, exiting.Load()) }, time.Now().Add(inflight.ShutdownLimit))
		}
		close(done)
	}()
	select {
	case <-exitRequested:
		c.Close()
		<-done
		return true, true, nil
	case <-done:
		// The link may end before the handler has sent on exitRequested, but
		// exiting is set before the reply that ends it.
		if exiting.Load() {
			return true, true, nil
		}
		return true, false, errors.New("connection closed")
	case <-ctx.Done():
		c.Close()
		<-done
		// A reload that ends the link may race with a request to exit.
		if exiting.Load() {
			return true, true, nil
		}
		return true, false, ctx.Err()
	}
}

// linkEndEvent says why the link ended, for the warning about requests that
// outlast it. The agent stops when the reverse proxy asked it to exit, or when
// Run's context is canceled, which a program does to stop. Any other link ends
// before a reconnect, including one that a change of the options ends.
func linkEndEvent(ctx context.Context, opts ClientOptions, exiting bool) string {
	stopping := exiting
	switch {
	case opts.shutdown != nil:
		stopping = stopping || opts.shutdown.Err() != nil
	default:
		// runOnce without runAttempt: the context is the only one.
		_, changed := opts.Change.triggered()
		stopping = stopping || (!changed && ctx.Err() != nil)
	}
	if stopping {
		return inflight.AtShutdown
	}
	return "when the connection to " + opts.Address + " ended"
}

// initialWindow is the HTTP/2 window that every connection and stream starts
// with.
const initialWindow = 65535

// clientConnWindow returns the receive buffer setting of an HTTP/2 client that
// gives its connection a window of total bytes. The client announces its
// setting as an increase of the initial window, unlike the server, where
// the setting is the window. The setting has a minimum, so a total below
// twice the initial window comes out larger than asked for.
func clientConnWindow(total int) int {
	return max(total-initialWindow, initialWindow)
}

// linkTransport returns an HTTP/2 client that is configured through the
// HTTP/2 settings of a net/http transport, the only way to set its receive
// windows. The returned transport does not dial: callers use NewClientConn
// with a connection of their own.
func linkTransport(conf *http.HTTP2Config) (*http2.Transport, error) {
	tr, err := http2.ConfigureTransports(&http.Transport{HTTP2: conf})
	if err != nil {
		return nil, err
	}
	// The transport has no MaxResponseHeaderBytes, which would take
	// precedence over this field.
	tr.MaxHeaderListSize = peerhttp.MaxHeaderBytes
	return tr, nil
}

func dialReverse(ctx context.Context, network, addr string, cfg *tls.Config, useTLS bool, proxy *url.URL, timeout time.Duration, tcp advanced.TCPConfig) (net.Conn, error) {
	d := tcp.Dialer()
	d.Timeout = timeout
	dialAddr := addr
	if proxy != nil {
		if proxy.Scheme != "http" || proxy.Host == "" {
			return nil, errors.New("proxy must be an HTTP URL")
		}
		dialAddr = proxy.Host
		if proxy.Port() == "" {
			dialAddr = net.JoinHostPort(proxy.Hostname(), "80")
		}
	}
	c, err := d.DialContext(ctx, network, dialAddr)
	if err != nil {
		return nil, err
	}
	if timeout > 0 {
		c.SetDeadline(time.Now().Add(timeout))
	}
	fail := func(err error) (net.Conn, error) { c.Close(); return nil, err }
	if proxy != nil {
		// A proxy that accepts the connection and then says nothing holds the
		// handshake until the timeout, which a stop or a change of the options
		// must not wait for: canceling ctx closes the connection.
		stop := context.AfterFunc(ctx, func() { _ = c.Close() })
		failHandshake := func(err error) (net.Conn, error) {
			stop()
			if ctxErr := ctx.Err(); ctxErr != nil {
				err = ctxErr
			}
			return fail(err)
		}
		req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: addr}, Host: addr, Header: make(http.Header)}
		if proxy.User != nil {
			pass, _ := proxy.User.Password()
			req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(proxy.User.Username()+":"+pass)))
		}
		if err = req.Write(c); err != nil {
			return failHandshake(err)
		}
		resp, br, e := peerhttp.ReadResponse(c, req)
		if e != nil {
			if errors.Is(e, peerhttp.ErrHeadersTooLarge) || errors.Is(e, peerhttp.ErrMalformedResponse) {
				e = fmt.Errorf("proxy CONNECT: %w", e)
			}
			return failHandshake(e)
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return failHandshake(fmt.Errorf("proxy CONNECT: %s", peerhttp.Status(resp.StatusCode)))
		}
		if br.Buffered() != 0 {
			return failHandshake(errors.New("unexpected buffered proxy data"))
		}
		// The connection is closed if ctx was canceled as the handshake ended.
		if !stop() {
			return fail(ctx.Err())
		}
	}
	if !useTLS {
		c.SetDeadline(time.Time{})
		return c, nil
	}
	conf := cfg.Clone()
	if conf.ServerName == "" {
		conf.ServerName, _, _ = net.SplitHostPort(addr)
	}
	conf.NextProtos = []string{"http/1.1"}
	tc := tls.Client(c, conf)
	if err = tc.HandshakeContext(ctx); err != nil {
		return fail(err)
	}
	c.SetDeadline(time.Time{})
	return tc, nil
}

type dummyAddr string

func (a dummyAddr) Network() string { return "reverse" }
func (a dummyAddr) String() string  { return string(a) }

// tunnelBody is the request body of a tunnel. Closing it releases the tunnel's
// slot.
type tunnelBody struct {
	*io.PipeReader
	release func()
}

func (b *tunnelBody) Close() error {
	err := b.PipeReader.Close()
	b.release()
	return err
}

type streamConn struct {
	cancel context.CancelFunc
	// release frees the tunnel's slot of its agent.
	release func()
	reader  io.ReadCloser
	writer  *io.PipeWriter
	once    sync.Once
}

func (c *streamConn) Read(p []byte) (int, error)  { return c.reader.Read(p) }
func (c *streamConn) Write(p []byte) (int, error) { return c.writer.Write(p) }
func (c *streamConn) Close() error {
	c.once.Do(func() { c.cancel(); c.writer.Close(); c.reader.Close(); c.release() })
	return nil
}
func (c *streamConn) CloseWrite() error                { return c.writer.Close() }
func (c *streamConn) LocalAddr() net.Addr              { return dummyAddr("local") }
func (c *streamConn) RemoteAddr() net.Addr             { return dummyAddr("remote") }
func (c *streamConn) SetDeadline(time.Time) error      { return errors.New("deadlines unsupported") }
func (c *streamConn) SetReadDeadline(time.Time) error  { return errors.New("deadlines unsupported") }
func (c *streamConn) SetWriteDeadline(time.Time) error { return errors.New("deadlines unsupported") }
