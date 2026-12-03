// Package listen opens, serves, and reloads the TCP listeners of a "listen"
// setting, which lists the addresses to listen on.
package listen

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/http2"

	"http-proxy/internal/advanced"
	"http-proxy/internal/configfile"
	"http-proxy/internal/inflight"
	"http-proxy/internal/logging"
	"http-proxy/internal/peerhttp"
)

// ServerProtocols returns the HTTP protocols accepted by listeners: HTTP/1.1,
// HTTP/2 over TLS, and unencrypted HTTP/2 (h2c) with prior knowledge.
func ServerProtocols() *http.Protocols {
	var p http.Protocols
	p.SetHTTP1(true)
	p.SetHTTP2(true)
	p.SetUnencryptedHTTP2(true)
	return &p
}

// NewServer returns an http.Server for the listeners of a program, with the
// protocols, timeouts, HTTP/2 windows, header limit, and error log that every
// program uses. A window that is zero is the default of net/http. The
// limit applies to the request line and headers of HTTP/1.1, which are
// answered with 431 when they are larger, and sets the header list that the
// HTTP/2 servers accept, which derive it from MaxHeaderBytes. Every program
// builds its servers here, so that they behave alike.
func NewServer(handler http.Handler, cfg advanced.ListenersConfig, log *logging.Logger) *http.Server {
	return &http.Server{
		Handler:           handler,
		Protocols:         ServerProtocols(),
		MaxHeaderBytes:    peerhttp.MaxHeaderBytes,
		ReadHeaderTimeout: cfg.HeaderTimeout,
		IdleTimeout:       cfg.IdleTimeout,
		HTTP2: &http.HTTP2Config{
			SendPingTimeout:               cfg.PingIdle,
			PingTimeout:                   cfg.PingTimeout,
			MaxReceiveBufferPerStream:     cfg.StreamBuffer << 10,
			MaxReceiveBufferPerConnection: cfg.ConnectionBuffer << 10,
		},
		ErrorLog: log.ErrorLog(),
	}
}

// drainGrace is how long net/http may keep reading the unread request body
// after a reply that closes the connection.
const drainGrace = time.Second

// CloseAfterReply makes the reply to a request that is not accepted close the
// connection. Handlers call it before they reject a request that has not been
// marked with MarkAccepted. On HTTP/1.1 net/http then sends the reply without
// first reading the request body, which a client that never sends it would
// keep waiting for, and on HTTP/2 it sends GOAWAY.
//
// After the handler returns, HTTP/1.1 still reads and discards what is left of
// the body before it closes the connection, however long that takes. The read
// deadline limits that to drainGrace, which is long enough for a client that
// sent its body along with the headers to see the reply.
func CloseAfterReply(w http.ResponseWriter) {
	w.Header().Set("Connection", "close")
	// A response writer that has no read deadline leaves the connection to
	// the auth timeout.
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(drainGrace))
}

// WriteError answers with http.Error and returns the number of body bytes
// written.
func WriteError(w http.ResponseWriter, message string, status int) int64 {
	counter := &countingResponseWriter{ResponseWriter: w}
	http.Error(counter, message, status)
	return counter.n
}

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

type acceptedKey struct{}

type h2HTTPSKey struct{}

// IsHTTP2HTTPS reports whether the request arrived over an HTTP/2 TLS
// connection with the :scheme pseudo-header set to "https". It requires
// PreserveHTTP2Scheme to have been called on the serving http.Server (which
// Group.Serve does automatically for TLS servers).
func IsHTTP2HTTPS(ctx context.Context) bool {
	v, _ := ctx.Value(h2HTTPSKey{}).(bool)
	return v
}

// PreserveHTTP2Scheme configures HTTP/2 on srv so requests arriving over TLS
// with :scheme="https" are recorded in their context before net/http's ALPN
// wrapper unconditionally populates Request.TLS.
func PreserveHTTP2Scheme(srv *http.Server) error {
	h2s := &http2.Server{}
	if err := http2.ConfigureServer(srv, h2s); err != nil {
		return err
	}
	if srv.TLSNextProto == nil {
		srv.TLSNextProto = make(map[string]func(*http.Server, *tls.Conn, http.Handler))
	}
	if next := srv.TLSNextProto[http2.NextProtoTLS]; next != nil {
		srv.TLSNextProto[http2.NextProtoTLS] = func(hs *http.Server, c *tls.Conn, h http.Handler) {
			next(hs, c, h2SchemeHandler{next: h})
		}
		return nil
	}
	srv.TLSNextProto[http2.NextProtoTLS] = func(hs *http.Server, c *tls.Conn, h http.Handler) {
		var ctx context.Context
		if bc, ok := h.(interface{ BaseContext() context.Context }); ok {
			ctx = bc.BaseContext()
		}
		h2s.ServeConn(c, &http2.ServeConnOpts{
			Context:    ctx,
			Handler:    h2SchemeHandler{next: h},
			BaseConfig: hs,
		})
	}
	return nil
}

type h2SchemeHandler struct {
	next http.Handler
}

// BaseContext forwards net/http's unadvertised BaseContext hook so x/net/http2
// inherits the per-connection context set by ConnContext (used by MarkAccepted).
func (h h2SchemeHandler) BaseContext() context.Context {
	if bc, ok := h.next.(interface{ BaseContext() context.Context }); ok {
		return bc.BaseContext()
	}
	return context.Background()
}

func (h h2SchemeHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.TLS != nil {
		r = r.WithContext(context.WithValue(r.Context(), h2HTTPSKey{}, true))
	}
	h.next.ServeHTTP(w, r)
}

// MarkAccepted tells the listener that the request of ctx got past
// authentication, so the connection it came in on is no longer closed for
// being unauthenticated. A connection that is not accepted within the group's
// auth timeout of being opened is closed. It does nothing for a context that
// does not belong to a listener, and after the first call on a connection.
func MarkAccepted(ctx context.Context) {
	if c, ok := ctx.Value(acceptedKey{}).(*trackedConn); ok {
		c.accept()
	}
}

// connContext puts the connection that net/http sees into the context of its
// requests, for MarkAccepted. For HTTPS that is a TLS connection around the
// tracked one.
func connContext(ctx context.Context, c net.Conn) context.Context {
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	if tc, ok := c.(*trackedConn); ok {
		return context.WithValue(ctx, acceptedKey{}, tc)
	}
	return ctx
}

// Options describe a group of listeners.
type Options struct {
	// Field is the path of the setting in the configuration file, such as
	// "listen" or "agent_listener.listen".
	Field string
	// For names who connects to the listeners, such as "clients". It may be
	// empty.
	For string
	// Scheme is "HTTP" or "HTTPS". It only appears in log lines.
	Scheme string
	// Route is the route label used for listener-level access log entries,
	// such as "(agent)". Empty uses "(undef)".
	Route string
	// AuthTimeout is how long a new connection has to make its first accepted
	// request, see MarkAccepted. Zero means no limit. SetAuthTimeout changes
	// it for later connections.
	AuthTimeout time.Duration
	// TCP is applied to every connection the listeners accept.
	// SetTCP changes it for later connections.
	TCP advanced.TCPConfig
	// Limits caps the connections. SetLimits changes it for later
	// connections.
	Limits Limits
	// PendingReadLimit is how many bytes may be read from a connection before
	// its first accepted request, see MarkAccepted. A connection that sends
	// more is closed. Zero means no limit.
	PendingReadLimit int
}

// Group is the listeners of one "listen" setting. Its addresses change when
// the configuration is reloaded.
type Group struct {
	opts Options
	log  *logging.Logger
	// listen opens one listener. Tests replace it.
	listen func(network, address string) (net.Listener, error)

	authTimeout atomic.Int64
	tcp         atomic.Pointer[tcpState]
	// conLimits counts the connections that the listeners accepted, and
	// refuses the ones over the limits.
	conLimits connCounter
	// conns counts the connections of the server that are not closed or
	// hijacked. shutdownLimit is how long they have at shutdown, from the
	// moment it starts. It is inflight.ShutdownLimit unless a test replaces
	// it.
	conns         inflight.Counter
	shutdownLimit time.Duration

	mu             sync.Mutex
	listeners      map[netip.AddrPort]*listener
	shutdown       bool
	srv            *http.Server
	tls            bool
	prefaceTimeout time.Duration
	serving        bool
	// deadline is when the shutdown limit ends, once Serve is shutting down.
	deadline time.Time
	stopped  bool
	result   error
	stop     chan struct{}
	wg       sync.WaitGroup
}

// listener is one open address.
type listener struct {
	*trackedListener
	// removed is set, with the group's lock held, before a listener is closed
	// on purpose, so that its serving loop is not taken for a failure.
	removed bool
}

type tcpState struct {
	cfg    advanced.TCPConfig
	logged atomic.Bool
}

// Open listens on every address of cfg. Each address binds only its own
// family, so 0.0.0.0 never conflicts with ::. If a listed address fails to
// open, Open closes the others and returns an error naming the entry, such as
// "listen[1]: listen tcp4 0.0.0.0:8080: bind: address already in use".
//
// When cfg holds the defaults, an address that is unavailable on this machine,
// such as [::1] without IPv6, is skipped with a warning as long as one listener
// opens.
func Open(opts Options, cfg configfile.Listen, log *logging.Logger) (*Group, error) {
	return open(opts, cfg, log, net.Listen)
}

func open(opts Options, cfg configfile.Listen, log *logging.Logger, listen func(network, address string) (net.Listener, error)) (*Group, error) {
	g := &Group{opts: opts, log: log, listen: listen, listeners: map[netip.AddrPort]*listener{}, stop: make(chan struct{})}
	g.authTimeout.Store(int64(opts.AuthTimeout))
	g.SetTCP(opts.TCP)
	g.SetLimits(opts.Limits)
	if err := g.open(cfg); err != nil {
		g.Close()
		return nil, err
	}
	return g, nil
}

// open opens the addresses of cfg. A failure to open a listed address, or all
// of the default addresses, is returned.
func (g *Group) open(cfg configfile.Listen) error {
	var skipped []error
	for i, addr := range cfg.Addrs {
		if err := g.add(addr); err != nil {
			if cfg.Default && unavailable(err) {
				g.warnSkipped(addr, err)
				skipped = append(skipped, err)
				continue
			}
			return g.entryError(cfg, i, err)
		}
	}
	if len(g.listeners) == 0 {
		return &unavailableError{field: g.opts.Field, errs: skipped}
	}
	return nil
}

func (g *Group) entryError(cfg configfile.Listen, i int, err error) error {
	if cfg.Default {
		return fmt.Errorf("%s: %w", g.opts.Field, err)
	}
	return fmt.Errorf("%s[%d]: %w", g.opts.Field, i, err)
}

func (g *Group) warnSkipped(addr netip.AddrPort, err error) {
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		err = opErr.Err
	}
	g.log.Warnf("%s: skipping default address %s: %v", g.opts.Field, addr, err)
}

// add opens addr and records it, with the lock held or before the group is
// shared.
func (g *Group) add(addr netip.AddrPort) error {
	network := "tcp4"
	if addr.Addr().Is6() {
		network = "tcp6"
	}
	ln, err := g.listen(network, addr.String())
	if err != nil {
		return err
	}
	l := &listener{trackedListener: newTrackedListener(ln)}
	l.authTimeout = &g.authTimeout
	l.onAuthTimeout = g.logAuthTimeout
	l.tcp = &g.tcp
	l.onTCPError = g.logTCPError
	l.counter = &g.conLimits
	l.onRefused = g.logRefused
	l.pendingReadLimit = g.opts.PendingReadLimit
	l.onPendingReadLimit = g.logPendingReadLimit
	g.listeners[addr] = l
	if g.serving {
		g.start(l)
	}
	return nil
}

// unavailableError reports that none of the default addresses could be opened.
// It gives every cause and unwraps to each of them.
type unavailableError struct {
	field string
	errs  []error
}

func (e *unavailableError) Error() string {
	messages := make([]string, len(e.errs))
	for i, err := range e.errs {
		messages[i] = err.Error()
	}
	return e.field + ": " + strings.Join(messages, "; ")
}

func (e *unavailableError) Unwrap() []error { return e.errs }

// unavailable reports whether err says that the machine cannot listen on the
// address at all, instead of that something else is using it.
func unavailable(err error) bool {
	return errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EPROTONOSUPPORT)
}

func (g *Group) listening() string {
	if g.opts.For == "" {
		return "listening"
	}
	return "listening for " + g.opts.For
}

// SetAuthTimeout changes the auth timeout for the connections accepted from
// now on.
func (g *Group) SetAuthTimeout(d time.Duration) {
	g.authTimeout.Store(int64(d))
}

// SetTCP changes the TCP settings for the connections accepted from now on.
func (g *Group) SetTCP(cfg advanced.TCPConfig) {
	if cur := g.tcp.Load(); cur != nil && cur.cfg == cfg {
		return
	}
	g.tcp.Store(&tcpState{cfg: cfg})
}

func (g *Group) logTCPError(st *tcpState, err error) {
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ENOTCONN) {
		return
	}
	if st.logged.CompareAndSwap(false, true) {
		g.log.Warnf("could not apply the advanced.tcp settings to accepted connections: %v", err)
	}
}

func (g *Group) logAuthTimeout(c *trackedConn, d time.Duration) {
	var client string
	if addr := c.RemoteAddr(); addr != nil {
		client = addr.String()
	}
	g.log.Access(logging.AccessRecord{
		Client:   client,
		Duration: d,
		Route:    g.opts.Route,
		Err:      logging.NewEvent(logging.KindAuthTimeout, d.String(), fmt.Sprintf("closed: no accepted request within %s", d)),
	})
}

func (g *Group) logPendingReadLimit(c *trackedConn, limit int) {
	var client string
	if addr := c.RemoteAddr(); addr != nil {
		client = addr.String()
	}
	size := strconv.Itoa(limit) + " bytes"
	if limit%1024 == 0 {
		size = strconv.Itoa(limit/1024) + " KiB"
	}
	g.log.Access(logging.AccessRecord{
		Client: client,
		Route:  g.opts.Route,
		Err:    logging.NewEvent(logging.KindPendingRead, size, "closed: sent more than "+size+" without an accepted request"),
	})
}

// Addrs returns the addresses of the open listeners, in order.
func (g *Group) Addrs() []netip.AddrPort {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.sortedAddrs()
}

func (g *Group) sortedAddrs() []netip.AddrPort {
	addrs := make([]netip.AddrPort, 0, len(g.listeners))
	for addr := range g.listeners {
		addrs = append(addrs, addr)
	}
	slices.SortFunc(addrs, netip.AddrPort.Compare)
	return addrs
}

// LogListening logs one info line for each open listener, such as "listening
// on 127.0.0.1:8080 (HTTP)".
func (g *Group) LogListening() {
	for _, addr := range g.Addrs() {
		g.log.Infof("%s on %s (%s)", g.listening(), addr, g.opts.Scheme)
	}
}

// Change is the new listen list of a group, for ReloadGroups.
type Change struct {
	Group  *Group
	Listen configfile.Listen
}

// Reload makes the open addresses of g match cfg, which must be valid. See
// ReloadGroups.
func (g *Group) Reload(cfg configfile.Listen) {
	ReloadGroups(Change{g, cfg})
}

// ReloadGroups makes the open addresses of each group match its new listen
// list, which must be valid. Addresses that are open and in the list keep
// their listener and connections. The addresses that are open and not in the
// list are closed first, with their connections, and logged at info. This
// happens in every group before any group opens an address, so that an address
// can move from one wildcard to a specific host, or from one group to another.
// Then the addresses that are not open are opened. A failure to open an
// address is logged at error and does not stop the others. The next reload
// tries again, because it compares with the open addresses.
func ReloadGroups(changes ...Change) {
	for _, c := range changes {
		c.Group.closeRemoved(c.Listen)
	}
	for _, c := range changes {
		c.Group.openAdded(c.Listen)
	}
}

func (g *Group) closeRemoved(cfg configfile.Listen) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.shutdown {
		return
	}
	for _, addr := range g.sortedAddrs() {
		if slices.Contains(cfg.Addrs, addr) {
			continue
		}
		l := g.listeners[addr]
		delete(g.listeners, addr)
		l.removed = true
		closed := l.closeAll()
		g.log.Infof("stopped %s on %s (%s) because it was removed from the config; closed %d open %s", g.listening(), addr, g.opts.Scheme, closed, plural(closed, "connection"))
	}
}

func (g *Group) openAdded(cfg configfile.Listen) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.shutdown {
		return
	}
	for i, addr := range cfg.Addrs {
		if _, open := g.listeners[addr]; open {
			continue
		}
		if err := g.add(addr); err != nil {
			if cfg.Default && unavailable(err) {
				g.warnSkipped(addr, err)
			} else {
				g.log.Errorf("%v", g.entryError(cfg, i, err))
			}
			continue
		}
		g.log.Infof("%s on %s (%s)", g.listening(), addr, g.opts.Scheme)
	}
	if len(g.listeners) == 0 {
		g.log.Errorf("%s: not listening on any address", g.opts.Field)
	}
}

func plural(n int, word string) string {
	if n == 1 {
		return word
	}
	return word + "s"
}

// Close closes every listener, and stops Reload from opening more. Open
// connections stay open.
func (g *Group) Close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.shutdown = true
	var errs []error
	for addr, l := range g.listeners {
		l.removed = true
		errs = append(errs, l.Close())
		delete(g.listeners, addr)
	}
	return errors.Join(errs...)
}

// closeAll closes every listener and every connection they accepted,
// including the ones that a handler hijacked, and stops Reload from opening
// more.
func (g *Group) closeAll() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.shutdown = true
	for addr, l := range g.listeners {
		l.removed = true
		l.closeAll()
		delete(g.listeners, addr)
	}
}

// ShutdownDeadline returns when the shutdown limit of g ends, which is five
// seconds after Serve began to shut down. It is the zero time before that. The
// caller that then waits for the handlers uses it as their deadline, so that
// the connections and the handlers share the limit.
func (g *Group) ShutdownDeadline() time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.deadline
}

// ShutdownDeadline returns the earliest shutdown deadline of the groups that
// have one, for a program that serves more than one group.
func ShutdownDeadline(groups ...*Group) time.Time {
	var first time.Time
	for _, g := range groups {
		if d := g.ShutdownDeadline(); !d.IsZero() && (first.IsZero() || d.Before(first)) {
			first = d
		}
	}
	return first
}

// Serve serves srv on every listener, including the ones that Reload opens
// later, with TLS if tls is true. It returns when ctx is done, when srv is
// closed, or when a listener stops that was not closed on purpose. Then it
// closes srv, every listener, and every connection, including the hijacked
// ones that srv does not know, so that the handlers that serve them return
// soon. It waits for the connections to end, until the deadline that
// ShutdownDeadline returns. A handler that was hijacked, or that serves an
// HTTP/2 stream, may still be running then, so callers wait for their handlers
// themselves, until the same deadline. The error is http.ErrServerClosed unless
// a listener failed.
func (g *Group) Serve(ctx context.Context, srv *http.Server, tls bool) error {
	g.mu.Lock()
	if g.shutdown {
		g.mu.Unlock()
		return http.ErrServerClosed
	}
	if tls && (srv.Protocols == nil || srv.Protocols.HTTP2()) {
		if err := PreserveHTTP2Scheme(srv); err != nil {
			g.mu.Unlock()
			_ = srv.Close()
			g.Close()
			return err
		}
	}
	g.srv, g.tls, g.serving = srv, tls, true
	if g.opts.Route != "" && srv.ErrorLog != nil {
		srv.ErrorLog = g.log.ErrorLogFor(g.opts.Route)
	}
	previousState := srv.ConnState
	srv.ConnState = func(c net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			g.conns.Begin()
		case http.StateHijacked, http.StateClosed:
			g.conns.End()
		}
		if previousState != nil {
			previousState(c, state)
		}
	}
	if previous := srv.ConnContext; previous != nil {
		srv.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
			return connContext(previous(ctx, c), c)
		}
	} else {
		srv.ConnContext = connContext
	}
	if !tls && srv.ReadHeaderTimeout > 0 && srv.Protocols != nil && srv.Protocols.UnencryptedHTTP2() {
		g.prefaceTimeout = srv.ReadHeaderTimeout
	} else {
		g.prefaceTimeout = 0
	}
	for _, l := range g.listeners {
		g.start(l)
	}
	g.mu.Unlock()

	select {
	case <-ctx.Done():
		g.finish(http.ErrServerClosed)
	case <-g.stop:
	}
	limit := g.shutdownLimit
	if limit == 0 {
		limit = inflight.ShutdownLimit
	}
	g.mu.Lock()
	g.deadline = time.Now().Add(limit)
	deadline := g.deadline
	g.mu.Unlock()
	_ = srv.Close()
	g.closeAll()
	g.wg.Wait()
	g.conns.Wait(deadline)
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.result
}

// start serves l with the group's lock held.
func (g *Group) start(l *listener) {
	l.setPrefaceTimeout(g.prefaceTimeout)
	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		var err error
		if g.tls {
			err = g.srv.ServeTLS(l, "", "")
		} else {
			err = g.srv.Serve(l)
		}
		g.mu.Lock()
		removed := l.removed
		g.mu.Unlock()
		if !removed {
			g.finish(err)
		}
	}()
}

// finish records why serving ended. The first error that is not
// http.ErrServerClosed wins.
func (g *Group) finish(err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.stopped {
		g.stopped, g.result = true, err
		close(g.stop)
	} else if errors.Is(g.result, http.ErrServerClosed) && !errors.Is(err, http.ErrServerClosed) {
		g.result = err
	}
}
