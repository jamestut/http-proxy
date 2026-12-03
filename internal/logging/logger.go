// Package logging implements the log shared by all programs: a main log with
// levels, and an optional access log with one line per proxied request.
//
// Main log lines look like
//
//	2026-11-28T10:15:02.123+07:00 [info] listening on 127.0.0.1:8080 (HTTP)
//
// and access log lines like
//
//	2026-11-28T10:15:09.551+07:00 127.0.0.1:53422 alice "CONNECT example.com:443 HTTP/1.1" 200 sent=5123 received=812 duration=1.234s route=office
//
// A tunnel gets an open line as soon as it is established, and any other
// request whose response is still running after a few seconds gets one, so
// that long requests show up before they end. It has the same fields up to
// the status, then "open", then the route:
//
//	2026-11-28T10:15:09.551+07:00 127.0.0.1:53422 alice "CONNECT example.com:443 HTTP/1.1" 200 open route=office
//
// What a peer controls is capped, so that no line can be made very long:
// when the escaped text of a field does not fit, its middle is replaced by a
// marker that says how many bytes of the original were dropped, such as
//
//	"GET http://example.com/aaaa[...100000 bytes omitted...]aaaa HTTP/1.1"
//
// The request field is limited to 2048 bytes, error= to 1024, the client and
// user to 256, and the message of a main log line to 4096, all counted after
// escaping.
//
// Failures of unauthenticated peers and connections that can repeat at a high
// rate, such as requests without credentials, are aggregated, see Event. The
// first one in each 10 second window is written in full, the others are
// counted, and a summary line follows when the window ends:
//
//	2026-11-28T10:15:10.000+07:00 203.0.113.9 - - 407 route=(undef) error="no credentials" (4211 more events happened)
//
// The same goes for the main log lines that the standard library repeats, and,
// in windows of a minute, for WarnAggregated.
//
// The level and whether the access log is enabled can change on reload.
// Where the logs are written cannot, but reloading reopens the files so that
// log rotation works.
package logging

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"http-proxy/internal/configfile"
	"http-proxy/internal/quoted"
)

const timeFormat = "2006-01-02T15:04:05.000Z07:00"

// Logger writes the main log and the access log. A nil *Logger discards
// everything, so packages may log without checking whether one was given.
type Logger struct {
	level  slog.LevelVar
	access atomic.Bool
	main   *output
	acc    *output
	slog   *slog.Logger
	clock  Clock

	// accessAgg aggregates the access log lines of unauthenticated peers, see
	// Event, noisyAgg the main log lines of the standard library, acceptAgg
	// the failures to accept connections, and retryAgg the warnings of
	// WarnAggregated. Each has its own limit on keys, so that a flood of one
	// cannot push the others into their overflow buckets.
	accessAgg *aggregator[accessKey]
	noisyAgg  *aggregator[mainKey]
	acceptAgg *aggregator[mainKey]
	retryAgg  *aggregator[mainKey]

	mu     sync.Mutex // serializes Reload and Close, and guards cfg and closed
	cfg    Config
	closed bool
}

// Open opens the logs described by cfg. Output without a file goes to stderr.
func Open(cfg Config, stderr io.Writer) (*Logger, error) {
	return OpenWithClock(cfg, stderr, realClock{})
}

// OpenWithClock is like Open, but takes the time of the windows of aggregation
// from clock. Tests use it to end a window without waiting for it.
func OpenWithClock(cfg Config, stderr io.Writer, clock Clock) (*Logger, error) {
	mainFile, accessFile, err := openFiles(cfg)
	if err != nil {
		return nil, err
	}
	l := &Logger{cfg: cfg, main: newOutput(stderr, mainFile), acc: newOutput(stderr, accessFile), clock: clock}
	l.level.Set(cfg.Level)
	l.access.Store(cfg.Access.Enabled)
	l.slog = slog.New(&handler{out: l.main, level: &l.level})
	foldMain := func(k mainKey) mainKey { return mainKey{level: k.level, text: otherMessages} }
	l.accessAgg = newAggregator(clock, accessWindow, foldAccessKey, cloneAccessKey, l.writeAccessSummary)
	l.noisyAgg = newAggregator(clock, accessWindow, foldMain, cloneMainKey, l.writeMainSummary)
	l.acceptAgg = newAggregator(clock, accessWindow, foldMain, cloneMainKey, l.writeMainSummary)
	l.retryAgg = newAggregator(clock, retryWindow, foldMain, cloneMainKey, l.writeMainSummary)
	return l, nil
}

// Reload applies the settings that may change while running, which are the
// level and whether the access log is enabled, and reopens the log files. It
// rejects a change to where the logs are written, and leaves the logger
// unchanged on any error.
func (l *Logger) Reload(cfg Config) error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	if cfg.File != l.cfg.File {
		return errors.New("log.file: changing the log file requires a restart")
	}
	if cfg.Access.File != l.cfg.Access.File {
		return errors.New("log.access.file: changing the access log file requires a restart")
	}
	mainFile, accessFile, err := openFiles(cfg)
	if err != nil {
		return err
	}
	l.main.swap(mainFile)
	l.acc.swap(accessFile)
	l.level.Set(cfg.Level)
	l.access.Store(cfg.Access.Enabled)
	l.cfg = cfg
	return nil
}

// Close writes the summaries of the repeated events that are still counted,
// and closes the log files. Later messages are discarded.
func (l *Logger) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.closed {
		l.accessAgg.close()
		l.noisyAgg.close()
		l.acceptAgg.close()
		l.retryAgg.close()
	}
	l.closed = true
	return errors.Join(l.main.close(), l.acc.close())
}

// MainIsFile reports whether the main log goes to a file instead of stderr.
func (l *Logger) MainIsFile() bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.cfg.File != ""
}

// AccessEnabled reports whether access log lines are written.
func (l *Logger) AccessEnabled() bool { return l != nil && l.access.Load() }

// Errorf logs a failure that needs attention, such as a failed reload.
func (l *Logger) Errorf(format string, args ...any) { l.logf(slog.LevelError, format, args...) }

// Warnf logs an insecure setting or a failure that the program works around.
func (l *Logger) Warnf(format string, args ...any) { l.logf(slog.LevelWarn, format, args...) }

// Infof logs a normal event, such as listening, a connection, or a reload.
func (l *Logger) Infof(format string, args ...any) { l.logf(slog.LevelInfo, format, args...) }

// Debugf logs detail that is only needed to diagnose a problem.
func (l *Logger) Debugf(format string, args ...any) { l.logf(slog.LevelDebug, format, args...) }

func (l *Logger) logf(level slog.Level, format string, args ...any) {
	if l == nil || level < l.level.Level() {
		return
	}
	l.slog.Log(context.Background(), level, fmt.Sprintf(format, args...))
}

// ErrorLog returns a standard logger for http.Server.ErrorLog. Accept errors
// and handler panics go to the main log at the error level; errors of a
// client's connection, such as TLS handshake failures, go to the access log;
// any other message goes to the main log at the debug level.
func (l *Logger) ErrorLog() *log.Logger {
	return l.ErrorLogFor("")
}

// ErrorLogFor is like ErrorLog, but sets Route on the access log lines it
// writes.
func (l *Logger) ErrorLogFor(route string) *log.Logger {
	if l == nil {
		return log.New(io.Discard, "", 0)
	}
	return log.New(serverErrorWriter{l: l, route: route}, "", 0)
}

// MainErrorLog returns a standard logger for the http.Server.ErrorLog of a
// server whose connections are not clients' connections, such as the agent's
// link to the reverse proxy. Everything goes to the main log: accept errors and
// handler panics at the error level, any other message at the debug level.
func (l *Logger) MainErrorLog() *log.Logger {
	if l == nil {
		return log.New(io.Discard, "", 0)
	}
	return log.New(stdlibWriter{l}, "", 0)
}

// RedirectStdlib makes the standard log package write to l, for libraries
// that log through it. It returns a function that restores the previous
// output and flags.
//
// Standard library and library messages are mostly noise from clients, such
// as TLS handshake failures, so they are logged at the debug level. The
// exceptions are a panic in a handler and a failure to accept connections,
// which are logged at the error level. A message that repeats within a few
// seconds is written once, followed by a summary of how often it happened.
func (l *Logger) RedirectStdlib() (restore func()) {
	if l == nil {
		return func() {}
	}
	output, flags := log.Writer(), log.Flags()
	log.SetFlags(0)
	log.SetOutput(stdlibWriter{l})
	return func() {
		log.SetOutput(output)
		log.SetFlags(flags)
	}
}

// WarnAggregated logs a warning that a program repeats for as long as a
// failure lasts, such as a client that retries a connection. msg says what
// failed, and suffix what happens next, such as "; retrying in 5s". key
// tells the failures apart: it is msg, but without what differs between
// repeats of the same failure, such as the local port of a connection. Within
// a minute, the first warning with a key is written in full, as msg followed
// by suffix, and the others are only counted. A summary, which is key followed
// by " (N more events happened)", is written when the minute ends.
func (l *Logger) WarnAggregated(key, msg, suffix string) {
	if l == nil {
		return
	}
	l.logRepeated(l.retryAgg, slog.LevelWarn, key, msg+suffix, maxRetryKey)
}

// logRepeated logs msg, which is the first line of the events that key stands
// for in the window of agg, and counts the events that follow in the window.
// The key is cut to keyCap bytes.
func (l *Logger) logRepeated(agg *aggregator[mainKey], level slog.Level, key, msg string, keyCap int) {
	if l == nil || level < l.level.Level() {
		return
	}
	if len(key) > keyCap {
		key = cutAtRune(key, keyCap)
	}
	agg.event(mainKey{level: level, text: key}, func() {
		l.slog.Log(context.Background(), level, msg)
	})
}

// cutAtRune returns the first n bytes of s, or fewer so that the last UTF-8
// encoded rune is whole.
func cutAtRune(s string, n int) string {
	// A rune has at most UTFMax bytes, so that is as far back as the start of
	// one can be. Bytes that are not part of a rune are cut where they are.
	for i := 0; i < utf8.UTFMax-1 && n > 0 && !utf8.RuneStart(s[n]); i++ {
		n--
	}
	return s[:n]
}

// summaryCount is what a summary says about how many events it counts.
func summaryCount(n int, overflow bool) string {
	more := " more"
	if overflow {
		more = ""
	}
	if n == 1 {
		return " (1" + more + " event happened)"
	}
	return " (" + strconv.Itoa(n) + more + " events happened)"
}

// writeMainSummary writes the summary of the events of a window in the main
// log, whatever the level is by then: the events were counted while it let them
// through, and a reload may have raised it since, so that no count is lost.
func (l *Logger) writeMainSummary(k mainKey, n int, overflow bool) {
	r := slog.NewRecord(l.clock.Now(), k.level, k.text+summaryCount(n, overflow), 0)
	_ = l.slog.Handler().Handle(context.Background(), r)
}

// serverErrorWriter routes http.Server.ErrorLog lines: accept errors and
// handler panics go to the main log at error, errors of a client's connection
// go to the access log, and anything else, such as the report of a handler that
// misuses the response, goes to the main log at debug.
type serverErrorWriter struct {
	l     *Logger
	route string
}

// Every message is classified as it is, and what it quotes is replaced before
// it is logged, see quoted.Redact.
func (w serverErrorWriter) Write(p []byte) (int, error) {
	msg := strings.TrimSuffix(string(p), "\n")
	switch {
	case isPanic(msg):
		w.l.logPanic(msg)
	case isAcceptError(msg):
		w.l.logAcceptError(quoted.Redact(msg))
	default:
		client, errMsg, kind, ok := parseServerError(msg)
		if !ok {
			msg = quoted.Redact(msg)
			w.l.logRepeated(w.l.noisyAgg, slog.LevelDebug, libraryKey(msg), msg, maxStdlibKey)
			break
		}
		w.l.Access(AccessRecord{
			Client: client,
			Route:  w.route,
			Err:    NewEvent(kind, "", quoted.Redact(errMsg)),
		})
	}
	return len(p), nil
}

// logPanic logs the report of a panic in a handler at the error level. The
// value of the panic may be what a peer sent, so what it quotes is replaced.
// The stack that follows is as it is.
func (l *Logger) logPanic(msg string) {
	l.logf(slog.LevelError, "%s", redactBeforeStack(msg))
}

// logAcceptError logs a failure to accept connections, which net/http repeats
// as often as every few milliseconds while it lasts. Failures that differ only
// in the delay before the next attempt are the same event.
func (l *Logger) logAcceptError(msg string) {
	key := msg
	if i := strings.LastIndex(msg, "; retrying in "); i >= 0 {
		key = msg[:i]
	}
	l.logRepeated(l.acceptAgg, slog.LevelError, key, msg, maxStdlibKey)
}

// parseServerError recognizes the messages about the connection of a client,
// and reports ok=false for any other message.
func parseServerError(msg string) (client, errMsg string, kind Kind, ok bool) {
	if rest, ok := strings.CutPrefix(msg, "http: TLS handshake error from "); ok {
		if addr, reason, ok := strings.Cut(rest, ": "); ok {
			return addr, "TLS handshake error: " + reason, KindTLSHandshake, true
		}
	}
	if rest, ok := strings.CutPrefix(msg, "http2: server: error reading preface from client "); ok {
		if addr, reason, ok := strings.Cut(rest, ": "); ok {
			return addr, "HTTP/2 preface error: " + reason, KindHTTP2Preface, true
		}
	}
	if rest, ok := strings.CutPrefix(msg, "http2: server connection error from "); ok {
		if addr, reason, ok := strings.Cut(rest, ": "); ok {
			return addr, "http2: server connection error: " + reason, KindHTTP2ConnError, true
		}
	}
	if addr, ok := strings.CutPrefix(msg, "timeout waiting for SETTINGS frames from "); ok {
		return addr, "timeout waiting for SETTINGS frames", KindSettingsTimeout, true
	}
	if strings.HasPrefix(msg, "http2: received GOAWAY") {
		return "", msg, KindGoAway, true
	}
	return "", "", kindNone, false
}

// frameLength is the length of a frame in the text of an HTTP/2 error, such as
// "[FrameHeader GOAWAY len=19]", which differs between events that are the same.
var frameLength = regexp.MustCompile(`\blen=\d+`)

// libraryKey is the key that tells apart the events of a message from a
// library: the message without what differs between repeats of the same event.
func libraryKey(msg string) string { return frameLength.ReplaceAllString(msg, "len=N") }

// stdlibWriter receives the lines of a standard logger. Like serverErrorWriter,
// it classifies a message as it is and replaces what it quotes before it logs.
type stdlibWriter struct{ l *Logger }

func (w stdlibWriter) Write(p []byte) (int, error) {
	msg := strings.TrimSuffix(string(p), "\n")
	switch {
	case isPanic(msg):
		w.l.logPanic(msg)
	case isAcceptError(msg):
		w.l.logAcceptError(quoted.Redact(msg))
	default:
		msg = quoted.Redact(msg)
		w.l.logRepeated(w.l.noisyAgg, slog.LevelDebug, libraryKey(msg), msg, maxStdlibKey)
	}
	return len(p), nil
}

// The standard library starts the lines about a panic and about a failure to
// accept with these.
const (
	panicPrefix       = "http: panic serving "
	http2PanicPrefix  = "http2: panic serving "
	acceptErrorPrefix = "http: Accept error"
)

func isPanic(msg string) bool {
	return strings.HasPrefix(msg, panicPrefix) || strings.HasPrefix(msg, http2PanicPrefix)
}

func isAcceptError(msg string) bool { return strings.HasPrefix(msg, acceptErrorPrefix) }

// AccessRecord describes one finished request.
type AccessRecord struct {
	// Client is the address of the client, empty if there is none.
	Client string
	// User is the authenticated proxy user, empty if there is none.
	User string
	// Request is the request line without credentials, such as
	// "GET http://example.com/ HTTP/1.1".
	Request string
	// Status is the response status, 0 if no response was sent.
	Status int
	// Sent and Received count the bytes sent to and received from the client.
	Sent, Received int64
	Duration       time.Duration
	// Route is "(direct)" or the name of the upstream, empty if undefined.
	Route string
	// Err is why the request failed, if it did. If it is an Event, the line is
	// aggregated with those of the same event.
	Err error
}

// Access writes the access log line of a finished request if the access log
// is enabled. If r.Err is an Event, the line is aggregated, see Event.
func (l *Logger) Access(r AccessRecord) {
	if !l.AccessEnabled() {
		return
	}
	var ev *Event
	if r.Err != nil && errors.As(r.Err, &ev) && ev.Kind != kindNone {
		key := accessKey{client: clientPrefix(r.Client), route: r.Route, kind: ev.Kind, status: r.Status, detail: ev.Detail}
		l.accessAgg.event(key, func() { l.writeAccess(r) })
		return
	}
	l.writeAccess(r)
}

// AccessAfterOpen writes the access log line of a finished request whose open
// line AccessOpen wrote. It writes the line even if a reload has disabled the
// access log since, so that every open line has its closing line.
func (l *Logger) AccessAfterOpen(r AccessRecord) {
	if l != nil {
		l.writeAccess(r)
	}
}

func (l *Logger) writeAccess(r AccessRecord) {
	b := time.Now().AppendFormat(nil, timeFormat)
	b = append(b, ' ')
	b = r.appendFields(b)
	b = append(b, fmt.Sprintf(" sent=%d received=%d duration=%s", r.Sent, r.Received, r.Duration.Round(time.Millisecond))...)
	b = append(b, " route="...)
	b = append(b, routeLabel(r.Route)...)
	if r.Err != nil {
		b = append(b, " error="...)
		b = appendQuoted(b, r.Err.Error(), maxErrorField)
	}
	b = append(b, '\n')
	_, _ = l.acc.Write(b)
}

// writeAccessSummary writes the summary of the events of a window in the access
// log, even if a reload has disabled the access log since they were counted, so
// that no count is lost. It has no sent, received, or duration, and a dash for what differs
// between the events.
func (l *Logger) writeAccessSummary(k accessKey, n int, overflow bool) {
	b := l.clock.Now().AppendFormat(nil, timeFormat)
	b = append(b, ' ')
	switch {
	case overflow:
		b = append(b, "(other_clients)"...)
	case k.client.IsValid():
		if k.client.Addr().Is4() {
			b = append(b, k.client.Addr().String()...)
		} else {
			b = append(b, k.client.String()...)
		}
	default:
		b = append(b, '-')
	}
	b = append(b, " - - "...)
	if k.status == 0 {
		b = append(b, '-')
	} else {
		b = strconv.AppendInt(b, int64(k.status), 10)
	}
	b = append(b, " route="...)
	b = append(b, routeLabel(k.route)...)
	b = append(b, " error="...)
	b = appendQuoted(b, k.kind.text(k.detail), maxErrorField)
	b = append(b, summaryCount(n, overflow)...)
	b = append(b, '\n')
	_, _ = l.acc.Write(b)
}

// AccessOpen writes the access log line of a request that is still running,
// if the access log is enabled, and reports whether it did. Only the client,
// user, request, status, and route of r are used. The caller must then write
// the line of the finished request with AccessAfterOpen.
func (l *Logger) AccessOpen(r AccessRecord) bool {
	if !l.AccessEnabled() {
		return false
	}
	b := time.Now().AppendFormat(nil, timeFormat)
	b = append(b, ' ')
	b = r.appendFields(b)
	b = append(b, " open route="...)
	b = append(b, routeLabel(r.Route)...)
	b = append(b, '\n')
	_, _ = l.acc.Write(b)
	return true
}

// RequestLine returns the request line as the client sent it, without any
// password in the target: the text of the target is the client's, and only a
// password is replaced, with "xxxxx". That covers a URL with a scheme, the
// authority of a CONNECT, "user:pass@host:port", which Go does not parse as a
// URL with a scheme, or at all over HTTP/2, and any other target that has the
// shape of user information in front of a host, see redactTarget.
func RequestLine(r *http.Request) string {
	target := r.RequestURI
	if target == "" && r.URL != nil && r.URL.User != nil {
		// A request that was not read from a connection.
		target = r.URL.String()
	}
	return r.Method + " " + redactTarget(target) + " " + r.Proto
}

// redactTarget replaces the password in the user information of a request
// target, whatever its form, such as "http://alice:secret@example.com/",
// "alice:secret@example.com:443", "//alice:secret@example.com/",
// "alice:secret@example.com:80", or "http:alice:secret@example.com/". The user
// information is in the part that looks like an authority: after an optional
// "scheme:" and an optional "//", up to the first "/", "?" or "#". It ends at
// the last "@" of that part, and the password starts at its first ":". A target
// without such a part, such as "/users/a@b" or "/x?u=a:b@c", is returned as it
// is.
//
// "alice:secret@example.com" starts like a scheme and a path, so a target is
// read with and without a scheme. Where the reading is not certain, as for
// "alice:s3cret:part2@example.com", the one that finds the password earliest is
// used: more is redacted, never less.
func redactTarget(s string) string {
	start, at := -1, 0
	consider := func(from int) {
		rest := s[from:]
		if strings.HasPrefix(rest, "//") {
			from += 2
			rest = rest[2:]
		}
		end := strings.IndexAny(rest, "/?#")
		if end < 0 {
			end = len(rest)
		}
		authority := rest[:end]
		last := strings.LastIndexByte(authority, '@')
		if last < 0 {
			return
		}
		colon := strings.IndexByte(authority[:last], ':')
		if colon < 0 {
			return
		}
		if password := from + colon + 1; start < 0 || password < start {
			start, at = password, from+last
		}
	}
	consider(0)
	if i := strings.IndexByte(s, ':'); i > 0 && isScheme(s[:i]) {
		consider(i + 1)
	}
	if start < 0 {
		return s
	}
	return s[:start] + "xxxxx" + s[at:]
}

// isScheme reports whether s can be the scheme of a URL.
func isScheme(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case i > 0 && (c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.'):
		default:
			return false
		}
	}
	return s != ""
}

// appendFields appends the client, user, request line, and status. The text
// that a peer controls is escaped and capped, see appendCapped.
func (r AccessRecord) appendFields(b []byte) []byte {
	b = appendOrDash(b, r.Client)
	b = append(b, ' ')
	b = appendOrDash(b, r.User)
	b = append(b, ' ')
	if r.Request == "" {
		b = append(b, '-')
	} else {
		b = appendQuoted(b, r.Request, maxRequestField)
	}
	b = append(b, ' ')
	if r.Status == 0 {
		return append(b, '-')
	}
	return strconv.AppendInt(b, int64(r.Status), 10)
}

func appendOrDash(b []byte, s string) []byte {
	if s == "" {
		return append(b, '-')
	}
	return appendField(b, s)
}

func routeLabel(s string) string {
	if s == "" {
		return "(undef)"
	}
	return s
}

func openFiles(cfg Config) (mainFile, accessFile *os.File, err error) {
	if mainFile, err = openFile("log.file", cfg.File); err != nil {
		return nil, nil, err
	}
	if accessFile, err = openFile("log.access.file", cfg.Access.File); err != nil {
		if mainFile != nil {
			mainFile.Close()
		}
		return nil, nil, err
	}
	return mainFile, accessFile, nil
}

func openFile(field, path string) (*os.File, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, configfile.At(field, err)
	}
	return f, nil
}

// output is a destination that can be switched to a reopened file while
// other goroutines write to it.
type output struct {
	stderr io.Writer
	mu     sync.Mutex
	w      io.Writer
	file   *os.File
}

func newOutput(stderr io.Writer, file *os.File) *output {
	o := &output{stderr: stderr}
	o.setLocked(file)
	return o
}

func (o *output) setLocked(file *os.File) {
	o.file = file
	if file != nil {
		o.w = file
	} else {
		o.w = o.stderr
	}
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.w.Write(p)
}

// swap makes file the destination, where nil means stderr, and closes the
// file it replaces.
func (o *output) swap(file *os.File) {
	o.mu.Lock()
	defer o.mu.Unlock()
	old := o.file
	o.setLocked(file)
	if old != nil {
		old.Close()
	}
}

func (o *output) close() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.w = io.Discard
	if o.file == nil {
		return nil
	}
	err := o.file.Close()
	o.file = nil
	return err
}

// handler formats main log records.
type handler struct {
	out    *output
	level  *slog.LevelVar
	prefix string // pre-formatted attributes
	group  string
}

func (h *handler) Enabled(_ context.Context, level slog.Level) bool { return level >= h.level.Level() }

func (h *handler) Handle(_ context.Context, r slog.Record) error {
	b := r.Time.AppendFormat(make([]byte, 0, 128), timeFormat)
	b = append(b, " ["...)
	b = append(b, levelName(r.Level)...)
	b = append(b, "] "...)
	b = appendText(b, r.Message)
	b = append(b, h.prefix...)
	r.Attrs(func(a slog.Attr) bool {
		b = appendAttr(b, h.group, a)
		return true
	})
	b = append(b, '\n')
	_, err := h.out.Write(b)
	return err
}

func (h *handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	c := *h
	b := []byte(h.prefix)
	for _, a := range attrs {
		b = appendAttr(b, h.group, a)
	}
	c.prefix = string(b)
	return &c
}

func (h *handler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	c := *h
	c.group = h.group + name + "."
	return &c
}

func appendAttr(b []byte, group string, a slog.Attr) []byte {
	a.Value = a.Value.Resolve()
	if a.Equal(slog.Attr{}) {
		return b
	}
	if a.Value.Kind() == slog.KindGroup {
		if a.Key != "" {
			group += a.Key + "."
		}
		for _, member := range a.Value.Group() {
			b = appendAttr(b, group, member)
		}
		return b
	}
	b = append(b, ' ')
	b = append(b, group...)
	b = append(b, a.Key...)
	b = append(b, '=')
	text := a.Value.String()
	if text == "" || strings.ContainsAny(text, " \"=") || strings.IndexFunc(text, func(r rune) bool { return r < ' ' || r == 0x7f }) >= 0 {
		return strconv.AppendQuoteToASCII(b, text)
	}
	return append(b, text...)
}
