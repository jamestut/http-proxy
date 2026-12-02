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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"http-proxy/internal/configfile"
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

	mu     sync.Mutex // serializes Reload and Close, and guards cfg and closed
	cfg    Config
	closed bool
}

// Open opens the logs described by cfg. Output without a file goes to stderr.
func Open(cfg Config, stderr io.Writer) (*Logger, error) {
	mainFile, accessFile, err := openFiles(cfg)
	if err != nil {
		return nil, err
	}
	l := &Logger{cfg: cfg, main: newOutput(stderr, mainFile), acc: newOutput(stderr, accessFile)}
	l.level.Set(cfg.Level)
	l.access.Store(cfg.Access.Enabled)
	l.slog = slog.New(&handler{out: l.main, level: &l.level})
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

// Close closes the log files. Later messages are discarded.
func (l *Logger) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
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
// and handler panics go to the main log at the error level; per-connection
// errors such as TLS handshake failures go to the access log.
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

// RedirectStdlib makes the standard log package write to l, for libraries
// that log through it. It returns a function that restores the previous
// output and flags.
//
// Standard library and library messages are mostly noise from clients, such
// as TLS handshake failures, so they are logged at the debug level. The
// exceptions are a panic in a handler and a failure to accept connections,
// which are logged at the error level.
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

// serverErrorWriter routes http.Server.ErrorLog lines: accept errors and
// handler panics go to the main log at error, and connection errors go to the
// access log.
type serverErrorWriter struct {
	l     *Logger
	route string
}

func (w serverErrorWriter) Write(p []byte) (int, error) {
	msg := strings.TrimSuffix(string(p), "\n")
	if stdlibLevel(msg) == slog.LevelError {
		w.l.logf(slog.LevelError, "%s", msg)
		return len(p), nil
	}
	client, errMsg := parseServerError(msg)
	w.l.Access(AccessRecord{
		Client: client,
		Route:  w.route,
		Err:    errors.New(errMsg),
	})
	return len(p), nil
}

func parseServerError(msg string) (client, errMsg string) {
	if rest, ok := strings.CutPrefix(msg, "http: TLS handshake error from "); ok {
		if addr, reason, ok := strings.Cut(rest, ": "); ok {
			return addr, "TLS handshake error: " + reason
		}
	}
	if rest, ok := strings.CutPrefix(msg, "http2: server: error reading preface from client "); ok {
		if addr, reason, ok := strings.Cut(rest, ": "); ok {
			return addr, "HTTP/2 preface error: " + reason
		}
	}
	return "", msg
}

// stdlibWriter receives the lines of a standard logger.
type stdlibWriter struct{ l *Logger }

func (w stdlibWriter) Write(p []byte) (int, error) {
	msg := strings.TrimSuffix(string(p), "\n")
	w.l.logf(stdlibLevel(msg), "%s", msg)
	return len(p), nil
}

// stdlibLevel classifies a message from the standard library by its text.
func stdlibLevel(msg string) slog.Level {
	if strings.Contains(msg, " panic serving ") || strings.HasPrefix(msg, "http: Accept error") {
		return slog.LevelError
	}
	return slog.LevelDebug
}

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
	// Err is why the request failed, if it did.
	Err error
}

// Access writes the access log line of a finished request if the access log
// is enabled.
func (l *Logger) Access(r AccessRecord) {
	if l.AccessEnabled() {
		l.writeAccess(r)
	}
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
		b = strconv.AppendQuoteToASCII(b, r.Err.Error())
	}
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
// password in the URL.
func RequestLine(r *http.Request) string {
	target := r.RequestURI
	if r.URL != nil && r.URL.User != nil && r.URL.Scheme != "" {
		target = r.URL.Redacted()
	}
	return r.Method + " " + target + " " + r.Proto
}

// appendFields appends the client, user, request line, and status.
func (r AccessRecord) appendFields(b []byte) []byte {
	b = append(b, dash(r.Client)...)
	b = append(b, ' ')
	b = append(b, dash(r.User)...)
	b = append(b, ' ')
	if r.Request == "" {
		b = append(b, '-')
	} else {
		b = strconv.AppendQuoteToASCII(b, r.Request)
	}
	b = append(b, ' ')
	if r.Status == 0 {
		return append(b, '-')
	}
	return strconv.AppendInt(b, int64(r.Status), 10)
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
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

// appendText appends a message on a single line. Control characters, which
// could otherwise forge log lines, are escaped.
func appendText(b []byte, s string) []byte {
	for _, r := range s {
		switch {
		case r == '\n':
			b = append(b, `\n`...)
		case r == '\r':
			b = append(b, `\r`...)
		case r == '\t':
			b = append(b, `\t`...)
		case r < ' ' || r == 0x7f:
			b = fmt.Appendf(b, `\x%02x`, r)
		default:
			b = append(b, string(r)...)
		}
	}
	return b
}
