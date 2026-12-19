// Package peerhttp reads and describes what a peer sends in reply to a request
// that this program made, so that a peer cannot make the program buffer or log
// more than it should.
package peerhttp

import (
	"bufio"
	"context"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/net/http2"

	"http-proxy/internal/quoted"
)

// MaxHeaderBytes is the most that a peer may send of the headers of an HTTP
// message, or of the status line and headers of a reply, and the largest
// header list that an HTTP/2 connection accepts.
const MaxHeaderBytes = 64 << 10

// ErrHeadersTooLarge reports a reply whose status line and headers are longer
// than MaxHeaderBytes.
var ErrHeadersTooLarge = errors.New("response headers larger than 64 KiB")

// ErrMalformedResponse reports a reply that is not valid HTTP. The errors of
// the parser quote what the peer sent, which would make every failure look
// different in a log.
var ErrMalformedResponse = errors.New("malformed HTTP response")

// TransportError returns the error of a request that http.Transport made, as
// the log should have it. It is for an error that is not one of the dial and
// not one of the request body, which the caller passes on as they are. w is
// the connection that the request used, or nil if there was none.
//
// An error is told apart by how it arose, not by its text, which a peer can
// influence:
//   - An error of the connection, which is the one that w recorded or one that
//     wraps it, is returned as it is, with what a peer can put in it removed,
//     see ConnError.
//   - An error before any reply bytes, such as a failure to write the request,
//     is that of RequestError.
//   - If the transport read as many bytes as it allows for the status line and
//     headers, MaxHeaderBytes, the error is ErrHeadersTooLarge.
//   - Any other error is that of ReplyError: the reply could not be parsed.
func TransportError(err error, w *ReplyWatch) error {
	if kept, ok := w.connError(err); ok {
		return kept
	}
	read := w.BytesRead()
	switch {
	case read <= 0:
		return RequestError(err)
	case read >= MaxHeaderBytes && !isCanceled(err):
		return ErrHeadersTooLarge
	}
	return ReplyError(err, w)
}

// ReplyError returns the error of reading a reply, or its body, for the log. A
// failure of the connection, as for TransportError, or a canceled request, is
// returned as it is, and any other is ErrMalformedResponse, because the text of
// the parser's errors quotes what the peer sent.
func ReplyError(err error, w *ReplyWatch) error {
	if kept, ok := w.connError(err); ok {
		return kept
	}
	if isIOError(err) || isCanceled(err) {
		return ConnError(err)
	}
	return ErrMalformedResponse
}

func isCanceled(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// ConnError returns err without what a peer put in it. The errors of an HTTP/2
// connection quote the debug data of a GOAWAY frame and the cause of a stream
// error, which can be a header that the peer sent. That holds for the errors of
// golang.org/x/net/http2 and for those of the copy of it in net/http, so it
// does not depend on which one a transport uses. Other errors are returned as
// they are.
func ConnError(err error) error {
	var goAway http2.GoAwayError
	if errors.As(err, &goAway) {
		goAway.DebugData = ""
		return goAway
	}
	var stream http2.StreamError
	if errors.As(err, &stream) {
		stream.Cause = nil
		return stream
	}
	if bundled, ok := bundledGoAway(err); ok {
		return bundled
	}
	return err
}

// bundledGoAway finds the GOAWAY error of the HTTP/2 in net/http in the chain
// of err, which has no name that this package can use, and returns it without
// its debug data. It tells the type by its package and name, and gives the
// error back unchanged if it does not have the fields that it expects.
func bundledGoAway(err error) (error, bool) {
	for ; err != nil; err = errors.Unwrap(err) {
		t := reflect.TypeOf(err)
		if t.Kind() != reflect.Struct || t.PkgPath() != "net/http" || t.Name() != "http2GoAwayError" {
			continue
		}
		field, ok := t.FieldByName("DebugData")
		if !ok || field.Type.Kind() != reflect.String {
			return err, false
		}
		copied := reflect.New(t).Elem()
		copied.Set(reflect.ValueOf(err))
		copied.FieldByName("DebugData").SetString("")
		stripped, ok := copied.Interface().(error)
		return stripped, ok
	}
	return nil, false
}

// RequestError returns the error of a request that failed on its way to the
// destination, for the log: of reading its body, or of writing it. The request
// is a peer's too: the errors quote what it sent, such as a trailer without a
// colon or a header name that is not valid, so what the text quotes is
// replaced, see quoted.Redact. A message without quotes, such as "invalid byte
// in chunk length", is returned as it is.
func RequestError(err error) error {
	err = ConnError(err)
	if text := err.Error(); strings.Contains(text, `"`) {
		return errors.New(quoted.Redact(text))
	}
	return err
}

// Caused reports whether err is cause or wraps it, in the way that a
// connection's error is told, see ReplyWatch, which does not panic on an error
// that cannot be compared.
func Caused(err, cause error) bool { return isOrWraps(err, cause) }

// ReplyWatch is a net.Conn that counts the bytes read from it, and keeps the
// first error of a read other than the end of the stream. A reply that ends
// with that error failed because of the connection, not because of what the
// peer sent.
type ReplyWatch struct {
	net.Conn
	read atomic.Int64
	mu   sync.Mutex
	err  error
}

// Read implements net.Conn.
func (c *ReplyWatch) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.read.Add(int64(n))
	if err != nil && err != io.EOF {
		c.mu.Lock()
		if c.err == nil {
			c.err = err
		}
		c.mu.Unlock()
	}
	return n, err
}

// BytesRead is how many bytes have been read. It is 0 for a nil w.
func (c *ReplyWatch) BytesRead() int64 {
	if c == nil {
		return 0
	}
	return c.read.Load()
}

func sameError(a, b error) bool {
	if a == nil || b == nil {
		return a == b
	}
	va, vb := reflect.ValueOf(a), reflect.ValueOf(b)
	if va.Type() != vb.Type() {
		return false
	}
	if va.Kind() == reflect.Pointer {
		return va.Pointer() == vb.Pointer()
	}
	return reflect.DeepEqual(a, b)
}

// connError reports whether err is the error that a read of the connection
// returned, or wraps it, and if so returns it as ConnError does.
func (c *ReplyWatch) connError(err error) (error, bool) {
	if c == nil {
		return nil, false
	}
	c.mu.Lock()
	readErr := c.err
	c.mu.Unlock()
	if readErr == nil || !isOrWraps(err, readErr) {
		return nil, false
	}
	return ConnError(err), true
}

// isOrWraps reports whether err is target or wraps it. Errors are compared
// without what a peer put in them, see ConnError. Pointers are the same error
// if they are the same pointer, and other values if they are deeply equal, as
// reflect.DeepEqual says, which cannot panic on an error that is not
// comparable, as an HTTP/2 stream error with such a cause is.
func isOrWraps(err, target error) bool {
	if target == nil {
		return false
	}
	want := ConnError(target)
	for err != nil {
		if sameError(ConnError(err), want) {
			return true
		}
		switch e := err.(type) {
		case interface{ Unwrap() error }:
			err = e.Unwrap()
		case interface{ Unwrap() []error }:
			for _, inner := range e.Unwrap() {
				if isOrWraps(inner, target) {
					return true
				}
			}
			return false
		default:
			return false
		}
	}
	return false
}

// isIOError reports whether err is a failure of the connection, and not of the
// parser.
func isIOError(err error) bool {
	var netErr net.Error
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.ErrClosedPipe) ||
		errors.Is(err, net.ErrClosed) || errors.As(err, &netErr)
}

// ReadResponse reads the reply to a request that was written to conn, and that
// asks for the connection to carry something else afterwards: a CONNECT request
// or one with an Upgrade header. The status line and headers may be at most
// MaxHeaderBytes long, or the error is ErrHeadersTooLarge. The returned reader
// holds what was read past the headers, which belongs to the tunnel, and reads
// from conn without limit.
// An error of the connection is returned as it is, and a reply that is not valid
// HTTP is ErrMalformedResponse.
func ReadResponse(conn net.Conn, req *http.Request) (*http.Response, *bufio.Reader, error) {
	limit := &headerLimit{r: conn, n: MaxHeaderBytes}
	reader := bufio.NewReader(limit)
	resp, err := http.ReadResponse(reader, req)
	if limit.exceeded {
		return nil, nil, ErrHeadersTooLarge
	}
	if err != nil {
		if !isIOError(err) {
			return nil, nil, ErrMalformedResponse
		}
		return nil, nil, err
	}
	limit.n = math.MaxInt64
	return resp, reader, nil
}

// headerLimit reads at most n bytes, and records whether a read was refused
// for that reason.
type headerLimit struct {
	r        io.Reader
	n        int64
	exceeded bool
}

func (l *headerLimit) Read(p []byte) (int, error) {
	if l.n <= 0 {
		l.exceeded = true
		return 0, ErrHeadersTooLarge
	}
	if int64(len(p)) > l.n {
		p = p[:l.n]
	}
	n, err := l.r.Read(p)
	l.n -= int64(n)
	return n, err
}

// Status describes a status code for a log line or an error, such as "401
// Unauthorized". It does not use the reason phrase of the reply, which the
// peer can fill with anything.
func Status(code int) string {
	text := http.StatusText(code)
	if text == "" {
		return strconv.Itoa(code)
	}
	return strconv.Itoa(code) + " " + text
}
