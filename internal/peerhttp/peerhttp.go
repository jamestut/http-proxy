// Package peerhttp reads and describes what a peer sends in reply to a request
// that this program made, so that a peer cannot make the program buffer or log
// more than it should.
package peerhttp

import (
	"bufio"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"strconv"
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

// isIOError reports whether err is a failure of the connection, and not of the
// parser.
func isIOError(err error) bool {
	var netErr net.Error
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.ErrClosedPipe) ||
		errors.Is(err, net.ErrClosed) || errors.As(err, &netErr)
}

// ReadConnectResponse reads the reply to a CONNECT request that was written to
// conn. The status line and headers may be at most MaxHeaderBytes long, or the
// error is ErrHeadersTooLarge. The returned reader holds what was read past
// the headers, which belongs to the tunnel, and reads from conn without limit.
// An error of the connection is returned as it is, and a reply that is not valid
// HTTP is ErrMalformedResponse.
func ReadConnectResponse(conn net.Conn, req *http.Request) (*http.Response, *bufio.Reader, error) {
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
