package peerhttp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"http-proxy/internal/peerhttp/peertest"
)

func TestStatus(t *testing.T) {
	for code, want := range map[int]string{200: "200 OK", 401: "401 Unauthorized", 407: "407 Proxy Authentication Required", 299: "299", 999: "999"} {
		if got := Status(code); got != want {
			t.Errorf("Status(%d) = %q, want %q", code, got, want)
		}
	}
}

func TestReadConnectResponseKeepsTheTunnelData(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	tunnel := bytes.Repeat([]byte("tunnel data "), 20000)
	go func() {
		defer server.Close()
		io.WriteString(server, "HTTP/1.1 200 Connection Established\r\nX-A: b\r\n\r\n")
		server.Write(tunnel)
	}()
	req := &http.Request{Method: http.MethodConnect}
	resp, reader, err := ReadConnectResponse(client, req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("response %v, error %v", resp, err)
	}
	got, err := io.ReadAll(reader)
	if err != nil || !bytes.Equal(got, tunnel) {
		t.Errorf("read %d of %d bytes of tunnel data: %v", len(got), len(tunnel), err)
	}
}

func TestReadConnectResponseRefusesLargeHeaders(t *testing.T) {
	for name, reply := range map[string]string{
		"header":      "HTTP/1.1 200 OK\r\nX: " + strings.Repeat("a", MaxHeaderBytes) + "\r\n\r\n",
		"status line": "HTTP/1.1 200 " + strings.Repeat("a", MaxHeaderBytes),
	} {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			io.WriteString(server, reply)
		}()
		if _, _, err := ReadConnectResponse(client, &http.Request{Method: http.MethodConnect}); !errors.Is(err, ErrHeadersTooLarge) {
			t.Errorf("%s: error = %v", name, err)
		}
		client.Close()
	}
}

func TestReadConnectResponseHeaderLimitIsExact(t *testing.T) {
	// A reply whose status line and headers are exactly the limit, or one
	// byte more, followed at once by tunnel data in the same write.
	pad := func(total int) string {
		const head = "HTTP/1.1 200 OK\r\nX: "
		const tail = "\r\n\r\n"
		return head + strings.Repeat("a", total-len(head)-len(tail)) + tail
	}
	for _, tc := range []struct {
		size int
		fits bool
	}{{MaxHeaderBytes - 1, true}, {MaxHeaderBytes, true}, {MaxHeaderBytes + 1, false}} {
		client, server := net.Pipe()
		headers := pad(tc.size)
		go func() {
			defer server.Close()
			io.WriteString(server, headers+"tunnel bytes right behind")
		}()
		resp, reader, err := ReadConnectResponse(client, &http.Request{Method: http.MethodConnect})
		switch {
		case tc.fits && err != nil:
			t.Errorf("%d bytes of headers: %v", tc.size, err)
		case tc.fits:
			if rest, _ := io.ReadAll(reader); string(rest) != "tunnel bytes right behind" {
				t.Errorf("%d bytes of headers: tunnel data = %q", tc.size, rest)
			}
			_ = resp
		case !errors.Is(err, ErrHeadersTooLarge):
			t.Errorf("%d bytes of headers: error = %v", tc.size, err)
		}
		client.Close()
	}
}

func TestReadConnectResponseHidesWhatThePeerSent(t *testing.T) {
	for name, reply := range map[string]string{
		"not http":      "SSH-2.0-OpenSSH_9.6 " + strings.Repeat("x", 500) + "\r\n",
		"status code":   "HTTP/1.1 4x1 " + strings.Repeat("y", 500) + "\r\n\r\n",
		"version":       "HTTP/x.y 200 OK\r\n\r\n",
		"mime header":   "HTTP/1.1 200 OK\r\nbad header " + strings.Repeat("z", 500) + "\r\n\r\n",
		"empty status":  "HTTP/1.1\r\n\r\n",
		"bare newlines": "\n\n\n\n",
	} {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			io.WriteString(server, reply)
		}()
		_, _, err := ReadConnectResponse(client, &http.Request{Method: http.MethodConnect})
		if err != ErrMalformedResponse || err.Error() != "malformed HTTP response" {
			t.Errorf("%s: error = %v", name, err)
		}
		client.Close()
	}
	// Failures of the connection keep their own errors.
	client, server := net.Pipe()
	server.Close()
	if _, _, err := ReadConnectResponse(client, &http.Request{Method: http.MethodConnect}); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("closed connection: error = %v", err)
	}
	client, server = net.Pipe()
	go func() { io.WriteString(server, "HTTP/1.1 200 OK\r\nX: "); server.Close() }()
	if _, _, err := ReadConnectResponse(client, &http.Request{Method: http.MethodConnect}); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("cut reply: error = %v", err)
	}
	client, server = net.Pipe()
	defer client.Close()
	defer server.Close()
	client.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	if _, _, err := ReadConnectResponse(client, &http.Request{Method: http.MethodConnect}); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("timeout: error = %v", err)
	}
}

// watchWith returns a ReplyWatch that has read n bytes and then got err.
func watchWith(t *testing.T, n int, err error) *ReplyWatch {
	t.Helper()
	w := &ReplyWatch{Conn: &scriptedConn{data: make([]byte, n), err: err}}
	buf := make([]byte, n+1)
	for {
		if _, rerr := w.Read(buf); rerr != nil {
			return w
		}
	}
}

// scriptedConn returns data and then err.
type scriptedConn struct {
	net.Conn
	data []byte
	err  error
}

func (c *scriptedConn) Read(p []byte) (int, error) {
	if len(c.data) == 0 {
		return 0, c.err
	}
	n := copy(p, c.data)
	c.data = c.data[n:]
	return n, nil
}

func TestTransportError(t *testing.T) {
	wrapped := fmt.Errorf("net/http: HTTP/1.x transport connection broken: %w", io.ErrUnexpectedEOF)
	for _, tc := range []struct {
		name string
		err  error
		read int
		conn error // what the connection returned after the bytes
		want error
	}{
		{"headers over the limit", errors.New("net/http: server response headers exceeded 65536 bytes; aborted"), MaxHeaderBytes, io.EOF, ErrHeadersTooLarge},
		{"read limit reached", errors.New("read limit of 65536 bytes exhausted"), MaxHeaderBytes, io.EOF, ErrHeadersTooLarge},
		{"the text of the limit is not the limit", errors.New("net/http: server response headers exceeded 65536 bytes; aborted"), 30, io.EOF, ErrMalformedResponse},
		{"malformed reply", fmt.Errorf("net/http: HTTP/1.x transport connection broken: malformed HTTP response %q", "secret"), 30, io.EOF, ErrMalformedResponse},
		{"malformed header", fmt.Errorf("net/http: HTTP/1.x transport connection broken: %w", textproto.ProtocolError(`malformed MIME header: missing colon: "secret"`)), 30, io.EOF, ErrMalformedResponse},
		{"bad length", fmt.Errorf("net/http: HTTP/1.x transport connection broken: %w", errors.New(`bad Content-Length "secret"`)), 30, io.EOF, ErrMalformedResponse},
		{"end of the reply", wrapped, 30, io.EOF, wrapped},
		{"canceled", context.Canceled, 30, io.EOF, context.Canceled},
		{"canceled at the limit", context.Canceled, MaxHeaderBytes, io.EOF, context.Canceled},
		{"no reply yet", io.ErrClosedPipe, 0, io.EOF, io.ErrClosedPipe},
		{"no reply yet, other error", errors.New("write tcp: broken pipe"), 0, io.EOF, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := TransportError(tc.err, watchWith(t, tc.read, tc.conn))
			want := tc.want
			if want == nil {
				want = tc.err
			}
			if got != want {
				t.Errorf("TransportError(%v, %d) = %v, want %v", tc.err, tc.read, got, want)
			}
			if strings.Contains(got.Error(), "secret") {
				t.Errorf("the error has what the peer sent: %v", got)
			}
		})
	}
}

// What the connection itself returned is not what the peer sent, however the
// error is worded.
func TestConnectionErrorsKeepTheirText(t *testing.T) {
	for _, connErr := range []error{
		http2.StreamError{StreamID: 1, Code: http2.ErrCodeInternal, Cause: errors.New("received from peer")},
		errors.New("http2: client connection force closed via ClientConn.Close"),
		errors.New("client disconnected"),
		errors.New("unusual failure"),
	} {
		for _, wrapped := range []bool{false, true} {
			for _, read := range []int{10, MaxHeaderBytes} {
				err := connErr
				if wrapped {
					err = fmt.Errorf("net/http: HTTP/1.x transport connection broken: %w", connErr)
				}
				w := watchWith(t, read, connErr)
				for name, got := range map[string]error{"TransportError": TransportError(err, w), "ReplyError": ReplyError(err, w)} {
					if got.Error() == ErrMalformedResponse.Error() || got.Error() == ErrHeadersTooLarge.Error() {
						t.Errorf("%s(%v, read %d) = %v, want the error of the connection", name, err, read, got)
					}
				}
			}
		}
	}
	// A stream error whose cause cannot be compared is still the error of the
	// connection, however it is wrapped.
	uncomparable := http2.StreamError{StreamID: 1, Code: http2.ErrCodeProtocol, Cause: uncomparableError{[]string{"secret"}}}
	for _, err := range []error{uncomparable, fmt.Errorf("broken: %w", uncomparable)} {
		w := watchWith(t, 10, uncomparable)
		got := ReplyError(err, w)
		if got == ErrMalformedResponse || strings.Contains(got.Error(), "secret") {
			t.Errorf("ReplyError(%v) = %v, want the stream error without its cause", err, got)
		}
	}
	// A parse error is not made an error of the connection by an earlier one
	// that is another.
	w := watchWith(t, 10, errors.New("client disconnected"))
	if got := ReplyError(textproto.ProtocolError(`malformed MIME header: missing colon: "secret"`), w); got != ErrMalformedResponse {
		t.Errorf("ReplyError = %v, want a malformed response", got)
	}
}

// The errors of an HTTP/2 connection quote what a peer sent in them.
func TestConnErrorRemovesWhatThePeerSent(t *testing.T) {
	for _, err := range []error{
		http2.GoAwayError{LastStreamID: 3, ErrCode: http2.ErrCodeEnhanceYourCalm, DebugData: "secret"},
		fmt.Errorf("wrapped: %w", http2.GoAwayError{LastStreamID: 3, ErrCode: http2.ErrCodeEnhanceYourCalm, DebugData: "secret"}),
		http2.StreamError{StreamID: 1, Code: http2.ErrCodeProtocol, Cause: errors.New(`invalid header field name "secret"`)},
	} {
		got := ConnError(err)
		if strings.Contains(got.Error(), "secret") || !strings.Contains(got.Error(), "http2") && !strings.Contains(got.Error(), "stream error") {
			t.Errorf("ConnError(%v) = %v", err, got)
		}
	}
	plain := errors.New("client disconnected")
	if got := ConnError(plain); got != plain {
		t.Errorf("ConnError = %v", got)
	}
}

func TestReplyErrorHidesWhatTheParserQuotes(t *testing.T) {
	if got := ReplyError(textproto.ProtocolError(`malformed MIME header: missing colon: "secret"`), nil); got != ErrMalformedResponse {
		t.Errorf("ReplyError = %v", got)
	}
	for _, err := range []error{io.EOF, io.ErrUnexpectedEOF, context.Canceled, context.DeadlineExceeded} {
		if got := ReplyError(err, nil); got != err {
			t.Errorf("ReplyError(%v) = %v", err, got)
		}
	}
}

func TestReplyWatchCountsTheBytesRead(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	w := &ReplyWatch{Conn: client}
	if w.BytesRead() != 0 {
		t.Fatal("BytesRead before a read")
	}
	go server.Write([]byte("xyz"))
	if n, err := io.ReadFull(w, make([]byte, 3)); err != nil || n != 3 || w.BytesRead() != 3 {
		t.Errorf("ReadFull = %d, %v; BytesRead = %d", n, err, w.BytesRead())
	}
}

// uncomparableError is an error that cannot be compared with ==.
type uncomparableError struct{ words []string }

func (e uncomparableError) Error() string { return strings.Join(e.words, " ") }

// The functions need nothing but their arguments to give what a log may have.
func TestErrorsAreWithoutWhatThePeerSentWhateverTheBranch(t *testing.T) {
	goAway := http2.GoAwayError{LastStreamID: 1, ErrCode: http2.ErrCodeNo, DebugData: "secret"}
	for _, got := range []error{
		TransportError(goAway, nil),
		TransportError(goAway, watchWith(t, 0, io.EOF)),
		ReplyError(goAway, nil),
		ReplyError(fmt.Errorf("broken: %w", goAway), nil),
	} {
		if strings.Contains(got.Error(), "secret") {
			t.Errorf("the error has what the peer sent: %v", got)
		}
	}
}

func TestNilErrorsAreSafe(t *testing.T) {
	if isOrWraps(nil, io.EOF) || isOrWraps(io.EOF, nil) || isOrWraps(nil, nil) {
		t.Error("isOrWraps(nil)")
	}
	if !sameError(nil, nil) || sameError(nil, io.EOF) || sameError(io.EOF, nil) {
		t.Error("sameError(nil)")
	}
	if got := ConnError(nil); got != nil {
		t.Errorf("ConnError(nil) = %v", got)
	}
}

func TestRequestErrorHidesWhatTheClientSent(t *testing.T) {
	for _, err := range []error{
		textproto.ProtocolError(`malformed MIME header: missing colon: "secret"`),
		http2.StreamError{StreamID: 1, Code: http2.ErrCodeProtocol, Cause: errors.New(`invalid header field name "secret"`)},
		errors.New(`net/http: invalid trailer field name "secret"`),
		errors.New("invalid byte in chunk length"),
	} {
		for name, got := range map[string]error{"RequestError": RequestError(err), "TransportError": TransportError(err, nil)} {
			if strings.Contains(got.Error(), "secret") {
				t.Errorf("%s(%v) = %v", name, err, got)
			}
		}
	}
	plain := errors.New("invalid byte in chunk length")
	if got := RequestError(plain); got != plain {
		t.Errorf("RequestError(%v) = %v, want it as it is", plain, got)
	}
	if got := RequestError(textproto.ProtocolError(`malformed MIME header: missing colon: "secret"`)); got.Error() != `malformed MIME header: missing colon: "..."` {
		t.Errorf("RequestError = %v", got)
	}
}

// net/http has a copy of the HTTP/2 client, with a GOAWAY error of its own
// that has the debug data of the frame in its text. The errors of the two
// copies are treated the same.
func TestConnErrorStripsTheGOAWAYOfNetHTTPToo(t *testing.T) {
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	tr := &http.Transport{Protocols: protocols}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequest(http.MethodGet, "http://"+peertest.Listen(t, peertest.GoAway)+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tr.RoundTrip(req)
	if err == nil || !strings.Contains(err.Error(), peertest.Secret) {
		t.Fatalf("the transport's error = %v, want one that has the debug data, as this test needs it", err)
	}
	for _, e := range []error{err, fmt.Errorf("wrapped: %w", err)} {
		got := ConnError(e)
		if strings.Contains(got.Error(), "secret") || !strings.Contains(got.Error(), `ErrCode=ENHANCE_YOUR_CALM, debug=""`) {
			t.Errorf("ConnError(%v) = %v", e, got)
		}
	}
	// Other errors that look like it are not touched.
	other := errors.New(`http2: server sent GOAWAY and closed the connection; LastStreamID=1, ErrCode=NO_ERROR, debug="x"`)
	if got := ConnError(other); got != other {
		t.Errorf("ConnError(%v) = %v", other, got)
	}
}
