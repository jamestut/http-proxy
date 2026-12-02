package listen

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestTrackedConnKeepsFastPathsAndCloseWrite(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tl := newTrackedListener(ln)
	defer tl.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := tl.Accept()
		if err != nil {
			t.Error(err)
			return
		}
		accepted <- conn
	}()
	client, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server := <-accepted
	defer server.Close()

	if _, ok := server.(io.ReaderFrom); !ok {
		t.Error("accepted connection hides ReadFrom")
	}
	if _, ok := server.(io.WriterTo); !ok {
		t.Error("accepted connection hides WriteTo")
	}
	cw, ok := server.(interface{ CloseWrite() error })
	if !ok {
		t.Fatal("accepted connection hides CloseWrite")
	}

	// io.Copy into and out of the connection goes through ReadFrom and WriteTo.
	// The source hides strings.Reader's WriteTo, which io.Copy would otherwise
	// prefer over the connection's ReadFrom.
	payload := strings.Repeat("tunnel data ", 1000)
	if n, err := io.Copy(server, struct{ io.Reader }{strings.NewReader(payload)}); err != nil || n != int64(len(payload)) {
		t.Fatalf("copy into the connection: %d, %v", n, err)
	}
	if err := cw.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	if _, err := io.Copy(&got, client); err != nil || got.String() != payload {
		t.Fatalf("client received %d bytes, %v", got.Len(), err)
	}
	if _, err := io.WriteString(client, payload); err != nil {
		t.Fatal(err)
	}
	client.(*net.TCPConn).CloseWrite()
	got.Reset()
	if n, err := io.Copy(&got, server); err != nil || n != int64(len(payload)) || got.String() != payload {
		t.Fatalf("copy out of the connection: %d, %v", n, err)
	}
}

func acceptPair(t *testing.T, timeout time.Duration) (client net.Conn, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tl := newTrackedListener(ln)
	tl.setPrefaceTimeout(timeout)
	t.Cleanup(func() { tl.Close() })

	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := tl.Accept()
		if err != nil {
			return
		}
		accepted <- conn
	}()

	client, err = net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })

	server = <-accepted
	t.Cleanup(func() { server.Close() })
	return client, server
}

func TestTrackedConnPrefaceTimeoutClosesOnStall(t *testing.T) {
	for _, tc := range []struct {
		name    string
		initial string
	}{
		{name: "0_bytes", initial: ""},
		{name: "5_bytes", initial: "GET /"},
		{name: "14_bytes_h2_prefix", initial: "PRI * HTTP/2.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := acceptPair(t, 50*time.Millisecond)
			if tc.initial != "" {
				if _, err := io.WriteString(client, tc.initial); err != nil {
					t.Fatal(err)
				}
			}

			buf := make([]byte, 32)
			var read int
			var err error
			for read < len(tc.initial)+1 {
				var n int
				n, err = server.Read(buf[read:])
				read += n
				if err != nil {
					break
				}
			}
			var ne net.Error
			if !errors.As(err, &ne) || !ne.Timeout() {
				t.Fatalf("Read error = %v, want timeout", err)
			}
			// Timed-out preface reads close the connection immediately.
			if _, err := server.Read(buf); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("Read after timeout = %v, want net.ErrClosed", err)
			}
		})
	}
}

func TestTrackedConnClearsPrefaceDeadline(t *testing.T) {
	for _, tc := range []struct {
		name   string
		chunks []string
	}{
		{name: "http1", chunks: []string{"GET / ", "HTTP/1.1\r\n"}},
		{name: "h2c_preface", chunks: []string{"PRI * HTTP/2.0", "\r\n\r\nSM\r\n\r\n"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const timeout = 50 * time.Millisecond
			client, server := acceptPair(t, timeout)

			var want strings.Builder
			for _, chunk := range tc.chunks {
				want.WriteString(chunk)
				if _, err := io.WriteString(client, chunk); err != nil {
					t.Fatal(err)
				}
			}

			got := make([]byte, want.Len())
			if _, err := io.ReadFull(server, got); err != nil {
				t.Fatal(err)
			}
			if string(got) != want.String() {
				t.Fatalf("preface = %q, want %q", got, want.String())
			}

			// Wait longer than prefaceTimeout before sending more data; the
			// cleared deadline must not fire.
			time.Sleep(2 * timeout)
			if _, err := io.WriteString(client, "more"); err != nil {
				t.Fatal(err)
			}
			tail := make([]byte, 4)
			if _, err := io.ReadFull(server, tail); err != nil {
				t.Fatalf("Read after preface = %v", err)
			}
			if string(tail) != "more" {
				t.Fatalf("tail = %q, want %q", tail, "more")
			}
		})
	}
}

func TestTrackedConnSetReadDeadlineMarksPrefaceDone(t *testing.T) {
	client, server := acceptPair(t, 40*time.Millisecond)
	if err := server.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(80 * time.Millisecond)
	if _, err := io.WriteString(client, "hello"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(server, buf); err != nil {
		t.Fatalf("Read after SetReadDeadline = %v", err)
	}
	if string(buf) != "hello" {
		t.Fatalf("got %q, want %q", buf, "hello")
	}
}
