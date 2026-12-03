package listen

import (
	"bytes"
	"io"
	"net"
	"strings"
	"sync/atomic"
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

// timedPair accepts one connection with an auth timeout of 20ms. The timer's
// callback calls hook before it decides anything, and onTimeout counts the
// connections that it reports.
func timedPair(t *testing.T, hook func(*trackedConn)) (client net.Conn, server *trackedConn, timeouts *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tl := newTrackedListener(ln)
	var limit atomic.Int64
	limit.Store(int64(20 * time.Millisecond))
	timeouts = new(atomic.Int32)
	tl.authTimeout = &limit
	tl.onAuthTimeout = func(*trackedConn, time.Duration) { timeouts.Add(1) }
	tl.beforeAuthTimeout = hook
	t.Cleanup(func() { tl.Close() })

	accepted := make(chan net.Conn, 1)
	go func() {
		if conn, err := tl.Accept(); err == nil {
			accepted <- conn
		}
	}()
	client, err = net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	server = (<-accepted).(*trackedConn)
	t.Cleanup(func() { server.Close() })
	return client, server, timeouts
}

func TestAuthTimerClosesAConnectionThatIsNotAccepted(t *testing.T) {
	client, _, timeouts := timedPair(t, nil)
	client.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := client.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("read = %v, want the server to close the connection", err)
	}
	if got := timeouts.Load(); got != 1 {
		t.Errorf("reported %d timeouts, want 1", got)
	}
}

// TestAuthTimerLosesToAcceptance accepts the connection after the timer's
// callback has started, and checks that the callback leaves it open.
func TestAuthTimerLosesToAcceptance(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	client, server, timeouts := timedPair(t, func(*trackedConn) {
		close(started)
		<-release
	})
	<-started
	server.accept()
	close(release)
	time.Sleep(100 * time.Millisecond)

	if got := timeouts.Load(); got != 0 {
		t.Errorf("reported %d timeouts for an accepted connection", got)
	}
	if _, err := io.WriteString(client, "x"); err != nil {
		t.Fatal(err)
	}
	server.SetReadDeadline(time.Now().Add(3 * time.Second))
	if n, err := server.Read(make([]byte, 1)); n != 1 || err != nil {
		t.Errorf("accepted connection was closed: read = %d, %v", n, err)
	}
}

// TestAuthTimerLosesToClose closes the connection after the timer's callback
// has started, and checks that the callback does not report it.
func TestAuthTimerLosesToClose(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	_, server, timeouts := timedPair(t, func(*trackedConn) {
		close(started)
		<-release
	})
	<-started
	server.Close()
	close(release)
	time.Sleep(100 * time.Millisecond)
	if got := timeouts.Load(); got != 0 {
		t.Errorf("reported %d timeouts for a connection that was already closed", got)
	}
}
