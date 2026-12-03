package listen

import (
	"bytes"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// pendingPair returns a connection to a listener that reads at most limit bytes
// from a pending connection, and counts how often the limit closed it.
func pendingPair(t *testing.T, limit int) (client net.Conn, server *trackedConn, closed *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tracked := newTrackedListener(ln)
	t.Cleanup(func() { tracked.closeAll() })
	closed = new(atomic.Int32)
	tracked.pendingReadLimit = limit
	tracked.onPendingReadLimit = func(*trackedConn, int) { closed.Add(1) }
	client, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	conn, err := tracked.Accept()
	if err != nil {
		t.Fatal(err)
	}
	server = conn.(*trackedConn)
	_ = server.Conn.SetDeadline(time.Now().Add(5 * time.Second))
	return client, server, closed
}

func send(t *testing.T, c net.Conn, n int) {
	t.Helper()
	if _, err := c.Write(bytes.Repeat([]byte("x"), n)); err != nil {
		t.Fatal(err)
	}
}

func TestPendingReadLimitClosesAPendingConnection(t *testing.T) {
	client, server, closed := pendingPair(t, 100)
	send(t, client, 100)
	if _, err := io.ReadFull(server, make([]byte, 100)); err != nil {
		t.Fatalf("reading up to the limit: %v", err)
	}
	send(t, client, 1)
	if n, err := server.Read(make([]byte, 10)); n != 0 || err != errPendingReadLimit {
		t.Fatalf("Read = %d, %v; want 0, %v", n, err, errPendingReadLimit)
	}
	if _, err := server.Read(make([]byte, 10)); err == nil {
		t.Error("the connection stayed open")
	}
	closedWithin(t, client, 3*time.Second)
	if n := closed.Load(); n != 1 {
		t.Errorf("reported %d times, want once", n)
	}
}

func TestPendingReadLimitEndsWithAcceptance(t *testing.T) {
	client, server, closed := pendingPair(t, 100)
	send(t, client, 60)
	if _, err := io.ReadFull(server, make([]byte, 60)); err != nil {
		t.Fatal(err)
	}
	server.accept()
	send(t, client, 1000)
	if _, err := io.ReadFull(server, make([]byte, 1000)); err != nil {
		t.Fatalf("an accepted connection is limited: %v", err)
	}
	if n := closed.Load(); n != 0 {
		t.Errorf("reported %d times, want none", n)
	}
}

func TestPendingReadLimitAppliesToCopies(t *testing.T) {
	client, server, closed := pendingPair(t, 100)
	send(t, client, 200)
	var out bytes.Buffer
	if _, err := io.Copy(&out, server); err != errPendingReadLimit {
		t.Fatalf("Copy: %v, want %v", err, errPendingReadLimit)
	}
	if out.Len() > 100 || closed.Load() != 1 {
		t.Errorf("copied %d bytes, reported %d times", out.Len(), closed.Load())
	}
}

func TestNoPendingReadLimit(t *testing.T) {
	client, server, closed := pendingPair(t, 0)
	send(t, client, 1000)
	if _, err := io.ReadFull(server, make([]byte, 1000)); err != nil || closed.Load() != 0 {
		t.Fatalf("Read: %v, reported %d times", err, closed.Load())
	}
}
