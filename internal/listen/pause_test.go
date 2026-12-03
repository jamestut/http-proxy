package listen

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Tests of the trackedConn of a connection that stops reading at its pending
// buffer, and drains when it is closed there.

const pauseBudget = 4 << 10

// pausePair accepts one connection of a listener that reads at most budget bytes
// from a pending connection. A zero authTimeout disables the timer. onTimeout,
// if not nil, counts the connections that the timer reports.
func pausePair(t *testing.T, budget int, authTimeout time.Duration, onTimeout *atomic.Int32) (client *net.TCPConn, server *trackedConn, tl *trackedListener, counter *connCounter) {
	t.Helper()
	return pausePairWith(t, budget, authTimeout, func(tl *trackedListener) {
		if onTimeout != nil {
			tl.onAuthTimeout = func(*trackedConn, time.Duration) { onTimeout.Add(1) }
		}
	})
}

// pausePairWith is pausePair with a function that sets up the listener before it
// accepts.
func pausePairWith(t *testing.T, budget int, authTimeout time.Duration, setup func(*trackedListener)) (client *net.TCPConn, server *trackedConn, tl *trackedListener, counter *connCounter) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tl = newTrackedListener(ln)
	counter = &connCounter{limits: Limits{PendingBuffer: budget}}
	tl.counter = counter
	var limit atomic.Int64
	limit.Store(int64(authTimeout))
	tl.authTimeout = &limit
	setup(tl)
	t.Cleanup(func() { tl.closeAll() })
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	conn, err := tl.Accept()
	if err != nil {
		t.Fatal(err)
	}
	return c.(*net.TCPConn), conn.(*trackedConn), tl, counter
}

func pauseCounts(c *connCounter) (open, pending int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, n := range c.pending {
		pending += n
	}
	return c.open, pending
}

// pauseWaitCounts waits until the counts are open and pending, and returns how
// long that took.
func pauseWaitCounts(t *testing.T, c *connCounter, open, pending int, within time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	for {
		o, p := pauseCounts(c)
		if o == open && p == pending {
			return time.Since(start)
		}
		if time.Since(start) > within {
			t.Fatalf("after %v: %d open and %d pending connections, want %d and %d", within, o, p, open, pending)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

type pauseResult struct {
	n   int
	err error
}

// pauseRead starts one read, and returns the channel of its result.
func pauseRead(r io.Reader, p []byte) <-chan pauseResult {
	done := make(chan pauseResult, 1)
	go func() {
		n, err := r.Read(p)
		done <- pauseResult{n, err}
	}()
	return done
}

func pauseBlocks(t *testing.T, done <-chan pauseResult, d time.Duration) {
	t.Helper()
	select {
	case r := <-done:
		t.Fatalf("Read = %d, %v; want it to wait", r.n, r.err)
	case <-time.After(d):
	}
}

func pauseReturns(t *testing.T, done <-chan pauseResult, within time.Duration) pauseResult {
	t.Helper()
	select {
	case r := <-done:
		return r
	case <-time.After(within):
		t.Fatalf("Read still waits after %v", within)
		return pauseResult{}
	}
}

// pauseExhaust makes the server read the whole budget while the client has sent
// more than that.
func pauseExhaust(t *testing.T, client net.Conn, server *trackedConn, budget int) {
	t.Helper()
	if _, err := client.Write(make([]byte, 2*budget)); err != nil {
		t.Fatal(err)
	}
	// The deadline is set below trackedConn, so that it leaves no trace there.
	_ = server.Conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(server, make([]byte, budget)); err != nil {
		t.Fatalf("reading the budget: %v", err)
	}
	_ = server.Conn.SetReadDeadline(time.Time{})
}

// pauseNoGoroutines waits until no goroutine waits for room or drains.
func pauseNoGoroutines(t *testing.T) {
	t.Helper()
	var stacks string
	for range 400 {
		buf := make([]byte, 1<<20)
		stacks = string(buf[:runtime.Stack(buf, true)])
		if !strings.Contains(stacks, "(*trackedConn).drain(") && !strings.Contains(stacks, "(*trackedConn).waitForRoom(") {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("goroutines of tracked connections are left:\n%s", stacks)
}

func pauseData(n int) []byte {
	data := make([]byte, n)
	_, _ = rand.NewChaCha8([32]byte{1}).Read(data)
	return data
}

// rawCounter counts the bytes read from a socket.
type rawCounter struct {
	*net.TCPConn
	read atomic.Int64
}

func (c *rawCounter) Read(p []byte) (int, error) {
	n, err := c.TCPConn.Read(p)
	c.read.Add(int64(n))
	return n, err
}

// WriteTo hides the fast path of the socket, which would not be counted.
func (c *rawCounter) WriteTo(w io.Writer) (int64, error) {
	return io.Copy(w, struct{ io.Reader }{c})
}

func TestPauseReadsNoMoreThanTheBudgetAndResumes(t *testing.T) {
	for _, size := range []int{1, 7, 1024, pauseBudget - 1, pauseBudget, pauseBudget + 1, 64 << 10} {
		client, server, _, counter := pausePair(t, pauseBudget, 0, nil)
		raw := &rawCounter{TCPConn: server.Conn.(*net.TCPConn)}
		server.Conn = raw
		data := pauseData(256 << 10)
		sent := make(chan error, 1)
		go func() {
			_, err := client.Write(data)
			_ = client.CloseWrite()
			sent <- err
		}()
		var got []byte
		p := make([]byte, size)
		_ = server.Conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		for len(got) < pauseBudget {
			n, err := server.Read(p)
			if err != nil {
				t.Fatalf("size %d: %v after %d bytes", size, err, len(got))
			}
			got = append(got, p[:n]...)
		}
		next := pauseRead(server, p)
		pauseBlocks(t, next, 100*time.Millisecond)
		if len(got) != pauseBudget || raw.read.Load() != pauseBudget {
			t.Fatalf("size %d: returned %d and read %d bytes from the socket while pending, want %d", size, len(got), raw.read.Load(), pauseBudget)
		}
		server.accept()
		r := pauseReturns(t, next, 3*time.Second)
		if r.err != nil {
			t.Fatalf("size %d: read after acceptance: %v", size, r.err)
		}
		got = append(got, p[:r.n]...)
		rest, err := io.ReadAll(struct{ io.Reader }{server})
		if err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		got = append(got, rest...)
		if !bytes.Equal(got, data) {
			t.Fatalf("size %d: received %d bytes that differ from the %d sent", size, len(got), len(data))
		}
		if err := <-sent; err != nil {
			t.Fatal(err)
		}
		server.Close()
		pauseWaitCounts(t, counter, 0, 0, time.Second)
	}
}

// lockedBuffer can be read while it is written.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return bytes.Clone(b.buf.Bytes())
}

func TestPauseAppliesToCopies(t *testing.T) {
	client, server, _, _ := pausePair(t, pauseBudget, 0, nil)
	data := pauseData(64 << 10)
	go func() {
		_, _ = client.Write(data)
		_ = client.CloseWrite()
	}()
	var out lockedBuffer
	copied := make(chan error, 1)
	go func() {
		_, err := io.Copy(&out, server)
		copied <- err
	}()
	for range 300 {
		if len(out.bytes()) >= pauseBudget {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if n := len(out.bytes()); n != pauseBudget {
		t.Fatalf("copied %d bytes while pending, want %d", n, pauseBudget)
	}
	server.accept()
	select {
	case err := <-copied:
		if err != nil || !bytes.Equal(out.bytes(), data) {
			t.Fatalf("copy: %v, %d bytes", err, len(out.bytes()))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the copy did not finish after acceptance")
	}
}

func pauseIsTimeout(t *testing.T, r pauseResult) {
	t.Helper()
	var ne net.Error
	var oe *net.OpError
	if r.n != 0 || !errors.As(r.err, &ne) || !ne.Timeout() || !errors.Is(r.err, os.ErrDeadlineExceeded) || !errors.As(r.err, &oe) || oe.Op != "read" {
		t.Fatalf("Read = %d, %#v; want a read timeout", r.n, r.err)
	}
}

func TestPauseReadDeadlineEndsAWaitingRead(t *testing.T) {
	setters := map[string]func(*trackedConn, time.Time) error{
		"SetReadDeadline": (*trackedConn).SetReadDeadline,
		"SetDeadline":     (*trackedConn).SetDeadline,
	}
	for name, set := range setters {
		t.Run(name, func(t *testing.T) {
			client, server, _, counter := pausePair(t, pauseBudget, 0, nil)
			pauseExhaust(t, client, server, pauseBudget)
			p := make([]byte, 16)

			// A deadline set before the read.
			start := time.Now()
			if err := set(server, start.Add(150*time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			pauseIsTimeout(t, pauseReturns(t, pauseRead(server, p), 3*time.Second))
			if took := time.Since(start); took < 150*time.Millisecond {
				t.Errorf("timed out after %v, before the deadline", took)
			}
			// It stays expired.
			pauseIsTimeout(t, pauseReturns(t, pauseRead(server, p), time.Second))

			// A deadline in the past, set while the read waits.
			if err := set(server, time.Time{}); err != nil {
				t.Fatal(err)
			}
			done := pauseRead(server, p)
			pauseBlocks(t, done, 50*time.Millisecond)
			if err := set(server, time.Unix(1, 0)); err != nil {
				t.Fatal(err)
			}
			pauseIsTimeout(t, pauseReturns(t, done, time.Second))

			// A deadline that is cleared while the read waits.
			if err := set(server, time.Now().Add(100*time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			done = pauseRead(server, p)
			time.Sleep(20 * time.Millisecond)
			if err := set(server, time.Time{}); err != nil {
				t.Fatal(err)
			}
			pauseBlocks(t, done, 200*time.Millisecond)

			// A deadline that is moved while the read waits.
			start = time.Now()
			if err := set(server, start.Add(10*time.Second)); err != nil {
				t.Fatal(err)
			}
			time.Sleep(20 * time.Millisecond)
			if err := set(server, start.Add(200*time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			pauseIsTimeout(t, pauseReturns(t, done, 3*time.Second))
			if took := time.Since(start); took < 200*time.Millisecond {
				t.Errorf("timed out after %v, before the deadline", took)
			}

			// A timeout does not spoil the connection.
			if err := set(server, time.Time{}); err != nil {
				t.Fatal(err)
			}
			server.accept()
			if r := pauseReturns(t, pauseRead(server, p), time.Second); r.n == 0 || r.err != nil {
				t.Fatalf("read after the timeouts = %d, %v", r.n, r.err)
			}
			server.Close()
			pauseWaitCounts(t, counter, 0, 0, time.Second)
		})
	}
}

// net/http aborts its background read by setting a deadline in the past while
// the read may be about to start.
func TestPauseDeadlineIsNotLostWhenItRacesTheRead(t *testing.T) {
	client, server, _, _ := pausePair(t, pauseBudget, 0, nil)
	pauseExhaust(t, client, server, pauseBudget)
	p := make([]byte, 1)
	for i := range 500 {
		done := pauseRead(server, p)
		if i%2 == 0 {
			runtime.Gosched()
		}
		if err := server.SetReadDeadline(time.Unix(1, 0)); err != nil {
			t.Fatal(err)
		}
		pauseIsTimeout(t, pauseReturns(t, done, time.Second))
		if err := server.SetReadDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	pauseNoGoroutines(t)
}

func TestPauseAcceptanceWakesAWaitingRead(t *testing.T) {
	for i := range 100 {
		client, server, tl, counter := pausePair(t, 64, 0, nil)
		pauseExhaust(t, client, server, 64)
		done := pauseRead(server, make([]byte, 64))
		if i%2 == 0 {
			runtime.Gosched()
		}
		server.accept()
		if r := pauseReturns(t, done, time.Second); r.n == 0 || r.err != nil {
			t.Fatalf("Read = %d, %v", r.n, r.err)
		}
		pauseWaitCounts(t, counter, 1, 0, time.Second)
		tl.closeAll()
		tl.Close()
		client.Close()
		pauseWaitCounts(t, counter, 0, 0, time.Second)
	}
}

func TestPauseCloseWakesAWaitingReadAndDrains(t *testing.T) {
	client, server, _, counter := pausePair(t, pauseBudget, 0, nil)
	pauseExhaust(t, client, server, pauseBudget)
	done := pauseRead(server, make([]byte, 16))
	pauseBlocks(t, done, 50*time.Millisecond)
	start := time.Now()
	if err := server.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if took := time.Since(start); took > 200*time.Millisecond {
		t.Errorf("Close took %v", took)
	}
	if r := pauseReturns(t, done, time.Second); r.n != 0 || !errors.Is(r.err, net.ErrClosed) {
		t.Fatalf("Read = %d, %v; want %v", r.n, r.err, net.ErrClosed)
	}
	// A later read does not take data from the drain.
	if r := pauseReturns(t, pauseRead(server, make([]byte, 16)), time.Second); r.n != 0 || !errors.Is(r.err, net.ErrClosed) {
		t.Fatalf("Read after Close = %d, %v", r.n, r.err)
	}
	if err := server.SetReadDeadline(time.Time{}); !errors.Is(err, net.ErrClosed) {
		t.Errorf("SetReadDeadline while draining = %v", err)
	}
	if err := server.SetDeadline(time.Time{}); !errors.Is(err, net.ErrClosed) {
		t.Errorf("SetDeadline while draining = %v", err)
	}
	// The connection counts until it is closed.
	if open, pending := pauseCounts(counter); open != 1 || pending != 1 {
		t.Errorf("while draining: %d open and %d pending", open, pending)
	}
	// The peer sees the end of the stream, and closing its side ends the drain.
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := client.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("client read = %v, want EOF", err)
	}
	_ = client.CloseWrite()
	pauseWaitCounts(t, counter, 0, 0, 500*time.Millisecond)
	pauseNoGoroutines(t)
}

func TestPauseAuthTimeoutWakesAWaitingRead(t *testing.T) {
	timeouts := new(atomic.Int32)
	start := time.Now()
	client, server, _, counter := pausePair(t, pauseBudget, 300*time.Millisecond, timeouts)
	pauseExhaust(t, client, server, pauseBudget)
	r := pauseReturns(t, pauseRead(server, make([]byte, 16)), 3*time.Second)
	if r.n != 0 || !errors.Is(r.err, net.ErrClosed) {
		t.Fatalf("Read = %d, %v; want %v", r.n, r.err, net.ErrClosed)
	}
	if took := time.Since(start); took < 300*time.Millisecond {
		t.Errorf("woken after %v, before the auth timeout", took)
	}
	// There is no drain, although the peer keeps its side open.
	pauseWaitCounts(t, counter, 0, 0, 500*time.Millisecond)
	if err := server.Close(); err == nil {
		t.Log("a second close of the socket succeeded")
	}
	pauseWaitCounts(t, counter, 0, 0, time.Second)
	if n := timeouts.Load(); n != 1 {
		t.Errorf("reported %d timeouts, want 1", n)
	}
	pauseNoGoroutines(t)
}

func TestPauseCloseOfTheListenerWakesAWaitingRead(t *testing.T) {
	client, server, tl, counter := pausePair(t, pauseBudget, time.Minute, nil)
	pauseExhaust(t, client, server, pauseBudget)
	done := pauseRead(server, make([]byte, 16))
	pauseBlocks(t, done, 50*time.Millisecond)
	if n := tl.closeAll(); n != 1 {
		t.Errorf("closed %d connections", n)
	}
	if r := pauseReturns(t, done, time.Second); r.n != 0 || !errors.Is(r.err, net.ErrClosed) {
		t.Fatalf("Read = %d, %v; want %v", r.n, r.err, net.ErrClosed)
	}
	pauseWaitCounts(t, counter, 0, 0, 200*time.Millisecond)
	pauseNoGoroutines(t)
}

// pauseFlood writes to conn until it fails, and reports the error.
func pauseFlood(conn net.Conn) <-chan error {
	failed := make(chan error, 1)
	go func() {
		chunk := make([]byte, 32<<10)
		for {
			if _, err := conn.Write(chunk); err != nil {
				failed <- err
				return
			}
		}
	}()
	return failed
}

// Close interrupts a Write that a peer holds up by not reading, as it does for
// a connection that is closed at once.
func TestPauseCloseEndsABlockedWrite(t *testing.T) {
	client, server, _, counter := pausePair(t, pauseBudget, 0, nil)
	pauseExhaust(t, client, server, pauseBudget)
	written := make(chan error, 1)
	go func() {
		_, err := server.Write(make([]byte, 64<<20))
		written <- err
	}()
	select {
	case err := <-written:
		t.Fatalf("the write did not block: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	server.Close()
	select {
	case err := <-written:
		if err == nil {
			t.Error("the write succeeded")
		}
	case <-time.After(drainGrace + 2*time.Second):
		t.Fatal("the write is still blocked")
	}
	pauseWaitCounts(t, counter, 0, 0, drainGrace+2*time.Second)
	pauseNoGoroutines(t)
}

func TestPauseDrainIsBounded(t *testing.T) {
	timeouts := new(atomic.Int32)
	// The auth timeout would end during the drain, which stops its timer.
	client, server, _, counter := pausePair(t, pauseBudget, 500*time.Millisecond, timeouts)
	pauseExhaust(t, client, server, pauseBudget)
	failed := pauseFlood(client)
	start := time.Now()
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	pauseWaitCounts(t, counter, 0, 0, 3*time.Second)
	if took := time.Since(start); took < drainGrace-100*time.Millisecond || took > drainGrace+time.Second {
		t.Errorf("drained a peer that keeps sending for %v, want about %v", took, drainGrace)
	}
	select {
	case <-failed:
	case <-time.After(3 * time.Second):
		t.Error("the peer can still send after the drain")
	}
	if n := timeouts.Load(); n != 0 {
		t.Errorf("reported %d auth timeouts for a connection that was closed", n)
	}
	pauseNoGoroutines(t)
}

func TestPauseDrainOfAnIdlePeerIsBounded(t *testing.T) {
	client, server, _, counter := pausePair(t, pauseBudget, 0, nil)
	pauseExhaust(t, client, server, pauseBudget)
	server.Close()
	if took := pauseWaitCounts(t, counter, 0, 0, 3*time.Second); took < drainGrace-100*time.Millisecond {
		t.Errorf("drained for %v, want about %v", took, drainGrace)
	}
	pauseNoGoroutines(t)
}

// A peer that is still sending gets the reply and the end of the stream, can
// finish sending, and sees no reset.
func TestPauseDrainLetsThePeerFinishAndReadTheReply(t *testing.T) {
	client, server, _, counter := pausePair(t, pauseBudget, 0, nil)
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	sent := make(chan error, 1)
	go func() {
		_, err := client.Write(make([]byte, 4<<20))
		sent <- err
	}()
	if _, err := io.ReadFull(server, make([]byte, pauseBudget)); err != nil {
		t.Fatal(err)
	}
	const reply = "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"
	if _, err := io.WriteString(server, reply); err != nil {
		t.Fatal(err)
	}
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	// The peer reads only once it has sent everything.
	if err := <-sent; err != nil {
		t.Fatalf("sending during the drain: %v", err)
	}
	got, err := io.ReadAll(client)
	if err != nil || string(got) != reply {
		t.Fatalf("client read %q, %v; want the reply and a clean end", got, err)
	}
	_ = client.CloseWrite()
	pauseWaitCounts(t, counter, 0, 0, time.Second)
}

// net/http half-closes a plain HTTP/1.1 connection itself before it closes it,
// see closeWriteAndWait. The drain must survive that. Shutting down the write
// side twice fails on macOS.
func TestPauseDrainsAfterAnEarlierCloseWrite(t *testing.T) {
	client, server, _, counter := pausePair(t, pauseBudget, 0, nil)
	pauseExhaust(t, client, server, pauseBudget)
	if err := server.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err := server.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if open, pending := pauseCounts(counter); open != 1 || pending != 1 {
		t.Errorf("after CloseWrite and Close: %d open and %d pending, want the connection to drain", open, pending)
	}
	_ = client.CloseWrite()
	pauseWaitCounts(t, counter, 0, 0, 3*time.Second)
}

func TestPauseClosingAgainDuringTheDrain(t *testing.T) {
	client, server, tl, counter := pausePair(t, pauseBudget, 0, nil)
	pauseExhaust(t, client, server, pauseBudget)
	start := time.Now()
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := server.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
		}()
	}
	wg.Wait()
	if err := server.Close(); err != nil {
		t.Errorf("Close during the drain: %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	if open, pending := pauseCounts(counter); open != 1 || pending != 1 {
		t.Fatalf("a second Close ended the drain: %d open and %d pending", open, pending)
	}
	pauseWaitCounts(t, counter, 0, 0, 3*time.Second)
	if took := time.Since(start); took > drainGrace+time.Second {
		t.Errorf("drained for %v", took)
	}
	_ = server.Close()
	_ = server.closeNow()
	tl.closeAll()
	// A count that was released twice would be negative.
	if open, pending := pauseCounts(counter); open != 0 || pending != 0 {
		t.Errorf("%d open and %d pending after closing again", open, pending)
	}
	pauseNoGoroutines(t)
}

func TestPauseCloseOfTheListenerEndsADrain(t *testing.T) {
	client, server, tl, counter := pausePair(t, pauseBudget, 0, nil)
	pauseExhaust(t, client, server, pauseBudget)
	failed := pauseFlood(client)
	server.Close()
	start := time.Now()
	if n := tl.closeAll(); n != 1 {
		t.Errorf("closed %d connections, want the draining one", n)
	}
	pauseWaitCounts(t, counter, 0, 0, 200*time.Millisecond)
	select {
	case <-failed:
	case <-time.After(time.Second):
		t.Error("the peer can still send")
	}
	if took := time.Since(start); took > drainGrace/2 {
		t.Errorf("the drain ended after %v", took)
	}
	pauseNoGoroutines(t)
}

func TestPauseConnectionsThatDoNotDrain(t *testing.T) {
	tests := map[string]func(t *testing.T, client net.Conn, server *trackedConn){
		"nothing read": func(*testing.T, net.Conn, *trackedConn) {},
		"sent but not read": func(t *testing.T, client net.Conn, _ *trackedConn) {
			if _, err := client.Write(make([]byte, pauseBudget)); err != nil {
				t.Fatal(err)
			}
		},
		"accepted after the budget": func(t *testing.T, client net.Conn, server *trackedConn) {
			pauseExhaust(t, client, server, pauseBudget)
			server.accept()
		},
		"closeNow": func(t *testing.T, client net.Conn, server *trackedConn) {
			pauseExhaust(t, client, server, pauseBudget)
			_ = server.closeNow()
		},
	}
	for name, prepare := range tests {
		t.Run(name, func(t *testing.T) {
			client, server, _, counter := pausePair(t, pauseBudget, 0, nil)
			prepare(t, client, server)
			server.Close()
			if open, pending := pauseCounts(counter); open != 0 || pending != 0 {
				t.Errorf("after Close: %d open and %d pending", open, pending)
			}
		})
	}
}

// A pending connection that was read from drains, however far that is from the
// budget.
func TestPauseDrainsAConnectionUnderTheBudget(t *testing.T) {
	for _, read := range []int{1, pauseBudget - 1} {
		for _, peerCloses := range []bool{true, false} {
			t.Run(fmt.Sprintf("read=%d/peerCloses=%v", read, peerCloses), func(t *testing.T) {
				client, server, _, counter := pausePair(t, pauseBudget, 0, nil)
				// More is left unread, which a close without a drain would
				// answer with a reset.
				if _, err := client.Write(make([]byte, 2*pauseBudget)); err != nil {
					t.Fatal(err)
				}
				_ = server.Conn.SetReadDeadline(time.Now().Add(5 * time.Second))
				if _, err := io.ReadFull(server, make([]byte, read)); err != nil {
					t.Fatal(err)
				}
				start := time.Now()
				if err := server.Close(); err != nil {
					t.Fatal(err)
				}
				if open, pending := pauseCounts(counter); open != 1 || pending != 1 {
					t.Fatalf("after Close: %d open and %d pending, want the connection to drain", open, pending)
				}
				// There is room left, which a new read must not use.
				if r := pauseReturns(t, pauseRead(server, make([]byte, 16)), time.Second); r.n != 0 || !errors.Is(r.err, net.ErrClosed) {
					t.Fatalf("Read while draining = %d, %v", r.n, r.err)
				}
				_ = client.SetReadDeadline(time.Now().Add(time.Second))
				if _, err := client.Read(make([]byte, 1)); err != io.EOF {
					t.Fatalf("client read = %v, want EOF", err)
				}
				if peerCloses {
					_ = client.CloseWrite()
					pauseWaitCounts(t, counter, 0, 0, 500*time.Millisecond)
				} else {
					pauseWaitCounts(t, counter, 0, 0, drainGrace+time.Second)
					if took := time.Since(start); took < drainGrace-100*time.Millisecond {
						t.Errorf("drained for %v, want about %v", took, drainGrace)
					}
				}
				pauseNoGoroutines(t)
			})
		}
	}
}

// A read that already waits for the peer when Close starts the drain is not
// interrupted at once, but ends with the drain at the latest.
func TestPauseAReadInFlightEndsWithTheDrain(t *testing.T) {
	client, server, _, counter := pausePair(t, pauseBudget, 0, nil)
	if _, err := client.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(server, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	done := pauseRead(server, make([]byte, 16))
	pauseBlocks(t, done, 100*time.Millisecond)
	start := time.Now()
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	r := pauseReturns(t, done, drainGrace+time.Second)
	if r.n != 0 || r.err == nil {
		t.Fatalf("Read = %d, %v; want an error", r.n, r.err)
	}
	t.Logf("the read ended %v after Close with %v", time.Since(start).Round(time.Millisecond), r.err)
	pauseWaitCounts(t, counter, 0, 0, time.Second)
	if r := pauseReturns(t, pauseRead(server, make([]byte, 16)), time.Second); r.n != 0 || r.err == nil {
		t.Fatalf("Read after the drain = %d, %v", r.n, r.err)
	}
	pauseNoGoroutines(t)
}

// A connection that has nothing to drain, or whose peer has gone, stops counting
// at once.
func TestPauseReleasesAConnectionPromptly(t *testing.T) {
	// readAll reads what the peer sent until reading fails, as a server does
	// before it closes the connection.
	readAll := func(t *testing.T, server *trackedConn) {
		t.Helper()
		_ = server.Conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, err := io.Copy(io.Discard, struct{ io.Reader }{server})
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			t.Fatal("the end of the connection did not arrive")
		}
	}
	send := func(t *testing.T, client net.Conn, n int) {
		t.Helper()
		if _, err := client.Write(make([]byte, n)); err != nil {
			t.Fatal(err)
		}
	}
	reset := func(client *net.TCPConn) {
		_ = client.SetLinger(0)
		_ = client.Close()
	}
	tests := map[string]func(t *testing.T, client *net.TCPConn, server *trackedConn){
		"sent nothing, closed by the server": func(*testing.T, *net.TCPConn, *trackedConn) {},
		"sent nothing, closed by the client": func(t *testing.T, client *net.TCPConn, server *trackedConn) {
			client.Close()
			readAll(t, server)
		},
		"closed by the client": func(t *testing.T, client *net.TCPConn, server *trackedConn) {
			send(t, client, 100)
			client.Close()
			readAll(t, server)
		},
		"closed by the client with data unread": func(t *testing.T, client *net.TCPConn, server *trackedConn) {
			send(t, client, 3*pauseBudget)
			client.Close()
			if _, err := io.ReadFull(server, make([]byte, 10)); err != nil {
				t.Fatal(err)
			}
		},
		"closed by the client after the budget": func(t *testing.T, client *net.TCPConn, server *trackedConn) {
			pauseExhaust(t, client, server, pauseBudget)
			client.Close()
		},
		"reset by the client": func(t *testing.T, client *net.TCPConn, server *trackedConn) {
			send(t, client, 100)
			if _, err := io.ReadFull(server, make([]byte, 100)); err != nil {
				t.Fatal(err)
			}
			reset(client)
			readAll(t, server)
		},
		"reset by the client after the budget": func(t *testing.T, client *net.TCPConn, server *trackedConn) {
			pauseExhaust(t, client, server, pauseBudget)
			reset(client)
			time.Sleep(20 * time.Millisecond)
		},
	}
	for name, prepare := range tests {
		t.Run(name, func(t *testing.T) {
			client, server, _, counter := pausePair(t, pauseBudget, 0, nil)
			prepare(t, client, server)
			server.Close()
			pauseWaitCounts(t, counter, 0, 0, drainGrace/2)
			pauseNoGoroutines(t)
		})
	}
}

// The callback of the auth timer that has started before Close stops the timer
// must leave a draining connection alone.
func TestPauseAuthTimerThatFiresDuringADrainDoesNothing(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	timeouts := new(atomic.Int32)
	client, server, _, counter := pausePairWith(t, pauseBudget, 20*time.Millisecond, func(tl *trackedListener) {
		tl.beforeAuthTimeout = func(*trackedConn) {
			close(started)
			<-release
		}
		tl.onAuthTimeout = func(*trackedConn, time.Duration) { timeouts.Add(1) }
	})
	pauseExhaust(t, client, server, pauseBudget)
	<-started
	start := time.Now()
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	// The callback goes on while the connection drains.
	close(release)
	time.Sleep(200 * time.Millisecond)
	if open, pending := pauseCounts(counter); open != 1 || pending != 1 {
		t.Fatalf("the auth timer ended the drain: %d open and %d pending", open, pending)
	}
	if server.state.Load() != connPending {
		t.Error("the auth timer moved a draining connection out of pending")
	}
	// The peer can still send, so nothing reset the connection.
	if _, err := client.Write(make([]byte, 1<<20)); err != nil {
		t.Errorf("sending during the drain: %v", err)
	}
	pauseWaitCounts(t, counter, 0, 0, drainGrace+time.Second)
	if took := time.Since(start); took < drainGrace-100*time.Millisecond {
		t.Errorf("drained for %v, want about %v", took, drainGrace)
	}
	if n := timeouts.Load(); n != 0 {
		t.Errorf("reported %d auth timeouts for a connection that was closed", n)
	}
	pauseNoGoroutines(t)
}

// gatedRead holds up the result of the first Read after arm, and may replace its
// error. deadlineSet is closed once a read deadline has been set.
type gatedRead struct {
	*net.TCPConn
	armed            atomic.Bool
	entered, release chan struct{}
	fail             error
	deadlineSet      chan struct{}
	deadlineOnce     sync.Once
}

func (c *gatedRead) SetReadDeadline(t time.Time) error {
	defer c.deadlineOnce.Do(func() { close(c.deadlineSet) })
	return c.TCPConn.SetReadDeadline(t)
}

func (c *gatedRead) Read(p []byte) (int, error) {
	if !c.armed.CompareAndSwap(true, false) {
		return c.TCPConn.Read(p)
	}
	n, err := c.TCPConn.Read(p)
	close(c.entered)
	<-c.release
	if c.fail != nil {
		return 0, c.fail
	}
	return n, err
}

// A read of the HTTP/2 preface that returns after Close started the drain clears
// the deadline of the preface, which must not clear the one of the drain.
func TestPauseThePrefaceDeadlineDoesNotLiftTheDrainBound(t *testing.T) {
	for _, tc := range []struct {
		name, first, rest string
		fail              error
	}{
		{"h2 preface completes", h2Preface[:4], h2Preface[4:], nil},
		{"not an h2 preface", "GET ", "/ HTTP/1.1\r\n", nil},
		{"the read fails", h2Preface[:4], h2Preface[4:8], errors.New("read failed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server, _, counter := pausePairWith(t, pauseBudget, 0, func(tl *trackedListener) {
				tl.setPrefaceTimeout(time.Minute)
			})
			if _, err := io.WriteString(client, tc.first); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(server, make([]byte, len(tc.first))); err != nil {
				t.Fatal(err)
			}
			gate := &gatedRead{TCPConn: server.Conn.(*net.TCPConn), entered: make(chan struct{}), release: make(chan struct{}), fail: tc.fail, deadlineSet: make(chan struct{})}
			server.Conn = gate
			gate.armed.Store(true)
			if _, err := io.WriteString(client, tc.rest); err != nil {
				t.Fatal(err)
			}
			done := pauseRead(server, make([]byte, 64))
			<-gate.entered
			if server.prefaceDone.Load() {
				t.Fatal("the preface is done already")
			}
			if err := server.Close(); err != nil {
				t.Fatal(err)
			}
			// The deadline of the drain is in place before the read goes on.
			select {
			case <-gate.deadlineSet:
			case <-time.After(time.Second):
				close(gate.release)
				t.Fatal("no drain set its deadline")
			}
			close(gate.release)
			pauseReturns(t, done, time.Second)
			if !server.prefaceDone.Load() {
				t.Fatal("the read did not end the preface")
			}
			// The peer keeps its side open and sends nothing.
			pauseWaitCounts(t, counter, 0, 0, drainGrace+time.Second)
			pauseNoGoroutines(t)
		})
	}
}

// The time limit of the preface closes a connection that sent part of it, which
// drains, and one that sent nothing, which does not.
func TestPauseThePrefaceTimeout(t *testing.T) {
	const timeout = 100 * time.Millisecond
	for _, sent := range []string{"", h2Preface[:14]} {
		t.Run(fmt.Sprintf("sent=%d", len(sent)), func(t *testing.T) {
			client, server, _, counter := pausePairWith(t, pauseBudget, 0, func(tl *trackedListener) {
				tl.setPrefaceTimeout(timeout)
			})
			if _, err := io.WriteString(client, sent); err != nil {
				t.Fatal(err)
			}
			_, err := io.ReadAll(struct{ io.Reader }{server})
			var ne net.Error
			if !errors.As(err, &ne) || !ne.Timeout() {
				t.Fatalf("Read error = %v, want a timeout", err)
			}
			if _, err := server.Read(make([]byte, 16)); !errors.Is(err, net.ErrClosed) {
				t.Errorf("Read after the timeout = %v, want %v", err, net.ErrClosed)
			}
			open, pending := pauseCounts(counter)
			if sent == "" {
				if open != 0 || pending != 0 {
					t.Errorf("%d open and %d pending, want the connection closed", open, pending)
				}
				return
			}
			if open != 1 || pending != 1 {
				t.Errorf("%d open and %d pending, want the connection to drain", open, pending)
			}
			// The peer sees the end of the stream and stays.
			_ = client.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := client.Read(make([]byte, 1)); err != io.EOF {
				t.Errorf("client read = %v, want EOF", err)
			}
			pauseWaitCounts(t, counter, 0, 0, drainGrace+time.Second)
			pauseNoGoroutines(t)
		})
	}
}

func TestPauseListenersThatNeverPause(t *testing.T) {
	for _, tc := range []struct {
		name              string
		budget, readLimit int
	}{
		{"no pending buffer", 0, 0},
		// The listener for agents closes over its read limit instead.
		{"read limit", pauseBudget, 64 << 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			tl := newTrackedListener(ln)
			tl.counter = &connCounter{limits: Limits{PendingBuffer: tc.budget}}
			tl.pendingReadLimit = tc.readLimit
			defer tl.closeAll()
			client, err := net.Dial("tcp4", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			conn, err := tl.Accept()
			if err != nil {
				t.Fatal(err)
			}
			go func() { _, _ = client.Write(make([]byte, 4*pauseBudget)) }()
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, err := io.ReadFull(conn, make([]byte, 4*pauseBudget)); err != nil {
				t.Fatalf("reading past the pending buffer: %v", err)
			}
			conn.Close()
			pauseWaitCounts(t, tl.counter, 0, 0, 0)
		})
	}
}

// gatedDeadline holds up the first SetReadDeadline after arm.
type gatedDeadline struct {
	*net.TCPConn
	armed            atomic.Bool
	entered, release chan struct{}
}

func (c *gatedDeadline) SetReadDeadline(t time.Time) error {
	if c.armed.CompareAndSwap(true, false) {
		close(c.entered)
		<-c.release
	}
	return c.TCPConn.SetReadDeadline(t)
}

// A SetReadDeadline that runs at the same time as Close must not replace the
// deadline of the drain, which would leave the connection open, and counted,
// for as long as the peer likes: the auth timer has been stopped.
func TestPauseADeadlineSetDuringCloseDoesNotLiftTheDrainBound(t *testing.T) {
	client, server, _, counter := pausePair(t, pauseBudget, 0, nil)
	pauseExhaust(t, client, server, pauseBudget)
	gate := &gatedDeadline{TCPConn: server.Conn.(*net.TCPConn), entered: make(chan struct{}), release: make(chan struct{})}
	server.Conn = gate
	gate.armed.Store(true)
	set, closed := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(set)
		_ = server.SetReadDeadline(time.Time{})
	}()
	<-gate.entered
	go func() {
		defer close(closed)
		_ = server.Close()
	}()
	// Time for Close to start the drain, if nothing holds it back.
	time.Sleep(100 * time.Millisecond)
	close(gate.release)
	<-set
	<-closed
	pauseWaitCounts(t, counter, 0, 0, drainGrace+2*time.Second)
}

// Acceptance, closing, deadlines, and the auth timer all race with reads that
// wait.
func TestPauseSurvivesRaces(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tl := newTrackedListener(ln)
	counter := &connCounter{limits: Limits{PendingBuffer: 256}}
	tl.counter = counter
	var authTimeout atomic.Int64
	tl.authTimeout = &authTimeout
	defer tl.closeAll()
	var wg sync.WaitGroup
	for i := range 200 {
		authTimeout.Store(int64(time.Duration(1+i%7) * time.Millisecond))
		client, err := net.Dial("tcp4", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conn, err := tl.Accept()
		if err != nil {
			t.Fatal(err)
		}
		server := conn.(*trackedConn)
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer client.Close()
			_, _ = client.Write(make([]byte, 1024))
			var inner sync.WaitGroup
			run := func(f func()) {
				inner.Add(1)
				go func() {
					defer inner.Done()
					time.Sleep(time.Duration(rand.IntN(8)) * time.Millisecond)
					f()
				}()
			}
			read := make(chan struct{})
			go func() {
				defer close(read)
				p := make([]byte, 100)
				for {
					if _, err := server.Read(p); err != nil {
						return
					}
				}
			}()
			if i%2 == 0 {
				run(server.accept)
			}
			if i%3 == 0 {
				run(func() { _ = server.closeNow() })
			}
			if i%5 == 0 {
				run(func() { _ = server.SetReadDeadline(time.Now().Add(time.Millisecond)) })
				run(func() { _ = server.SetReadDeadline(time.Time{}) })
			}
			run(func() { _ = server.Close() })
			run(func() { _ = server.Close() })
			inner.Wait()
			_ = client.(*net.TCPConn).CloseWrite()
			select {
			case <-read:
			case <-time.After(5 * time.Second):
				t.Errorf("connection %d: a read still waits", i)
			}
		}()
	}
	wg.Wait()
	pauseWaitCounts(t, counter, 0, 0, 5*time.Second)
	tl.mu.Lock()
	left := len(tl.conns)
	tl.mu.Unlock()
	if left != 0 {
		t.Errorf("the listener still has %d connections", left)
	}
	pauseNoGoroutines(t)
}
