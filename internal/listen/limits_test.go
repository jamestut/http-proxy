package listen

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"http-proxy/internal/listen/listentest"
	"http-proxy/internal/logging"
	"http-proxy/internal/logging/logtest"
)

// limitedServer serves authHandler without an auth timeout that could free
// connections during a test.
func limitedServer(t *testing.T, useTLS bool, limits Limits) (g *Group, address string, logged func() string) {
	t.Helper()
	settings := authLimits()
	settings.AuthTimeout = 0
	g, address, logged = authServer(t, useTLS, settings)
	settle(t, g, address)
	g.SetLimits(limits)
	return g, address, logged
}

// settle waits until the connections that found address open are gone. They
// may still be waiting to be accepted, and so not counted yet, but the server
// accepts them before a connection made now.
func settle(t *testing.T, g *Group, address string) {
	t.Helper()
	last := dialLimited(t, address)
	last.get("/reject")
	last.conn.Close()
	waitCounts(t, g, 0, 0)
}

func counts(g *Group) (open, pending int) {
	g.conLimits.mu.Lock()
	defer g.conLimits.mu.Unlock()
	for _, n := range g.conLimits.pending {
		pending += n
	}
	return g.conLimits.open, pending
}

func waitCounts(t *testing.T, g *Group, open, pending int) {
	t.Helper()
	var o, p int
	for range 300 {
		if o, p = counts(g); o == open && p == pending {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%d open and %d pending connections, want %d and %d", o, p, open, pending)
}

type limitedClient struct {
	conn net.Conn
	r    *bufio.Reader
}

func dialLimited(t *testing.T, address string) limitedClient {
	t.Helper()
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return limitedClient{conn, bufio.NewReader(conn)}
}

// get requests path on the connection, and reports whether it was answered.
func (c limitedClient) get(path string) bool {
	c.conn.SetDeadline(time.Now().Add(3 * time.Second))
	defer c.conn.SetDeadline(time.Time{})
	if _, err := io.WriteString(c.conn, "GET "+path+" HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
		return false
	}
	resp, err := http.ReadResponse(c.r, nil)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, err = io.Copy(io.Discard, resp.Body)
	return err == nil
}

func TestPendingLimitCountsOnlyConnectionsWithoutAcceptedRequest(t *testing.T) {
	g, address, logged := limitedServer(t, false, Limits{MaxPendingPerAddress: 2})
	first, second := dialLimited(t, address), dialLimited(t, address)
	waitCounts(t, g, 2, 2)
	closedWithin(t, dialLimited(t, address).conn, 3*time.Second)
	waitLogged(t, logged, ` - - - sent=0 received=0 duration=0s route=(undef) error="closed: over the limit of 2 pending connections from one address (advanced.listeners.max_pending_per_address)"`)

	// A request that is not accepted leaves the connection pending.
	if !first.get("/reject") {
		t.Fatal("no reply")
	}
	waitCounts(t, g, 2, 2)
	if !first.get("/accept") {
		t.Fatal("no reply")
	}
	waitCounts(t, g, 2, 1)
	third := dialLimited(t, address)
	if !third.get("/accept") {
		t.Fatal("a connection within the limit was refused")
	}
	waitCounts(t, g, 3, 1)
	// A pending connection that closes frees its place too.
	second.conn.Close()
	waitCounts(t, g, 2, 0)
}

func TestConnectionLimitIncludesHijackedConnections(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		g, address, logged := limitedServer(t, useTLS, Limits{MaxConnections: 1})
		if useTLS {
			held := dialLimited(t, address)
			waitCounts(t, g, 1, 1)
			closedWithin(t, dialLimited(t, address).conn, 3*time.Second)
			held.conn.Close()
			waitCounts(t, g, 0, 0)
			continue
		}
		tunnel := dialLimited(t, address)
		if !tunnel.get("/hijack") {
			t.Fatal("no reply")
		}
		waitCounts(t, g, 1, 0)
		closedWithin(t, dialLimited(t, address).conn, 3*time.Second)
		waitLogged(t, logged, `error="closed: over the limit of 1 open connections (advanced.listeners.max_connections)"`)
		tunnel.conn.Close()
		waitCounts(t, g, 0, 0)
		if !dialLimited(t, address).get("/accept") {
			t.Fatal("a connection was refused after the other one closed")
		}
	}
}

func TestSetLimitsKeepsOpenConnections(t *testing.T) {
	g, address, _ := limitedServer(t, false, Limits{})
	first, second := dialLimited(t, address), dialLimited(t, address)
	if !first.get("/accept") || !second.get("/accept") {
		t.Fatal("no reply")
	}
	g.SetLimits(Limits{MaxConnections: 1})
	if !first.get("/accept") || !second.get("/accept") {
		t.Fatal("a lower limit closed an open connection")
	}
	closedWithin(t, dialLimited(t, address).conn, 3*time.Second)
	first.conn.Close()
	waitCounts(t, g, 1, 0)
	closedWithin(t, dialLimited(t, address).conn, 3*time.Second)
	g.SetLimits(Limits{MaxConnections: 2})
	if !dialLimited(t, address).get("/accept") {
		t.Fatal("a higher limit did not apply")
	}
}

func TestAuthTimeoutFreesLimitedConnections(t *testing.T) {
	g, address, _ := authServer(t, false, authLimits())
	settle(t, g, address)
	g.SetLimits(Limits{MaxConnections: 1, MaxPendingPerAddress: 1})
	closedWithin(t, dialLimited(t, address).conn, 3*time.Second)
	waitCounts(t, g, 0, 0)
}

// The addresses of a group share the counts, which stay right when a reload
// removes an address with its connections.
func TestLimitsAreSharedByTheAddressesOfAGroup(t *testing.T) {
	g, first, _ := limitedServer(t, false, Limits{})
	port := listentest.FreePort(t)
	both := append(g.Addrs(), netip.MustParseAddrPort(local(port)))
	g.Reload(listed(t, both[0].String(), local(port)))
	waitDialable(t, local(port))
	settle(t, g, local(port))
	g.SetLimits(Limits{MaxConnections: 2})
	if !dialLimited(t, first).get("/accept") {
		t.Fatal("no reply")
	}
	dialLimited(t, local(port))
	waitCounts(t, g, 2, 1)
	closedWithin(t, dialLimited(t, first).conn, 3*time.Second)
	g.Reload(listed(t, first))
	waitCounts(t, g, 1, 0)
}

func TestConnectionCountsSurviveRaces(t *testing.T) {
	g, address, _ := limitedServer(t, false, Limits{MaxConnections: 8, MaxPendingPerAddress: 4})
	var wg sync.WaitGroup
	for i := range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := net.Dial("tcp", address)
			if err != nil {
				return
			}
			defer conn.Close()
			if i%2 == 0 {
				limitedClient{conn, bufio.NewReader(conn)}.get("/accept")
			}
		}()
	}
	wg.Wait()
	waitCounts(t, g, 0, 0)
}

func TestRefusalIsNotAnAuthTimeout(t *testing.T) {
	g, address, logged := authServer(t, false, authLimits())
	settle(t, g, address)
	g.SetLimits(Limits{MaxConnections: 1})
	held := dialLimited(t, address)
	if !held.get("/accept") {
		t.Fatal("no reply")
	}
	before := strings.Count(logged(), "closed: no accepted request")
	closedWithin(t, dialLimited(t, address).conn, 3*time.Second)
	time.Sleep(2 * testAuthTimeout)
	if after := strings.Count(logged(), "closed: no accepted request"); after != before {
		t.Errorf("a refused connection timed out:\n%s", logged())
	}
}

// Refused connections are events of the access log, which summarizes the
// repeats of a client, and not of the main log.
func TestRefusalsAreAggregatedInTheAccessLog(t *testing.T) {
	dir := t.TempDir()
	mainFile, accessFile := filepath.Join(dir, "main.log"), filepath.Join(dir, "access.log")
	clock := logtest.NewClock(time.Date(2026, 12, 2, 23, 16, 1, 0, time.UTC))
	log, err := logging.OpenWithClock(logging.Config{Level: slog.LevelDebug, File: mainFile, Access: logging.AccessConfig{Enabled: true, File: accessFile}}, io.Discard, clock)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	port := listentest.FreePort(t)
	g, err := Open(Options{Field: "agent_listener.listen", Scheme: "HTTP", Route: "(agent)"}, listed(t, local(port)), log)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- g.Serve(ctx, NewServer(http.HandlerFunc(authHandler), authLimits(), log), false) }()
	defer func() {
		cancel()
		<-done
	}()
	waitDialable(t, local(port))
	settle(t, g, local(port))
	g.SetLimits(Limits{MaxConnections: 1})
	if !dialLimited(t, local(port)).get("/accept") {
		t.Fatal("no reply")
	}
	for range 4 {
		closedWithin(t, dialLimited(t, local(port)).conn, 3*time.Second)
	}
	logged := func() string { data, _ := os.ReadFile(accessFile); return string(data) }
	const reason = `error="closed: over the limit of 1 open connections (advanced.listeners.max_connections)"`
	waitLogged(t, logged, reason)
	if n := strings.Count(logged(), reason); n != 1 {
		t.Fatalf("%d lines before the window ends:\n%s", n, logged())
	}
	clock.Advance(10 * time.Second)
	want := ` 127.0.0.1 - - - route=(agent) ` + reason + ` (3 more events happened)` + "\n"
	if got := logged(); !strings.Contains(got, want) {
		t.Errorf("log = %q, want a summary %q", got, want)
	}
	if data, _ := os.ReadFile(mainFile); strings.Contains(string(data), "max_connections") {
		t.Errorf("main log = %q", data)
	}
}
