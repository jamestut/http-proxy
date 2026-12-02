package listen

import (
	"net"
	"testing"
	"time"

	"http-proxy/internal/advanced"
	"http-proxy/internal/advanced/tcptest"
	"http-proxy/internal/listen/listentest"
)

// acceptOne accepts the next connection of the only listener of g, which a
// new connection to its address triggers.
func acceptOne(t *testing.T, g *Group, address string) net.Conn {
	t.Helper()
	g.mu.Lock()
	var l *listener
	for _, v := range g.listeners {
		l = v
	}
	g.mu.Unlock()
	type result struct {
		conn net.Conn
		err  error
	}
	got := make(chan result, 1)
	go func() {
		c, err := l.Accept()
		got <- result{c, err}
	}()
	client, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	r := <-got
	if r.err != nil {
		t.Fatal(r.err)
	}
	t.Cleanup(func() { r.conn.Close() })
	return r.conn
}

func TestAcceptedConnectionsGetTCPSettings(t *testing.T) {
	log, _ := debugLogger(t)
	port := listentest.FreePort(t)
	first := advanced.TCPConfig{KeepAliveIdle: 21 * time.Second, KeepAliveInterval: 7 * time.Second, KeepAliveCount: 4, RetransmitTimeout: 33 * time.Second}
	g, err := Open(Options{Field: "listen", Scheme: "HTTP", TCP: first}, listed(t, local(port)), log)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()

	read := func(c net.Conn) tcptest.Options {
		t.Helper()
		opts, err := tcptest.Read(c.(*trackedConn).Conn)
		if err != nil {
			t.Skipf("cannot read the socket options: %v", err)
		}
		return opts
	}
	want := func(c advanced.TCPConfig) tcptest.Options {
		return tcptest.Options{KeepAlive: true, KeepAliveIdle: c.KeepAliveIdle, KeepAliveInterval: c.KeepAliveInterval, KeepAliveCount: c.KeepAliveCount, Retransmit: c.RetransmitTimeout}
	}
	if !advanced.RetransmitSupported() {
		first.RetransmitTimeout = 0
		g.SetTCP(first)
	}
	conn := acceptOne(t, g, local(port))
	if got := read(conn); got != want(first) {
		t.Errorf("options = %+v, want %+v", got, want(first))
	}

	// A reload changes the settings of the connections accepted afterwards,
	// and leaves the connection that is open as it is.
	second := advanced.TCPConfig{KeepAliveIdle: 40 * time.Second, KeepAliveInterval: 9 * time.Second, KeepAliveCount: 2}
	g.SetTCP(second)
	later := acceptOne(t, g, local(port))
	if got := read(later); got != want(second) {
		t.Errorf("after SetTCP: options = %+v, want %+v", got, want(second))
	}
	if got := read(conn); got != want(first) {
		t.Errorf("open connection: options = %+v, want %+v", got, want(first))
	}
}
