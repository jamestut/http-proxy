package reverse

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"http-proxy/internal/advanced"
	"http-proxy/internal/configfile"
	"http-proxy/internal/listen"
	"http-proxy/internal/listen/listentest"
	"http-proxy/internal/logging"
)

// agentRequest returns the registration of an agent without credentials, for a
// client if address is the URL of a server, and for a handler if it is empty.
func agentRequest(address string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, address+registerPath, nil)
	if address != "" {
		r.RequestURI = ""
	}
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Upgrade", linkProtocol)
	return r
}

// upgradeHandler accepts every registration, and calls serve with the link,
// which ends when serve returns.
func upgradeHandler(serve func(*linkConn)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			panic(err)
		}
		c := newLinkConn(conn)
		defer c.Close()
		if _, err := io.WriteString(conn, acceptUpgrade); err != nil {
			return
		}
		if err := c.unread(rw.Reader); err != nil {
			panic(err)
		}
		serve(c)
	})
}

// flushWriter sends what is written at once.
type flushWriter struct {
	w http.ResponseWriter
	f http.Flusher
}

func (w flushWriter) Write(p []byte) (int, error) {
	n, err := w.w.Write(p)
	w.f.Flush()
	return n, err
}

// serveAgents serves s on a plain listener that is set up as the reverse proxy
// program sets up the one for agents, with the default settings as change
// leaves them. It returns the address, and a function that stops it.
func serveAgents(t *testing.T, s *Server, log *logging.Logger, change func(*advanced.ListenersConfig)) (string, func()) {
	t.Helper()
	defaults, err := advanced.Parse(nil, advanced.Listeners)
	if err != nil {
		t.Fatal(err)
	}
	settings := defaults.Listeners
	if change != nil {
		change(&settings)
	}
	addr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(listentest.FreePort(t)))
	g, err := listen.Open(listen.Options{Field: "agent_listener.listen", Scheme: "HTTP", Route: agentRoute, AuthTimeout: settings.AuthTimeout, Limits: listen.LimitsOf(settings)}, configfile.Listen{Addrs: []netip.AddrPort{addr}}, log)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = g.Serve(ctx, listen.NewServer(s.Handler(), settings, log), false)
	}()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			<-done
		})
	}
	t.Cleanup(stop)
	for range 100 {
		if c, err := net.Dial("tcp", addr.String()); err == nil {
			c.Close()
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	return addr.String(), stop
}

// registerRaw registers the agent "agent" with the server at address, and
// returns the link, which nothing serves.
func registerRaw(t *testing.T, address string) *linkConn {
	t.Helper()
	host := strings.TrimPrefix(address, "http://")
	conn, err := net.Dial("tcp", host)
	if err != nil {
		t.Fatal(err)
	}
	c := newLinkConn(conn)
	t.Cleanup(func() { c.Close() })
	if status, err := register(context.Background(), c, host, "agent", "secret"); err != nil || status != http.StatusSwitchingProtocols {
		t.Fatalf("register = %d, %v", status, err)
	}
	return c
}
