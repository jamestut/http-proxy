package proxy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"http-proxy/internal/advanced"
	"http-proxy/internal/advanced/tcptest"
)

// fakeH2Upstream is an upstream proxy that speaks just enough HTTP/2 to answer
// every CONNECT with 200 and to show what the client sends on an idle
// connection. It records the HTTP/2 PING frames it receives and, if answer is
// set, replies to them.
type fakeH2Upstream struct {
	address string
	answer  bool
	// pings receives the time of each PING frame, and closed is closed when
	// the first connection ends. connections counts the connections.
	pings       chan time.Time
	closed      chan struct{}
	connections atomic.Int32
}

func startFakeH2Upstream(t *testing.T, tlsConfig *tls.Config, answer bool) *fakeH2Upstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	f := &fakeH2Upstream{address: ln.Addr().String(), answer: answer, pings: make(chan time.Time, 100), closed: make(chan struct{})}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if f.connections.Add(1) == 1 {
				go func() { f.serve(c, tlsConfig); close(f.closed) }()
			} else {
				go f.serve(c, tlsConfig)
			}
		}
	}()
	return f
}

func (f *fakeH2Upstream) serve(conn net.Conn, tlsConfig *tls.Config) {
	defer conn.Close()
	if tlsConfig != nil {
		conn = tls.Server(conn, tlsConfig)
	}
	if _, err := io.ReadFull(conn, make([]byte, len(http2.ClientPreface))); err != nil {
		return
	}
	fr := http2.NewFramer(conn, conn)
	if fr.WriteSettings() != nil {
		return
	}
	for {
		frame, err := fr.ReadFrame()
		if err != nil {
			return
		}
		switch frame := frame.(type) {
		case *http2.SettingsFrame:
			if !frame.IsAck() {
				fr.WriteSettingsAck()
			}
		case *http2.HeadersFrame:
			var block bytes.Buffer
			hpack.NewEncoder(&block).WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
			fr.WriteHeaders(http2.HeadersFrameParam{StreamID: frame.StreamID, BlockFragment: block.Bytes(), EndHeaders: true})
		case *http2.PingFrame:
			if frame.IsAck() {
				continue
			}
			f.pings <- time.Now()
			if f.answer {
				fr.WritePing(true, frame.Data)
			}
		}
	}
}

// selfSignedTLS returns a server configuration for 127.0.0.1 that offers
// HTTP/2, and the pool that trusts it.
func selfSignedTLS(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "upstream"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA: true, BasicConstraintsValid: true, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: []string{"h2"}, MinVersion: tls.VersionTLS12}, pool
}

// pingFixture is an upstream fixture for the fake upstream, over h2c, or over
// TLS with HTTP/2 if useTLS is set.
func pingFixture(t *testing.T, useTLS, answer bool, ping advanced.UpstreamsConfig) (*upstreamFixture, *fakeH2Upstream) {
	t.Helper()
	var serverTLS *tls.Config
	var roots *x509.CertPool
	if useTLS {
		serverTLS, roots = selfSignedTLS(t)
	}
	up := startFakeH2Upstream(t, serverTLS, answer)
	f := newUpstreamFixture(t, up.address, !useTLS, 5*time.Second)
	if useTLS {
		f.up.URL.Scheme = "https"
		f.up.Roots = roots
	}
	f.cfg.UpstreamPing = ping
	close(f.gate.release)
	return f, up
}

func TestUpstreamConnectionPingsAndClosesWhenUnanswered(t *testing.T) {
	for _, tc := range []struct {
		name   string
		useTLS bool
	}{{"h2c", false}, {"TLS", true}} {
		t.Run(tc.name, func(t *testing.T) {
			f, up := pingFixture(t, tc.useTLS, false, advanced.UpstreamsConfig{PingIdle: 100 * time.Millisecond, PingTimeout: 200 * time.Millisecond})
			start := time.Now()
			conn, err := f.dial(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			select {
			case at := <-up.pings:
				if d := at.Sub(start); d < 80*time.Millisecond {
					t.Errorf("first PING after %v, before ping_idle", d)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("no HTTP/2 PING frame arrived")
			}
			select {
			case <-up.closed:
			case <-time.After(3 * time.Second):
				t.Fatal("the connection stayed open although the PING was not answered")
			}
			conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, err := conn.Read(make([]byte, 1)); err == nil {
				t.Error("the tunnel stayed readable after the connection ended")
			}
		})
	}
}

func TestUpstreamConnectionStaysOpenWhenPingsAreAnswered(t *testing.T) {
	f, up := pingFixture(t, false, true, advanced.UpstreamsConfig{PingIdle: 50 * time.Millisecond, PingTimeout: 100 * time.Millisecond})
	conn, err := f.dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for i := range 3 {
		select {
		case <-up.pings:
		case <-time.After(3 * time.Second):
			t.Fatalf("PING frame %d did not arrive", i+1)
		}
	}
	select {
	case <-up.closed:
		t.Fatal("the connection ended although the PINGs were answered")
	case <-time.After(300 * time.Millisecond):
	}
}

// TestUpstreamPingSettingsApplyAfterReload checks that a reload, which makes a
// new Config, makes the next request connect again with the new settings.
func TestUpstreamPingSettingsApplyAfterReload(t *testing.T) {
	f, up := pingFixture(t, false, false, advanced.UpstreamsConfig{PingIdle: time.Hour, PingTimeout: time.Hour})
	first, err := f.dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	select {
	case <-up.pings:
		t.Fatal("a PING arrived before ping_idle")
	case <-time.After(200 * time.Millisecond):
	}

	reloaded := *f.cfg
	reloaded.UpstreamPing = advanced.UpstreamsConfig{PingIdle: 50 * time.Millisecond, PingTimeout: time.Hour}
	f.p.current.Store(&reloaded)
	f.cfg = &reloaded
	second, err := f.dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if n := up.connections.Load(); n != 2 {
		t.Errorf("the upstream saw %d connections, want 2: a reload starts a new one", n)
	}
	select {
	case <-up.pings:
	case <-time.After(3 * time.Second):
		t.Fatal("the new connection does not use the new ping_idle")
	}
}

func TestUpstreamTransportPingDefaults(t *testing.T) {
	for _, plain := range []bool{false, true} {
		tr := upstreamTransport(&Config{}, plain)
		if tr.ReadIdleTimeout != advanced.DefaultPingIdle || tr.PingTimeout != advanced.DefaultPingTimeout || tr.AllowHTTP != plain {
			t.Errorf("plain=%v: %+v", plain, tr)
		}
	}
	cfg := &Config{UpstreamPing: advanced.UpstreamsConfig{PingIdle: 7 * time.Second, PingTimeout: 3 * time.Second}}
	if tr := upstreamTransport(cfg, true); tr.ReadIdleTimeout != 7*time.Second || tr.PingTimeout != 3*time.Second {
		t.Errorf("configured: %+v", tr)
	}
}

// tcpSettingsFixture returns a handler and a Config with TCP settings that
// differ from the defaults, and a server that accepts connections.
func tcpSettingsFixture(t *testing.T) (*proxyHandler, *Config, string, tcptest.Options) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
		}
	}()
	tcp := advanced.TCPConfig{KeepAliveIdle: 21 * time.Second, KeepAliveInterval: 7 * time.Second, KeepAliveCount: 4}
	if advanced.RetransmitSupported() {
		tcp.RetransmitTimeout = 33 * time.Second
	}
	cfg := &Config{TCP: tcp}
	var current atomic.Pointer[Config]
	current.Store(cfg)
	want := tcptest.Options{KeepAlive: true, KeepAliveIdle: tcp.KeepAliveIdle, KeepAliveInterval: tcp.KeepAliveInterval, KeepAliveCount: tcp.KeepAliveCount, Retransmit: tcp.RetransmitTimeout}
	return NewProxyHandler(&current, nil).(*proxyHandler), cfg, ln.Addr().String(), want
}

func checkTCPOptions(t *testing.T, what string, conn net.Conn, want tcptest.Options) {
	t.Helper()
	got, err := tcptest.Read(conn)
	if err != nil {
		t.Skipf("cannot read the socket options: %v", err)
	}
	if got != want {
		t.Errorf("%s: options = %+v, want %+v", what, got, want)
	}
}

func TestDialedConnectionsGetTCPSettings(t *testing.T) {
	p, cfg, address, want := tcpSettingsFixture(t)
	host, port, _ := net.SplitHostPort(address)

	conn, err := p.dialTarget(context.Background(), cfg, address, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	checkTCPOptions(t, "IP address", conn, want)

	// A host name with several addresses goes through the race.
	p.lookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr(host)}, nil
	}
	conn, err = p.dialTarget(context.Background(), cfg, net.JoinHostPort("example.test", port), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	checkTCPOptions(t, "host name", conn, want)

	// The connection to an upstream proxy.
	u, err := url.Parse("http://" + address)
	if err != nil {
		t.Fatal(err)
	}
	up := &Upstream{URL: u}
	raw, cc, err := p.connectUpstream(context.Background(), cfg, "up", up, address)
	if err != nil || cc != nil {
		t.Fatalf("connectUpstream = %v, %v, %v", raw, cc, err)
	}
	defer raw.Close()
	checkTCPOptions(t, "upstream", raw, want)
}
