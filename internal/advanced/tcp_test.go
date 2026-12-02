package advanced

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"http-proxy/internal/advanced/tcptest"
	"http-proxy/internal/logging"
)

func TestParseUpstreams(t *testing.T) {
	for _, raw := range []string{"", `{}`, `{"upstreams": {}}`} {
		cfg, err := parse(t, raw, Upstreams)
		if err != nil || cfg.Upstreams != (UpstreamsConfig{PingIdle: 30 * time.Second, PingTimeout: 15 * time.Second}) {
			t.Errorf("%q: %+v, %v", raw, cfg.Upstreams, err)
		}
	}
	cfg, err := parse(t, `{"upstreams": {"ping_idle": 4, "ping_timeout": 5}}`, Upstreams)
	if err != nil || cfg.Upstreams != (UpstreamsConfig{PingIdle: 4 * time.Second, PingTimeout: 5 * time.Second}) {
		t.Errorf("%+v, %v", cfg.Upstreams, err)
	}
	for raw, want := range map[string]string{
		`{"upstreams": {"ping_idle": 0}}`:     "advanced.upstreams.ping_idle: must be a number of seconds greater than 0, not 0",
		`{"upstreams": {"ping_timeout": -1}}`: "advanced.upstreams.ping_timeout: must be a number of seconds greater than 0, not -1",
		`{"upstreams": {"ping_idle": "x"}}`:   "advanced.upstreams.ping_idle: must be a number, not a string",
		`{"upstreams": {"ping_idle": 1.5}}`:   "advanced.upstreams.ping_idle: must be a whole number, not 1.5",
		`{"upstreams": {"bogus": 1}}`:         `advanced.upstreams: unknown field "bogus"`,
	} {
		if _, err := parse(t, raw, Upstreams); err == nil || err.Error() != want {
			t.Errorf("%s: error = %v, want %q", raw, err, want)
		}
	}
	if _, err := parse(t, `{"upstreams": {}}`, Listeners|Targets|TCP); err == nil || err.Error() != `advanced: unknown field "upstreams"` {
		t.Errorf("group of another program: %v", err)
	}
}

func TestParseTCP(t *testing.T) {
	want := TCPConfig{KeepAliveIdle: 15 * time.Second, KeepAliveInterval: 15 * time.Second, KeepAliveCount: 9}
	for _, raw := range []string{"", `{}`, `{"tcp": {}}`} {
		cfg, err := parse(t, raw, TCP)
		if err != nil || cfg.TCP != want {
			t.Errorf("%q: %+v, %v; want %+v", raw, cfg.TCP, err, want)
		}
	}
	cfg, err := parse(t, `{"tcp": {"keepalive_idle": 1, "keepalive_interval": 2, "keepalive_count": 3, "retransmit_timeout": 4}}`, TCP)
	want = TCPConfig{KeepAliveIdle: time.Second, KeepAliveInterval: 2 * time.Second, KeepAliveCount: 3, RetransmitTimeout: 4 * time.Second}
	if err != nil || cfg.TCP != want {
		t.Errorf("%+v, %v; want %+v", cfg.TCP, err, want)
	}
	for raw, want := range map[string]string{
		`{"tcp": {"keepalive_idle": 0}}`:       "advanced.tcp.keepalive_idle: must be a number of seconds greater than 0, not 0",
		`{"tcp": {"keepalive_interval": -2}}`:  "advanced.tcp.keepalive_interval: must be a number of seconds greater than 0, not -2",
		`{"tcp": {"keepalive_count": 0}}`:      "advanced.tcp.keepalive_count: must be a number greater than 0, not 0",
		`{"tcp": {"keepalive_count": -1}}`:     "advanced.tcp.keepalive_count: must be a number greater than 0, not -1",
		`{"tcp": {"keepalive_count": 1.5}}`:    "advanced.tcp.keepalive_count: must be a whole number, not 1.5",
		`{"tcp": {"retransmit_timeout": 0}}`:   "advanced.tcp.retransmit_timeout: must be a number of seconds greater than 0, not 0",
		`{"tcp": {"retransmit_timeout": "5"}}`: "advanced.tcp.retransmit_timeout: must be a number, not a string",
		`{"tcp": {"bogus": 1}}`:                `advanced.tcp: unknown field "bogus"`,
	} {
		if _, err := parse(t, raw, TCP); err == nil || err.Error() != want {
			t.Errorf("%s: error = %v, want %q", raw, err, want)
		}
	}
	if _, err := parse(t, `{"tcp": {}}`, Listeners); err == nil || err.Error() != `advanced: unknown field "tcp"` {
		t.Errorf("group of another program: %v", err)
	}
}

func TestTCPBounds(t *testing.T) {
	cfg, err := parse(t, `{"tcp": {"keepalive_idle": 32767, "keepalive_interval": 32767, "keepalive_count": 127, "retransmit_timeout": 2147483}}`, TCP)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TCP.KeepAliveIdle != 32767*time.Second || cfg.TCP.KeepAliveCount != 127 || cfg.TCP.RetransmitTimeout != 2147483*time.Second {
		t.Errorf("maximums = %+v", cfg.TCP)
	}
	for raw, want := range map[string]string{
		`{"tcp": {"keepalive_idle": 32768}}`:                   "advanced.tcp.keepalive_idle: is too large, the maximum is 32767 seconds",
		`{"tcp": {"keepalive_interval": 32768}}`:               "advanced.tcp.keepalive_interval: is too large, the maximum is 32767 seconds",
		`{"tcp": {"keepalive_count": 128}}`:                    "advanced.tcp.keepalive_count: is too large, the maximum is 127",
		`{"tcp": {"retransmit_timeout": 2147484}}`:             "advanced.tcp.retransmit_timeout: is too large, the maximum is 2147483 seconds",
		`{"tcp": {"retransmit_timeout": 4294968}}`:             "advanced.tcp.retransmit_timeout: is too large, the maximum is 2147483 seconds",
		`{"tcp": {"retransmit_timeout": 9223372036854775807}}`: "advanced.tcp.retransmit_timeout: is too large",
	} {
		_, err := parse(t, raw, TCP)
		if err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("%s: error = %v, want %q", raw, err, want)
		}
	}
}

// TestTCPMaximumsReachTheSocket checks that the largest values are accepted by
// the operating system and read back unchanged.
func TestTCPMaximumsReachTheSocket(t *testing.T) {
	cfg := TCPConfig{KeepAliveIdle: MaxKeepAliveSeconds * time.Second, KeepAliveInterval: MaxKeepAliveSeconds * time.Second, KeepAliveCount: MaxKeepAliveCount}
	if retransmitSupported {
		cfg.RetransmitTimeout = MaxRetransmitSeconds * time.Second
	}
	accepted, dialed := tcpPair(t, cfg)
	for name, conn := range map[string]net.Conn{"accepted": accepted, "dialed": dialed} {
		got, err := tcptest.Read(conn)
		if err != nil {
			t.Skipf("cannot read the socket options: %v", err)
		}
		want := tcptest.Options{KeepAlive: true, KeepAliveIdle: cfg.KeepAliveIdle, KeepAliveInterval: cfg.KeepAliveInterval, KeepAliveCount: cfg.KeepAliveCount, Retransmit: cfg.RetransmitTimeout}
		if got != want {
			t.Errorf("%s: options = %+v, want %+v", name, got, want)
		}
	}
}

func TestRetransmitTimeoutUnsupported(t *testing.T) {
	defer func(v bool) { retransmitSupported = v }(retransmitSupported)
	retransmitSupported = false
	want := "advanced.tcp.retransmit_timeout: is not supported on " + runtime.GOOS
	if _, err := parse(t, `{"tcp": {"retransmit_timeout": 5}}`, TCP); err == nil || err.Error() != want {
		t.Errorf("error = %v, want %q", err, want)
	}
	// Leaving it out is always valid.
	if _, err := parse(t, `{"tcp": {"keepalive_idle": 5}}`, TCP); err != nil {
		t.Errorf("without retransmit_timeout: %v", err)
	}
}

func TestTCPChangeOnReload(t *testing.T) {
	file := filepath.Join(t.TempDir(), "main.log")
	log, err := logging.Open(logging.Config{Level: slog.LevelInfo, File: file}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	old, _ := parse(t, ``, TCP|Upstreams)
	for key, change := range map[string]func(*Config){
		"keepalive_idle":     func(c *Config) { c.TCP.KeepAliveIdle *= 2 },
		"keepalive_interval": func(c *Config) { c.TCP.KeepAliveInterval *= 2 },
		"keepalive_count":    func(c *Config) { c.TCP.KeepAliveCount++ },
		"retransmit_timeout": func(c *Config) { c.TCP.RetransmitTimeout = time.Minute },
	} {
		changed := old
		change(&changed)
		if err := CheckReload(old, changed); err != nil {
			t.Errorf("%s is reloadable: %v", key, err)
		}
		os.Truncate(file, 0)
		WarnReload(log, old, changed)
		data, _ := os.ReadFile(file)
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		wantSuffix := " [warn] advanced.tcp." + key + " changed; the new value applies to connections accepted or opened afterwards"
		if len(lines) != 1 || !strings.HasSuffix(lines[0], wantSuffix) {
			t.Errorf("%s: log = %q", key, data)
		}
	}

	// The ping settings of upstreams apply to new requests and log nothing.
	changed := old
	changed.Upstreams.PingIdle *= 2
	changed.Upstreams.PingTimeout *= 2
	os.Truncate(file, 0)
	if err := CheckReload(old, changed); err != nil {
		t.Errorf("upstreams are reloadable: %v", err)
	}
	WarnReload(log, old, changed)
	if data, _ := os.ReadFile(file); len(data) != 0 {
		t.Errorf("log = %q, want nothing", data)
	}
}

// tcpPair returns the two ends of a loopback connection. The server end is
// accepted through apply, if it is not nil, and the client end is dialed
// through dial.
func tcpPair(t *testing.T, cfg TCPConfig) (accepted, dialed net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	type result struct {
		conn net.Conn
		err  error
	}
	got := make(chan result, 1)
	go func() {
		c, err := ln.Accept()
		got <- result{c, err}
	}()
	dialed, err = cfg.Dialer().DialContext(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dialed.Close() })
	r := <-got
	if r.err != nil {
		t.Fatal(r.err)
	}
	t.Cleanup(func() { r.conn.Close() })
	if err := cfg.Apply(r.conn); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	return r.conn, dialed
}

func TestTCPSettingsReachTheSocket(t *testing.T) {
	cfg := TCPConfig{KeepAliveIdle: 21 * time.Second, KeepAliveInterval: 7 * time.Second, KeepAliveCount: 4}
	if retransmitSupported {
		cfg.RetransmitTimeout = 33 * time.Second
	}
	accepted, dialed := tcpPair(t, cfg)
	for name, conn := range map[string]net.Conn{"accepted": accepted, "dialed": dialed} {
		got, err := tcptest.Read(conn)
		if err != nil {
			t.Skipf("cannot read the socket options: %v", err)
		}
		want := tcptest.Options{KeepAlive: true, KeepAliveIdle: cfg.KeepAliveIdle, KeepAliveInterval: cfg.KeepAliveInterval, KeepAliveCount: cfg.KeepAliveCount, Retransmit: cfg.RetransmitTimeout}
		if got != want {
			t.Errorf("%s: options = %+v, want %+v", name, got, want)
		}
	}
}

func TestRetransmitTimeoutStaysUnsetByDefault(t *testing.T) {
	accepted, dialed := tcpPair(t, TCPConfig{})
	for name, conn := range map[string]net.Conn{"accepted": accepted, "dialed": dialed} {
		got, err := tcptest.Read(conn)
		if err != nil {
			t.Skipf("cannot read the socket options: %v", err)
		}
		// The zero value stands for the defaults.
		want := tcptest.Options{KeepAlive: true, KeepAliveIdle: DefaultKeepAliveIdle, KeepAliveInterval: DefaultKeepAliveInterval, KeepAliveCount: DefaultKeepAliveCount}
		if got != want {
			t.Errorf("%s: options = %+v, want %+v", name, got, want)
		}
	}
}

func TestApplyLeavesOtherConnectionsAlone(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if err := (TCPConfig{RetransmitTimeout: time.Second}).Apply(a); err != nil {
		t.Errorf("Apply on a connection that is not TCP: %v", err)
	}
}
