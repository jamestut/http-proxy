package proxy

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"
)

func TestReverseConfig(t *testing.T) {
	valid := `{"upstreams":{"a":{"auth":{"type":"basic","username":"alice","password":"secret"}}},"defaults":{"ip":"a"}}`
	cfg, err := ParseConfig([]byte(valid), "config.json", Reverse)
	if err != nil || cfg.Upstreams["a"].Auth.Username != "alice" {
		t.Fatalf("valid reverse config: %v", err)
	}
	for _, input := range []string{
		`{"upstreams":{"a":{"host":""}}}`,
		`{"upstreams":{"a":{"host":null}}}`,
		`{"upstreams":{"a":{}}}`,
		`{"upstreams":{"a":{"auth":{"type":"basic","username":"alice","password":"one"}},"b":{"auth":{"type":"basic","username":"alice","password":"one"}}}}`,
	} {
		if _, err := ParseConfig([]byte(input), "config.json", Reverse); err == nil {
			t.Errorf("accepted invalid config %s", input)
		}
	}
	_, err = ParseConfig([]byte(`{"upstreams":{"a":{"auth":{"type":"basic","username":"alice","password":"secret"},"ca":"ca.pem"}}}`), "config.json", Reverse)
	if want := "proxy.upstreams.a.ca: is not supported by the reverse proxy"; err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Errorf("ca on a reverse proxy upstream: error = %v, want prefix %q", err, want)
	}
	if _, err := ParseConfig([]byte(`{"upstreams":{"a":{"auth":{"type":"basic","username":"alice","password":"one"}},"b":{"auth":{"type":"basic","username":"alice","password":"two"}}}}`), "config.json", Reverse); err != nil {
		t.Fatalf("same username with different passwords: %v", err)
	}
	if _, err := ParseConfig([]byte(valid), "config.json", Standalone); err == nil {
		t.Fatal("standard upstream accepted without host")
	}
}

func TestReverseDialRoute(t *testing.T) {
	cfg, err := ParseConfig([]byte(`{"upstreams":{"a":{"auth":{"type":"basic","username":"alice","password":"secret"}}},"defaults":{"ip":"a"}}`), "config.json", Reverse)
	if err != nil {
		t.Fatal(err)
	}
	var current atomic.Pointer[Config]
	current.Store(cfg)
	called := false
	p := NewReverseProxyHandler(&current, func(_ context.Context, name, target string) (net.Conn, error) {
		called = true
		if name != "a" || target != "127.0.0.1:1234" {
			t.Errorf("dial received %q, %q", name, target)
		}
		return nil, context.Canceled
	}, nil).(*proxyHandler)
	_, err = p.dialTarget(context.Background(), cfg, "127.0.0.1:1234", nil)
	if !called || err == nil || !strings.Contains(err.Error(), "canceled") {
		t.Fatalf("callback called=%v error=%v", called, err)
	}
}
