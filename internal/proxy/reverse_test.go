package proxy

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
)

func TestReverseConfig(t *testing.T) {
	valid := `{"upstreams":{"alice":{"password":"secret"}},"defaults":{"ip":"alice"}}`
	cfg, err := ParseConfig([]byte(valid), "config.json", Reverse)
	if err != nil || cfg.Upstreams["alice"].Auth.Username != "alice" || cfg.Upstreams["alice"].Auth.Password != "secret" {
		t.Fatalf("valid reverse config: %v", err)
	}
	for _, input := range []string{
		`{"upstreams":{"a":{"host":""}}}`,
		`{"upstreams":{"a":{"host":null}}}`,
		`{"upstreams":{"a":{}}}`,
	} {
		if _, err := ParseConfig([]byte(input), "config.json", Reverse); err == nil {
			t.Errorf("accepted invalid config %s", input)
		}
	}
	for _, tc := range []struct{ body, want string }{
		{`{"upstreams":{"a":{"password":"secret","ca":"ca.pem"}}}`, "proxy.upstreams.a.ca: is not supported by the reverse proxy"},
		{`{"upstreams":{"a":{}}}`, "proxy.upstreams.a.password: is required"},
		{`{"upstreams":{"a":null}}`, "proxy.upstreams.a: must be an object"},
		{`{"upstreams":{"a":{"password":""}}}`, "proxy.upstreams.a.password: must not be empty"},
		{`{"upstreams":{"a":{"password":"bad\npassword"}}}`, "proxy.upstreams.a.password: must not contain control characters"},
		{`{"upstreams":{"a":{"password":1}}}`, "proxy.upstreams.a.password: must be a string, not a number"},
		{`{"upstreams":{"a":{"password":"secret","auth":{"type":"basic","username":"a","password":"secret"}}}}`, "proxy.upstreams.a.auth: is not supported by the reverse proxy, where the upstream name and password identify the agent"},
		{`{"upstreams":{"my-agent":{"password":"secret"}}}`, "proxy.upstreams.my-agent: must contain only lowercase ASCII letters and digits"},
		{`{"upstreams":{"Agent":{"password":"secret"}}}`, "proxy.upstreams.Agent: must contain only lowercase ASCII letters and digits"},
		{`{"upstreams":{"":{"password":"secret"}}}`, `proxy.upstreams[""]: must not be empty`},
		{fmt.Sprintf(`{"upstreams":{%q:{"password":"secret"}}}`, strings.Repeat("a", 64)), fmt.Sprintf("proxy.upstreams.%s: must be at most 63 characters", strings.Repeat("a", 64))},
	} {
		_, err := ParseConfig([]byte(tc.body), "config.json", Reverse)
		if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want prefix %q", tc.body, err, tc.want)
		}
	}
	if _, err := ParseConfig([]byte(fmt.Sprintf(`{"upstreams":{%q:{"password":"one"},"b":{"password":"one"}}}`, strings.Repeat("a", 63))), "config.json", Reverse); err != nil {
		t.Fatalf("max-length name and the same password on two upstreams: %v", err)
	}
	if _, err := ParseConfig([]byte(valid), "config.json", Standalone); err == nil {
		t.Fatal("standard upstream accepted without host")
	}
}

func TestReverseDialRoute(t *testing.T) {
	cfg, err := ParseConfig([]byte(`{"upstreams":{"a":{"password":"secret"}},"defaults":{"ip":"a"}}`), "config.json", Reverse)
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
