package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const routeSetsConfig = `{
	"auth":{
		"alice":{"password":"a"},
		"bob":{"password":"b","routes":"guest"},
		"carol":{"password":"c","routes":"open"}
	},
	"upstreams":{"a":{"host":"http://proxy"},"b":{"host":"http://other"}},
	"defaults":{"ip":"a","domain":"a","unqualified_domain":"a"},
	"ip":{"10.0.0.0/8":null,"192.168.0.0/16":false},
	"domain":{"*.example.com":"a","www.example.com":null},
	"route_sets":{
		"guest":{
			"defaults":{"ip":false,"domain":false},
			"ip":{"10.0.0.0/8":false},
			"domain":{"docs.example.com":"b","WWW.example.com.":"b"}
		},
		"open":{"defaults":{"domain":null}}
	}
}`

func TestRouteSetsInheritAndMerge(t *testing.T) {
	cfg, err := loadTestConfig(t, routeSetsConfig)
	if err != nil {
		t.Fatal(err)
	}
	guest := cfg.withRoutes("guest")
	// A key left out keeps its value from the proxy object, and null set by a
	// route set is a value, not a key left out.
	open := cfg.withRoutes("open")
	for _, tc := range []struct {
		name string
		cfg  *Config
		ip   string
		want string
	}{
		{"base 10", cfg, "10.1.1.1", ""},
		{"base public", cfg, "8.8.8.8", "a"},
		{"guest overrides the rule of the same prefix", guest, "10.1.1.1", "(blocked)"},
		{"guest default ip", guest, "8.8.8.8", "(blocked)"},
		{"guest inherits an ip rule it does not name", guest, "192.168.1.1", "(blocked)"},
		{"open inherits ip default", open, "8.8.8.8", "a"},
		{"open inherits ip rule", open, "10.1.1.1", ""},
	} {
		t.Run(tc.name, func(t *testing.T) { checkRoute(t, tc.cfg.RouteIP(netip.MustParseAddr(tc.ip)), tc.want) })
	}
	for _, tc := range []struct {
		name string
		cfg  *Config
		host string
		want string
	}{
		{"base wildcard", cfg, "x.example.com", "a"},
		{"guest adds a rule", guest, "docs.example.com", "b"},
		{"guest replaces the rule of the same name in another spelling", guest, "www.example.com", "b"},
		{"guest inherits a wildcard it does not name", guest, "x.example.com", "a"},
		{"guest default domain", guest, "other.net", "(blocked)"},
		{"guest inherits unqualified_domain", guest, "printer", "a"},
		{"open default domain is null", open, "other.net", ""},
		{"open inherits a domain rule", open, "x.example.com", "a"},
	} {
		t.Run(tc.name, func(t *testing.T) { checkRoute(t, tc.cfg.RouteDomain(tc.host), tc.want) })
	}
	// The configuration of a user is the same one apart from the rules.
	if guest.Upstreams["a"] != cfg.Upstreams["a"] || guest.Auth != cfg.Auth {
		t.Error("route set configuration differs from the proxy object beyond its rules")
	}
	if cfg.withRoutes("") != cfg || cfg.withRoutes("missing") != cfg {
		t.Error("no route set, or an unknown one, should give the proxy object")
	}
}

func TestRouteSetsConfigErrors(t *testing.T) {
	const auth = `"auth":{"a":{"password":"p"%s}}`
	const upstream = `"upstreams":{"a":{"host":"http://proxy"}}`
	for _, tc := range []struct{ body, want string }{
		{`{"route_sets":{"guest":{}}}`, "proxy.route_sets: requires proxy.auth"},
		{`{` + fmt.Sprintf(auth, `,"routes":"guest"`) + `}`, `proxy.auth.a.routes: unknown route set "guest"`},
		{`{` + fmt.Sprintf(auth, `,"routes":""`) + `,"route_sets":{"guest":{}}}`, "proxy.auth.a.routes: must not be empty"},
		{`{` + fmt.Sprintf(auth, `,"routes":false`) + `}`, "proxy.auth.a.routes: must be a string"},
		{`{` + fmt.Sprintf(auth, ``) + `,"route_sets":{"Guest":{}}}`, "proxy.route_sets.Guest: must contain only lowercase ASCII letters, digits, and hyphens"},
		{`{` + fmt.Sprintf(auth, ``) + `,"route_sets":{"guest":null}}`, "proxy.route_sets.guest: must be an object"},
		{`{` + fmt.Sprintf(auth, ``) + `,"route_sets":{"guest":{"extra":1}}}`, `proxy.route_sets.guest: unknown field "extra"`},
		{`{` + fmt.Sprintf(auth, ``) + `,"route_sets":{"guest":{"defaults":{"ip":"x"}}}}`, `proxy.route_sets.guest.defaults.ip: unknown upstream "x"`},
		{`{` + fmt.Sprintf(auth, ``) + `,"route_sets":{"guest":{"defaults":{"ip":true}}}}`, "must be an upstream name, null, or false"},
		{`{` + fmt.Sprintf(auth, ``) + `,"route_sets":{"guest":{"ip":{"10.0.0.0/8":"x"}}}}`, `proxy.route_sets.guest.ip["10.0.0.0/8"]: unknown upstream "x"`},
		{`{` + fmt.Sprintf(auth, ``) + `,"route_sets":{"guest":{"ip":{"10.0.0.0/33":false}}}}`, `proxy.route_sets.guest.ip["10.0.0.0/33"]: must be an IPv4 or IPv6 CIDR prefix`},
		{`{` + fmt.Sprintf(auth, ``) + `,"route_sets":{"guest":{"domain":{"a*.example.com":false}}}}`, `proxy.route_sets.guest.domain["a*.example.com"]: must be a domain name`},
		{`{` + fmt.Sprintf(auth, ``) + `,"route_sets":{"guest":{"ip":{"10.1.0.0/8":false,"10.0.0.0/8":null}}}}`, "conflicts with rule"},
		// A set may name an upstream the proxy object does not use.
		{`{` + upstream + `,` + fmt.Sprintf(auth, `,"routes":"guest"`) + `,"route_sets":{"guest":{"defaults":{"ip":"a"}}}}`, ""},
		// A set that no credential names is allowed.
		{`{` + fmt.Sprintf(auth, ``) + `,"route_sets":{"guest":{}}}`, ""},
		{`{"route_sets":{}}`, ""},
	} {
		for _, mode := range []Mode{Standalone, Reverse} {
			if mode == Reverse && strings.Contains(tc.body, `"host"`) {
				continue
			}
			_, err := ParseConfig([]byte(tc.body), "/config.json", mode)
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("mode %v %s: %v", mode, tc.body, err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("mode %v %s: error = %v, want %q", mode, tc.body, err, tc.want)
			}
		}
	}
}

func TestRouteSetsPerUser(t *testing.T) {
	b := newBlockedProxy(t, routeSetsConfig, "8.8.8.8")
	connect := func(user, pass, target string) int {
		t.Helper()
		conn, err := net.Dial("tcp", strings.TrimPrefix(b.server.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		cred := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", target, target, cred)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}
	// The dialer refuses everything, so a request that is let through is a 502
	// and a blocked one is a 403.
	for _, tc := range []struct {
		user, pass, target string
		want               int
	}{
		{"alice", "a", "192.168.1.1:443", http.StatusForbidden},
		{"alice", "a", "8.8.8.8:443", http.StatusBadGateway},
		{"bob", "b", "8.8.8.8:443", http.StatusForbidden},
		{"bob", "b", "10.1.1.1:443", http.StatusForbidden},
		{"bob", "b", "other.net:443", http.StatusForbidden},
		{"carol", "c", "other.net:443", http.StatusBadGateway},
		{"carol", "c", "192.168.1.1:443", http.StatusForbidden},
		{"bob", "wrong", "8.8.8.8:443", http.StatusProxyAuthRequired},
	} {
		if got := connect(tc.user, tc.pass, tc.target); got != tc.want {
			t.Errorf("%s CONNECT %s: status %d, want %d", tc.user, tc.target, got, tc.want)
		}
	}
}

func TestRouteSetsShareUpstreamPools(t *testing.T) {
	cfg, err := loadTestConfig(t, routeSetsConfig)
	if err != nil {
		t.Fatal(err)
	}
	var current atomic.Pointer[Config]
	current.Store(cfg)
	handler := NewProxyHandler(&current, nil).(*proxyHandler)
	shared := handler.pool(cfg, "a")
	for _, routes := range []string{"guest", "open"} {
		if got := handler.pool(cfg.withRoutes(routes), "a"); got != shared {
			t.Errorf("route set %q has its own pool, so each request would open a new connection to the upstream", routes)
		}
	}
	// A reload replaces the pools, for the users of route sets too.
	reloaded, err := loadTestConfig(t, routeSetsConfig)
	if err != nil {
		t.Fatal(err)
	}
	current.Store(reloaded)
	if handler.pool(reloaded.withRoutes("guest"), "a") == shared {
		t.Error("a reload kept the pool of the previous configuration")
	}
}

func TestRouteSetsChangeOnReload(t *testing.T) {
	load := func(routes string) *Config {
		body := strings.Replace(routeSetsConfig, `"bob":{"password":"b","routes":"guest"}`, `"bob":{"password":"b"`+routes+`}`, 1)
		cfg, err := loadTestConfig(t, body)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	var current atomic.Pointer[Config]
	current.Store(load(`,"routes":"guest"`))
	log, _ := accessLogger(t, true)
	handler := NewProxyHandler(&current, log).(*proxyHandler)
	handler.netDial = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("refused") }
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	status := func() int {
		t.Helper()
		conn, err := net.Dial("tcp", strings.TrimPrefix(server.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		cred := base64.StdEncoding.EncodeToString([]byte("bob:b"))
		fmt.Fprintf(conn, "CONNECT 8.8.8.8:443 HTTP/1.1\r\nHost: 8.8.8.8:443\r\nProxy-Authorization: Basic %s\r\n\r\n", cred)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	if got := status(); got != http.StatusForbidden {
		t.Fatalf("with the guest set: status %d, want %d", got, http.StatusForbidden)
	}
	current.Store(load(`,"routes":"open"`))
	if got := status(); got != http.StatusBadGateway {
		t.Errorf("after the user moved to the open set: status %d, want %d", got, http.StatusBadGateway)
	}
	current.Store(load(``))
	if got := status(); got != http.StatusBadGateway {
		t.Errorf("after the user lost the set: status %d, want %d", got, http.StatusBadGateway)
	}
}

// TestAuthErrorsFollowUsernameOrder checks that, of several users with
// errors, the error is always about the first username in sorted order.
func TestAuthErrorsFollowUsernameOrder(t *testing.T) {
	const body = `{"auth":{"d":{"password":"p","routes":"x"},"c":{"password":""},"b":{},"a":{"password":"p","routes":"y"}}}`
	for range 20 {
		_, err := ParseConfig([]byte(body), "/config.json", Standalone)
		if want := "proxy.auth.b.password: is required"; err == nil || err.Error() != want {
			t.Fatalf("error = %v, want %q", err, want)
		}
	}
	const routes = `{"auth":{"d":{"password":"p","routes":"x"},"a":{"password":"p","routes":"y"}}}`
	for range 20 {
		_, err := ParseConfig([]byte(routes), "/config.json", Standalone)
		if want := `proxy.auth.a.routes: unknown route set "y"`; err == nil || err.Error() != want {
			t.Fatalf("error = %v, want %q", err, want)
		}
	}
}

// TestAuthCredentialsAreSorted checks that the users of proxy.auth are kept in
// username order.
func TestAuthCredentialsAreSorted(t *testing.T) {
	cfg, err := ParseConfig([]byte(`{"auth":{"carol":{"password":"c"},"alice":{"password":"a"},"bob":{"password":"b","routes":"guest"}},"route_sets":{"guest":{}}}`), "/config.json", Standalone)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, cred := range cfg.Auth.Credentials {
		got = append(got, cred.Username+":"+cred.Password)
	}
	if want := "alice:a bob:b carol:c"; strings.Join(got, " ") != want {
		t.Errorf("credentials = %q, want %q", strings.Join(got, " "), want)
	}
	if routes := cfg.Auth.Credentials[1].Routes; routes == nil || *routes != "guest" {
		t.Errorf("routes of bob = %v, want guest", routes)
	}
}
