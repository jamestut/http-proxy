package proxy

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func loadTestConfig(t *testing.T, body string) (*Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return loadTestFile(t, path)
}

func loadTestFile(t *testing.T, path string) (*Config, error) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return ParseConfig(data, path, Standalone)
}

func TestRoutingDecisions(t *testing.T) {
	cfg, err := loadTestConfig(t, `{
		"upstreams":{"a":{"host":"http://proxy"},"b":{"host":"https://proxy"}},
		"defaults":{"ip":"a","domain":"b","unqualified_domain":"a"},
		"ip":{"10.0.0.0/8":null,"10.4.0.0/16":"b","2001:db8::/32":"b","2001:db8:1::/48":null},
		"domain":{"*.example.com":"a","*.nested.example.com":null,"site.nested.example.com":"b","local":null}
	}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ addr, want string }{
		{"8.8.8.8", "a"}, {"10.1.2.3", ""}, {"10.4.2.3", "b"},
		{"::ffff:10.4.2.3", "b"}, {"2001:db8:2::1", "b"}, {"2001:db8:1::1", ""},
	} {
		t.Run(tc.addr, func(t *testing.T) { checkRoute(t, cfg.RouteIP(netip.MustParseAddr(tc.addr)), tc.want) })
	}
	for _, tc := range []struct{ host, want string }{
		{"example.com", "b"}, {"one.example.com", "a"}, {"deep.one.EXAMPLE.com.", "a"},
		{"a.nested.example.com", ""}, {"site.nested.example.com", "b"},
		{"nested.example.com", "a"}, {"local", ""}, {"printer", "a"},
	} {
		t.Run(tc.host, func(t *testing.T) { checkRoute(t, cfg.RouteDomain(tc.host), tc.want) })
	}
}

// checkRoute compares a route to want, where "" is the direct route and
// "(blocked)" the blocked one.
func checkRoute(t *testing.T, actual Route, want string) {
	t.Helper()
	if want == "" {
		want = "(direct)"
	}
	if actual.String() != want {
		t.Fatalf("got route %q, want %q", actual, want)
	}
}

func TestBlockedRoutingDecisions(t *testing.T) {
	cfg, err := loadTestConfig(t, `{
		"upstreams":{"a":{"host":"http://proxy"}},
		"defaults":{"ip":false,"domain":false,"unqualified_domain":false},
		"ip":{"10.0.0.0/8":false,"10.1.0.0/16":null,"10.1.2.0/24":false,"10.9.0.0/16":"a","2001:db8::/32":false,"2001:db8:1::/48":null},
		"domain":{"*.example.com":false,"*.ok.example.com":null,"www.ok.example.com":false,"example.com":"a","local":null,"*.corp":"a","host.corp":false}
	}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ addr, want string }{
		{"8.8.8.8", "(blocked)"}, {"10.0.0.1", "(blocked)"}, {"10.1.1.1", ""}, {"10.1.2.3", "(blocked)"},
		{"10.9.1.1", "a"}, {"::ffff:10.0.0.1", "(blocked)"}, {"::ffff:10.1.1.1", ""},
		{"2001:db8:2::1", "(blocked)"}, {"2001:db8:1::1", ""},
	} {
		t.Run(tc.addr, func(t *testing.T) { checkRoute(t, cfg.RouteIP(netip.MustParseAddr(tc.addr)), tc.want) })
	}
	for _, tc := range []struct{ host, want string }{
		// The exact name beats the wildcard, and a longer wildcard beats a shorter one.
		{"example.com", "a"}, {"one.example.com", "(blocked)"}, {"deep.ONE.example.com.", "(blocked)"},
		{"x.ok.example.com", ""}, {"ok.example.com", "(blocked)"}, {"www.ok.example.com", "(blocked)"},
		{"local", ""}, {"printer", "(blocked)"}, {"other.net", "(blocked)"},
		{"x.corp", "a"}, {"host.corp", "(blocked)"},
	} {
		t.Run(tc.host, func(t *testing.T) { checkRoute(t, cfg.RouteDomain(tc.host), tc.want) })
	}
	// A default that is not set is null, not blocked.
	cfg, err = loadTestConfig(t, `{"ip":{"10.0.0.0/8":false},"domain":{"blocked.example":false}}`)
	if err != nil {
		t.Fatal(err)
	}
	checkRoute(t, cfg.RouteIP(netip.MustParseAddr("8.8.8.8")), "")
	checkRoute(t, cfg.RouteDomain("example.com"), "")
	checkRoute(t, cfg.RouteDomain("printer"), "")
}

func TestBlockedRouteConfig(t *testing.T) {
	for _, body := range []string{
		`{"defaults":{"ip":false}}`,
		`{"defaults":{"domain":false}}`,
		`{"defaults":{"unqualified_domain":false}}`,
		`{"ip":{"10.0.0.0/8":false}}`,
		`{"domain":{"example.com":false}}`,
		`{"domain":{"*.example.com":false}}`,
		// The same rule written twice agrees with itself.
		`{"ip":{"10.1.0.0/8":false,"10.0.0.0/8":false}}`,
		`{"domain":{"EXAMPLE.COM":false,"example.com.":false}}`,
		// A blocked route needs no upstreams.
		`{"upstreams":{},"ip":{"::/0":false}}`,
	} {
		for _, mode := range []Mode{Standalone, Reverse, Agent} {
			if _, err := ParseConfig([]byte(body), "/config.json", mode); err != nil {
				t.Errorf("mode %v %s: %v", mode, body, err)
			}
		}
	}
	const upstream = `"upstreams":{"a":{"host":"http://proxy"}}`
	for _, tc := range []struct{ body, want string }{
		{`{` + upstream + `,"ip":{"10.1.0.0/8":false,"10.0.0.0/8":null}}`, "conflicts with rule"},
		{`{` + upstream + `,"ip":{"10.1.0.0/8":null,"10.0.0.0/8":false}}`, "conflicts with rule"},
		{`{` + upstream + `,"ip":{"10.1.0.0/8":false,"10.0.0.0/8":"a"}}`, "conflicts with rule"},
		{`{` + upstream + `,"domain":{"EXAMPLE.COM":false,"example.com.":"a"}}`, "conflicts with rule"},
		{`{"domain":{"EXAMPLE.COM":false,"example.com.":null}}`, "conflicts with rule"},
		{`{"domain":{"*.example.com":null,"*.EXAMPLE.com":false}}`, "conflicts with rule"},
		// The string that names the route is not the boolean.
		{`{"defaults":{"ip":"false"}}`, `proxy.defaults.ip: unknown upstream "false"`},
		{`{"ip":{"10.0.0.0/8":"(blocked)"}}`, `proxy.ip["10.0.0.0/8"]: unknown upstream "(blocked)"`},
		{`{"ip":{"10.0.0.0/33":false}}`, `proxy.ip["10.0.0.0/33"]: must be an IPv4 or IPv6 CIDR prefix`},
		{`{"domain":{"a*.example.com":false}}`, `proxy.domain["a*.example.com"]: must be a domain name or *.domain pattern`},
	} {
		_, err := ParseConfig([]byte(tc.body), "/config.json", Standalone)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want %q", tc.body, err, tc.want)
		}
	}
}

func TestConfigValidation(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"unknown field", `{"mystery":1}`},
		{"null config", `null`},
		{"trailing object", `{} {}`},
		{"invalid JSON", `{"auth":{},}`},
		{"unpaired high surrogate", `{"auth":{"type":"basic","credentials":[{"username":"a","password":"\ud800"}]}}`},
		{"unpaired low surrogate", `{"auth":{"type":"basic","credentials":[{"username":"a","password":"\udc00"}]}}`},
		{"missing auth type", `{"auth":{"credentials":[{"username":"a","password":"b"}]}}`},
		{"empty credential list", `{"auth":{"type":"basic","credentials":[]}}`},
		{"bad username", `{"auth":{"type":"basic","credentials":[{"username":"A","password":"b"}]}}`},
		{"username too long", fmt.Sprintf(`{"auth":{"type":"basic","credentials":[{"username":%q,"password":"b"}]}}`, strings.Repeat("a", 64))},
		{"hyphen in username", `{"auth":{"type":"basic","credentials":[{"username":"a-b","password":"b"}]}}`},
		{"colon in username", `{"auth":{"type":"basic","credentials":[{"username":"a:b","password":"b"}]}}`},
		{"empty password", `{"auth":{"type":"basic","credentials":[{"username":"a","password":""}]}}`},
		{"control password", `{"auth":{"type":"basic","credentials":[{"username":"a","password":"bad\npassword"}]}}`},
		{"empty upstream name", `{"upstreams":{"":{"host":"http://proxy"}}}`},
		{"uppercase upstream name", `{"upstreams":{"Office":{"host":"http://proxy"}}}`},
		{"space in upstream name", `{"upstreams":{"my office":{"host":"http://proxy"}}}`},
		{"underscore in upstream name", `{"upstreams":{"my_office":{"host":"http://proxy"}}}`},
		{"upstream name too long", fmt.Sprintf(`{"upstreams":{%q:{"host":"http://proxy"}}}`, strings.Repeat("a", 128))},
		{"bad upstream auth", `{"upstreams":{"a":{"host":"http://proxy","auth":{"type":"apikey","username":"a","password":"b"}}}}`},
		{"missing upstream", `{"defaults":{"ip":"missing"}}`},
		{"missing rule upstream", `{"domain":{"example.com":"missing"}}`},
		{"invalid prefix", `{"ip":{"10.0.0.0/33":null}}`},
		{"conflicting prefixes", `{"upstreams":{"a":{"host":"http://proxy"}},"ip":{"10.1.0.0/8":"a","10.0.0.0/8":null}}`},
		{"bad domain wildcard", `{"domain":{"a*.example.com":null}}`},
		{"conflicting domain names", `{"upstreams":{"a":{"host":"http://proxy"}},"domain":{"EXAMPLE.COM":"a","example.com.":null}}`},
		{"invalid scheme", `{"upstreams":{"a":{"host":"socks5://proxy"}}}`},
		{"credentials in URL", `{"upstreams":{"a":{"host":"http://user:pass@proxy"}}}`},
		{"upstream path", `{"upstreams":{"a":{"host":"http://proxy/path"}}}`},
		{"bad upstream port", `{"upstreams":{"a":{"host":"http://proxy:65536"}}}`},
		{"unbracketed IPv6", `{"upstreams":{"a":{"host":"http://::1:80"}}}`},
		{"multiple ports", `{"upstreams":{"a":{"host":"http://proxy:80:90"}}}`},
		{"unpaired cert", `{"tls":{"cert":"cert.pem"}}`},
		{"missing CA", `{"upstreams":{"a":{"host":"https://proxy","ca":"missing.pem"}}}`},
		{"missing host", `{"upstreams":{"a":{}}}`},
		{"old defaults key", `{"defaults":{"unqualified-domain":null}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := loadTestConfig(t, tc.body); err == nil {
				t.Fatal("expected invalid config")
			}
		})
	}
	cfg, err := loadTestConfig(t, `{"auth":{"type":"basic","credentials":[{"username":"hello123","password":"你好:world"}]}}`)
	if err != nil || cfg.Auth.Credentials[0].Password != "你好:world" {
		t.Fatalf("UTF-8 password with colon: cfg=%v, err=%v", cfg, err)
	}
	cfg, err = loadTestConfig(t, `{"auth":{"type":"basic","credentials":[{"username":"a","password":"\ud83d\ude00"}]}}`)
	if err != nil || cfg.Auth.Credentials[0].Password != "😀" {
		t.Fatalf("valid surrogate pair: cfg=%v, err=%v", cfg, err)
	}
	maxUser := strings.Repeat("a", 63)
	maxUpstream := strings.Repeat("a-", 63) + "b"
	cfg, err = loadTestConfig(t, fmt.Sprintf(`{
		"auth":{"type":"basic","credentials":[{"username":%q,"password":"p"}]},
		"upstreams":{
			"-":{"host":"http://proxy"},
			"direct":{"host":"http://proxy"},
			%q:{"host":"http://proxy"}
		}
	}`, maxUser, maxUpstream))
	if err != nil {
		t.Fatalf("valid max-length username and hyphenated upstreams: %v", err)
	}
	if cfg.Auth.Credentials[0].Username != maxUser || cfg.Upstreams["-"] == nil || cfg.Upstreams["direct"] == nil || cfg.Upstreams[maxUpstream] == nil {
		t.Fatalf("missing expected max-length/hyphenated entries: %+v", cfg)
	}
}

func TestTLSFilesRelativeToConfig(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	for name, data := range map[string][]byte{"cert.pem": certPEM, "key.pem": keyPEM, "ca.pem": certPEM} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(`{"tls":{"cert":"cert.pem","key":"key.pem"},"upstreams":{"a":{"host":"https://proxy","ca":"ca.pem"},"b":{"host":"https://proxy"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadTestFile(t, path)
	if err != nil {
		t.Fatal(err)
	}
	if err := AddCACertificates(x509.NewCertPool(), append(certPEM, []byte("junk")...)); err == nil {
		t.Fatal("invalid trailing CA content accepted")
	}
	if cfg.Certificate == nil || cfg.Upstreams["a"].Roots == nil {
		t.Fatal("expected certificate and CA pool")
	}
	if cfg.Upstreams["b"].Roots != nil {
		t.Fatal("upstream without ca must use the system trust pool")
	}
	if err := os.WriteFile(filepath.Join(dir, "cert.pem"), []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err = loadTestFile(t, path)
	if err == nil || !strings.Contains(fmt.Sprint(err), "proxy.tls.cert: load certificate and key") {
		t.Fatalf("expected TLS file error, got %v", err)
	}
}

func TestConfigErrorMessages(t *testing.T) {
	for _, tc := range []struct{ body, want string }{
		{`null`, "proxy: must be a JSON object"},
		{``, "proxy: is required"},
		{`{"auth":{"type":"digest","credentials":[]}}`, `proxy.auth.type: must be "basic"`},
		{`{"auth":{"type":"basic","credentials":[{"username":"a","password":"b"},{"username":"B","password":"b"}]}}`, "proxy.auth.credentials[1].username: must contain only lowercase ASCII letters and digits"},
		{fmt.Sprintf(`{"auth":{"type":"basic","credentials":[{"username":%q,"password":"b"}]}}`, strings.Repeat("a", 64)), "proxy.auth.credentials[0].username: must be at most 63 characters"},
		{`{"auth":{"type":"basic","credentials":[{"username":"a","password":"\ud800"}]}}`, "proxy: contains an unpaired Unicode surrogate escape"},
		{`{"upstreams":{"office":{"host":"socks5://proxy"}}}`, "proxy.upstreams.office.host: must be an HTTP or HTTPS proxy URL"},
		{`{"upstreams":{"":{"host":"http://proxy"}}}`, `proxy.upstreams[""]: must not be empty`},
		{`{"upstreams":{"my office":{"host":"http://proxy"}}}`, `proxy.upstreams["my office"]: must contain only lowercase ASCII letters, digits, and hyphens`},
		{fmt.Sprintf(`{"upstreams":{%q:{"host":"http://proxy"}}}`, strings.Repeat("a", 128)), fmt.Sprintf("proxy.upstreams.%s: must be at most 127 characters", strings.Repeat("a", 128))},
		{`{"upstreams":{"a":{"host":"http://proxy","auth":{"type":"basic","username":"a","password":""}}}}`, "proxy.upstreams.a.auth.password: must not be empty"},
		{`{"upstreams":{"a":{"host":"http://proxy:0"}}}`, `proxy.upstreams.a.host: port must be a number from 1 to 65535, not "0"`},
		{`{"upstreams":{"a":{"host":"http://proxy#"}}}`, `proxy.upstreams.a.host: must be an HTTP or HTTPS proxy URL`},
		{`{"upstreams":{"a":{"host":"http://proxy:3128#"}}}`, `proxy.upstreams.a.host: must be an HTTP or HTTPS proxy URL`},
		{`{"upstreams":{"a":{"host":"https://proxy/#"}}}`, `proxy.upstreams.a.host: must be an HTTP or HTTPS proxy URL`},
		{`{"upstreams":{"a":{"host":"http://proxy?"}}}`, `proxy.upstreams.a.host: must be an HTTP or HTTPS proxy URL`},
		{`{"upstreams":{"a":{"host":"http://proxy/?"}}}`, `proxy.upstreams.a.host: must be an HTTP or HTTPS proxy URL`},
		{`{"upstreams":{"a":{"host":"http://proxy:00080"}}}`, `proxy.upstreams.a.host: port must not have leading zeros, not "00080"`},
		{`{"upstreams":{"a":{"host":"http://proxy:+80"}}}`, `proxy.upstreams.a.host: must be an HTTP or HTTPS proxy URL`},
		{`{"upstreams":{"a":{"host":"http://[proxy.example.net]:80"}}}`, `proxy.upstreams.a.host: must be an HTTP or HTTPS proxy URL`},
		{`{"upstreams":{"a":{"host":"http://[10.0.0.1]"}}}`, `proxy.upstreams.a.host: must be an HTTP or HTTPS proxy URL`},
		{`{"upstreams":{"a":{"host":"http://[fe80::1%25en%5D0]:80"}}}`, `proxy.upstreams.a.host: invalid authority`},
		{`{"upstreams":{"a":{"host":"http://[fe80::1%25en%5B0]:80"}}}`, `proxy.upstreams.a.host: invalid authority`},
		{`{"upstreams":{"a":{"host":"http://proxy:65536"}}}`, `proxy.upstreams.a.host: port must be a number from 1 to 65535, not "65536"`},
		{`{"defaults":{"unqualified_domain":"missing"}}`, `proxy.defaults.unqualified_domain: unknown upstream "missing"`},
		{`{"ip":{"10.0.0.0/33":null}}`, `proxy.ip["10.0.0.0/33"]: must be an IPv4 or IPv6 CIDR prefix`},
		{`{"domain":{"a*.example.com":null}}`, `proxy.domain["a*.example.com"]: must be a domain name or *.domain pattern`},
		{`{"tls":{"cert":"cert.pem"}}`, "proxy.tls: cert and key must be set together"},
		{`{"upstreams":{"a":{"host":"https://proxy","ca":"/nonexistent/ca.pem"}}}`, "proxy.upstreams.a.ca: open /nonexistent/ca.pem: no such file or directory"},
		{`{"upstreams":{"a":{"host":"https://proxy","ca":""}}}`, "proxy.upstreams.a.ca: must not be empty"},
		{`{"upstreams":{"a":{"host":"http://proxy","ca":"ca.pem"}}}`, "proxy.upstreams.a.ca: requires an https:// host"},
		{`{"tls":{"upstream_ca":"ca.pem"}}`, `proxy.tls: unknown field "upstream_ca"`},
		{`{"upstreams":{"a":{"host":"http://proxy","extra":1}}}`, `proxy.upstreams.a: unknown field "extra"`},
		{`{"upstreams":{"a":{"host":1}}}`, "proxy.upstreams.a.host: must be a string, not a number"},
		{`{"upstreams":{"a":{"host":"http://proxy","auth":{"type":"basic","extra":1}}}}`, `proxy.upstreams.a.auth: unknown field "extra"`},
		{`{"auth":{"type":"basic","credentials":[{"username":"a","password":"b"},{"username":"b","extra":1}]}}`, `proxy.auth.credentials[1]: unknown field "extra"`},
		{`{"auth":{"type":"basic","credentials":[{"username":"a","password":"b"},{"username":1}]}}`, "proxy.auth.credentials[1].username: must be a string, not a number"},
		{`{"ip":{"10.0.0.0/8":1}}`, `proxy.ip["10.0.0.0/8"]: must be an upstream name, null, or false`},
		{`{"ip":{"10.0.0.0/8":true}}`, `proxy.ip["10.0.0.0/8"]: must be an upstream name, null, or false`},
		{`{"ip":{"10.0.0.0/8":{}}}`, `proxy.ip["10.0.0.0/8"]: must be an upstream name, null, or false`},
		{`{"ip":{"10.0.0.0/8":["a"]}}`, `proxy.ip["10.0.0.0/8"]: must be an upstream name, null, or false`},
		{`{"domain":{"example.com":true}}`, `proxy.domain["example.com"]: must be an upstream name, null, or false`},
		{`{"domain":{"*.example.com":1.5}}`, `proxy.domain["*.example.com"]: must be an upstream name, null, or false`},
		{`{"defaults":{"ip":true}}`, `proxy.defaults.ip: must be an upstream name, null, or false`},
		{`{"defaults":{"domain":true}}`, `proxy.defaults.domain: must be an upstream name, null, or false`},
		{`{"defaults":{"unqualified_domain":0}}`, `proxy.defaults.unqualified_domain: must be an upstream name, null, or false`},
		{`{"defaults":{"extra":null}}`, `proxy.defaults: unknown field "extra"`},
		{`{"auth":{"type":1}}`, "proxy.auth.type: must be a string, not a number"},
		{`{"mystery":1}`, `proxy: unknown field "mystery"`},
	} {
		_, err := ParseConfig([]byte(tc.body), "/config.json", Standalone)
		if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want prefix %q", tc.body, err, tc.want)
		}
	}
}

func TestAgentModeRejectsListenerSettings(t *testing.T) {
	for _, tc := range []struct{ body, want string }{
		{`{"auth":{"type":"basic","credentials":[{"username":"a","password":"b"}]}}`, "proxy.auth: is not supported by the agent"},
		{`{"tls":{"cert":"cert.pem","key":"key.pem"}}`, "proxy.tls.cert: is not supported by the agent"},
		{`{"loop_detection":true}`, "proxy.loop_detection: is not supported by the agent"},
		{`{"loop_detection":false}`, "proxy.loop_detection: is not supported by the agent"},
		{`{"route_sets":{}}`, "proxy.route_sets: is not supported by the agent"},
	} {
		_, err := ParseConfig([]byte(tc.body), "/config.json", Agent)
		if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want prefix %q", tc.body, err, tc.want)
		}
	}
	if _, err := ParseConfig([]byte(`{"upstreams":{"a":{"host":"http://proxy"}},"defaults":{"ip":"a"}}`), "/config.json", Agent); err != nil {
		t.Fatalf("agent routing config: %v", err)
	}
}

func TestUpstreamH2CConfig(t *testing.T) {
	for _, mode := range []Mode{Standalone, Agent} {
		cfg, err := ParseConfig([]byte(`{
			"upstreams":{
				"h2c":{"host":"http://proxy","h2c":true},
				"h1":{"host":"http://proxy","h2c":false},
				"default":{"host":"http://proxy"}
			}
		}`), "/config.json", mode)
		if err != nil {
			t.Fatalf("mode %v valid h2c config: %v", mode, err)
		}
		if !cfg.Upstreams["h2c"].H2C {
			t.Errorf("mode %v: h2c = false, want true", mode)
		}
		if cfg.Upstreams["h1"].H2C {
			t.Errorf("mode %v: h1 H2C = true, want false", mode)
		}
		if cfg.Upstreams["default"].H2C {
			t.Errorf("mode %v: default H2C = true, want false", mode)
		}
		for _, body := range []string{
			`{"upstreams":{"a":{"host":"https://proxy","h2c":true}}}`,
			`{"upstreams":{"a":{"host":"https://proxy","h2c":false}}}`,
		} {
			_, err := ParseConfig([]byte(body), "/config.json", mode)
			if want := "proxy.upstreams.a.h2c: requires an http:// host"; err == nil || !strings.HasPrefix(err.Error(), want) {
				t.Errorf("mode %v %s: error = %v, want prefix %q", mode, body, err, want)
			}
		}
	}
	for _, body := range []string{
		`{"upstreams":{"a":{"auth":{"type":"basic","username":"alice","password":"secret"},"h2c":true}}}`,
		`{"upstreams":{"a":{"auth":{"type":"basic","username":"alice","password":"secret"},"h2c":false}}}`,
	} {
		_, err := ParseConfig([]byte(body), "/config.json", Reverse)
		if want := "proxy.upstreams.a.h2c: is not supported by the reverse proxy, where agents connect instead"; err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("reverse %s: error = %v, want prefix %q", body, err, want)
		}
	}
}

func TestParseTLS(t *testing.T) {
	if cert, err := ParseTLS("agent_listener.tls", "/config.json", nil); err != nil || cert != nil {
		t.Fatalf("nil settings: cert=%v err=%v", cert, err)
	}
	if cert, err := ParseTLS("agent_listener.tls", "/config.json", &TLSSettings{}); err != nil || cert != nil {
		t.Fatalf("empty settings: cert=%v err=%v", cert, err)
	}
	for _, raw := range []*TLSSettings{{Cert: "cert.pem"}, {Key: "key.pem"}} {
		if _, err := ParseTLS("agent_listener.tls", "/config.json", raw); err == nil || err.Error() != "agent_listener.tls: cert and key must be set together" {
			t.Fatalf("unpaired %+v: err=%v", raw, err)
		}
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.json")
	cert, err := ParseTLS("agent_listener.tls", cfgPath, &TLSSettings{Cert: "cert.pem", Key: "key.pem"})
	if err != nil || cert == nil {
		t.Fatalf("valid settings: cert=%v err=%v", cert, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cert.pem"), []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseTLS("agent_listener.tls", cfgPath, &TLSSettings{Cert: "cert.pem", Key: "key.pem"}); err == nil || !strings.HasPrefix(err.Error(), "agent_listener.tls.cert: load certificate and key") {
		t.Fatalf("bad cert: err=%v", err)
	}
}

func TestSameCertificate(t *testing.T) {
	newCert := func() *tls.Certificate {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}}, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}}, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	a, b := newCert(), newCert()
	same := &tls.Certificate{Certificate: [][]byte{append([]byte(nil), a.Certificate[0]...)}, PrivateKey: a.PrivateKey}
	sameKeyOtherChain := &tls.Certificate{Certificate: b.Certificate, PrivateKey: a.PrivateKey}
	longer := &tls.Certificate{Certificate: [][]byte{a.Certificate[0], b.Certificate[0]}, PrivateKey: a.PrivateKey}
	for _, tc := range []struct {
		name string
		x, y *tls.Certificate
		want bool
	}{
		{"same object", a, a, true},
		{"same contents", a, same, true},
		{"other certificate and key", a, b, false},
		{"other chain", a, sameKeyOtherChain, false},
		{"other key", &tls.Certificate{Certificate: a.Certificate, PrivateKey: b.PrivateKey}, a, false},
		{"longer chain", a, longer, false},
		{"none", nil, nil, true},
		{"one missing", a, nil, false},
	} {
		if got := SameCertificate(tc.x, tc.y); got != tc.want {
			t.Errorf("%s: SameCertificate = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A proxy URL that the configuration accepts is one that the proxy can use:
// the address that it dials for it is valid by the rules of destination, and is
// in the form that a dial takes, host and port that net.SplitHostPort can split.
func TestAcceptedProxyURLHostsAreDialable(t *testing.T) {
	check := func(raw string) (accepted bool) {
		t.Helper()
		u, err := url.Parse(raw)
		if err != nil || ValidateURLHost(u) != nil {
			return false
		}
		defaultPort := map[string]string{"http": "80", "https": "443"}[u.Scheme]
		target, err := destination(u.Host, defaultPort)
		if err != nil {
			t.Errorf("%s is accepted by ValidateURLHost, but destination says: %v", raw, err)
			return true
		}
		host, port, err := net.SplitHostPort(target)
		if err != nil || net.JoinHostPort(host, port) != target {
			t.Errorf("%s is accepted, but its address %q cannot be dialed: %v", raw, target, err)
		}
		return true
	}
	for _, raw := range []string{
		"http://proxy", "https://proxy", "http://proxy:3128", "https://proxy.example.net:443", "http://127.0.0.1:8080",
		"https://[::1]", "http://[::1]:8080", "http://[2001:db8::1]:3128", "http://[fe80::1%25en0]:80", "https://[fe80::1%25en0]",
	} {
		if !check(raw) {
			t.Errorf("%s is not accepted", raw)
		}
	}
	for _, host := range []string{
		"proxy:00080", "proxy:+80", "proxy:080", "[proxy]", "[proxy]:80", "[127.0.0.1]:80",
		"[::1", "::1", "proxy:", "proxy:0", "proxy:65536", "proxy:80:80", "[[::1]]", "]proxy[",
		"[fe80::1%25en%5D0]:80", "[fe80::1%25en%5B0]", "[fe80::1%25en%5B0]:80", "[::1]:80:90", "[::1]:8%5D", "[::1]%5D:80",
	} {
		for _, scheme := range []string{"http", "https"} {
			check(scheme + "://" + host)
		}
	}
}

func TestBareURL(t *testing.T) {
	for raw, want := range map[string]bool{
		"http://proxy": true, "http://proxy/": true, "https://proxy:3128": true, "http://[::1]:80/": true,
		"http://proxy#": false, "http://proxy/#": false, "http://proxy#x": false, "http://proxy?": false, "http://proxy?x=1": false,
		"http://proxy/p": false, "http://u@proxy": false, "http://u:p@proxy": false, "http://": false,
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		if got := BareURL(raw, u); got != want {
			t.Errorf("BareURL(%q) = %v, want %v", raw, got, want)
		}
	}
}
