package proxy

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"http-proxy/internal/advanced"
	"http-proxy/internal/configfile"
	"http-proxy/internal/logging"
)

// Mode selects which program a proxy object is parsed for.
type Mode int

const (
	// Standalone accepts proxy clients and routes through HTTP proxies.
	Standalone Mode = iota
	// Reverse accepts proxy clients and routes through agents, which are
	// identified by the name and password of their upstream instead of a host.
	Reverse
	// Agent routes traffic for a reverse proxy and has no clients of its own.
	Agent
)

// Config is a validated snapshot shared by requests until the next reload.
type Config struct {
	Auth *AuthConfig
	// DisableLoopDetection stops plain HTTP requests from being marked with a
	// Via header and refused when they come back. The zero value stands for
	// the default, which is to detect loops.
	DisableLoopDetection bool
	Upstreams            map[string]*Upstream
	// Certificates are those that the client listener serves over HTTPS. None
	// means plain HTTP.
	Certificates []tls.Certificate
	// ConnectTimeout is how long a request has to reach its destination by
	// any route. The programs set it from advanced.targets.connect_timeout;
	// zero means the default.
	ConnectTimeout time.Duration
	// TCP is applied to every TCP connection the program opens, from
	// advanced.tcp. The zero value stands for the defaults.
	TCP advanced.TCPConfig
	// UpstreamPing is the ping setting of the shared HTTP/2 connections to
	// upstream proxies, from advanced.upstreams. The zero value stands for the
	// defaults.
	UpstreamPing advanced.UpstreamsConfig
	policy       policy
	// routeSets are the rules of each route set, by name. A user whose
	// credential names one is routed by it instead of by policy.
	routeSets map[string]policy
	// base is the configuration that this one was made from by withRoutes, and
	// nil otherwise. State that belongs to one configuration, such as the
	// connections to upstreams, is kept for base.
	base *Config
}

// connectTimeout returns the time limit for reaching a destination.
func (c *Config) connectTimeout() time.Duration {
	if c.ConnectTimeout > 0 {
		return c.ConnectTimeout
	}
	return advanced.DefaultConnectTimeout
}

type Credential struct {
	Username string
	Password string
	// Routes names the route set of a proxy client. Only the credentials in
	// proxy.auth have it, and nil means the rules of the proxy object.
	Routes *string
}

// AuthConfig is the validated proxy.auth object: the users that may use the
// proxy, sorted by username.
type AuthConfig struct {
	Credentials []Credential
}

// rawClient is a user of proxy.auth as written, keyed by username.
type rawClient struct {
	Password *string `json:"password"`
	Routes   *string `json:"routes"`
}

type Upstream struct {
	URL  *url.URL
	Auth *Credential
	// Roots verifies an HTTPS upstream; nil means the system trust pool.
	Roots *x509.CertPool
	// H2C connects to an HTTP upstream over unencrypted HTTP/2.
	H2C bool
}

// BasicAuth is the configuration of a single Basic credential, used for
// upstreams and by the agent.
type BasicAuth struct {
	Type     string `json:"type"`
	Username string `json:"username"`
	Password string `json:"password"`
}

type rawUpstream struct {
	Host *string    `json:"host"`
	Auth *BasicAuth `json:"auth"`
	CA   *string    `json:"ca"`
	H2C  *bool      `json:"h2c"`
	// Password is the password of the agent of a reverse proxy upstream,
	// whose username is the upstream name.
	Password *string `json:"password"`
}

type rawDefaults struct {
	IP                Route `json:"ip"`
	Domain            Route `json:"domain"`
	UnqualifiedDomain Route `json:"unqualified_domain"`
}

// rawRouteSet is a route set as written. It has the routing keys of the proxy
// object and extends them.
type rawRouteSet struct {
	Defaults rawSetDefaults   `json:"defaults"`
	IP       map[string]Route `json:"ip"`
	Domain   map[string]Route `json:"domain"`
}

// rawSetDefaults are the defaults of a route set, each of which may be left out
// to keep the one of the proxy object.
type rawSetDefaults struct {
	IP                optionalRoute `json:"ip"`
	Domain            optionalRoute `json:"domain"`
	UnqualifiedDomain optionalRoute `json:"unqualified_domain"`
}

// Settings is the "proxy" object of the configuration file as written, before
// validation. It is exported so that tests of the programs can list the keys
// the object accepts.
type Settings struct {
	TLS           []*TLSSettings          `json:"tls"`
	Auth          map[string]*rawClient   `json:"auth"`
	LoopDetection *bool                   `json:"loop_detection"`
	Upstreams     map[string]*rawUpstream `json:"upstreams"`
	Defaults      rawDefaults             `json:"defaults"`
	IP            map[string]Route        `json:"ip"`
	Domain        map[string]Route        `json:"domain"`
	RouteSets     map[string]*rawRouteSet `json:"route_sets"`
}

// ParseConfig parses the "proxy" object of the configuration file at path.
// Errors name the offending field, starting with "proxy".
func ParseConfig(data []byte, path string, mode Mode) (*Config, error) {
	var raw Settings
	if err := configfile.Decode(data, "proxy", &raw); err != nil {
		return nil, err
	}
	cfg := &Config{Upstreams: make(map[string]*Upstream)}
	if raw.Auth != nil {
		if mode == Agent {
			return nil, errors.New("proxy.auth: is not supported by the agent, which has no proxy clients")
		}
		auth, err := parseClients(raw.Auth)
		if err != nil {
			return nil, err
		}
		cfg.Auth = auth
	}
	if raw.LoopDetection != nil {
		if mode == Agent {
			return nil, errors.New("proxy.loop_detection: is not supported by the agent, which has no proxy clients")
		}
		cfg.DisableLoopDetection = !*raw.LoopDetection
	}
	for _, name := range slices.Sorted(maps.Keys(raw.Upstreams)) {
		up := raw.Upstreams[name]
		field := configfile.Key("proxy.upstreams", name)
		// The name of a reverse proxy upstream is the username of its agent.
		validateName := validateUpstreamName
		if mode == Reverse {
			validateName = ValidateUsername
		}
		if err := validateName(field, name); err != nil {
			return nil, err
		}
		if up == nil {
			return nil, fmt.Errorf("%s: must be an object", field)
		}
		compiled := &Upstream{}
		if mode == Reverse {
			if up.Host != nil {
				return nil, fmt.Errorf("%s.host: is not supported by the reverse proxy, where agents connect instead", field)
			}
			if up.CA != nil {
				return nil, fmt.Errorf("%s.ca: is not supported by the reverse proxy, where agents connect instead", field)
			}
			if up.H2C != nil {
				return nil, fmt.Errorf("%s.h2c: is not supported by the reverse proxy, where agents connect instead", field)
			}
			if up.Auth != nil {
				return nil, fmt.Errorf("%s.auth: is not supported by the reverse proxy, where the upstream name and password identify the agent", field)
			}
			if up.Password == nil {
				return nil, fmt.Errorf("%s.password: is required", field)
			}
			if err := ValidatePassword(field+".password", *up.Password); err != nil {
				return nil, err
			}
			compiled.Auth = &Credential{Username: name, Password: *up.Password}
		} else {
			if up.Password != nil {
				return nil, fmt.Errorf("%s.password: is supported only by the reverse proxy; the credentials of an upstream proxy go in auth", field)
			}
			if up.Host == nil {
				return nil, fmt.Errorf("%s.host: is required", field)
			}
			u, err := ParseProxyURL(*up.Host, true)
			if err != nil {
				return nil, fmt.Errorf("%s.host: %w", field, err)
			}
			compiled.URL = u
			if up.CA != nil && u.Scheme != "https" {
				return nil, fmt.Errorf("%s.ca: requires an https:// host", field)
			}
			if compiled.Roots, err = LoadCA(path, up.CA); err != nil {
				return nil, fmt.Errorf("%s.ca: %w", field, err)
			}
			if up.H2C != nil {
				if u.Scheme != "http" {
					return nil, fmt.Errorf("%s.h2c: requires an http:// host", field)
				}
				compiled.H2C = *up.H2C
			}
			if up.Auth != nil {
				cred, err := ParseBasicAuth(field+".auth", up.Auth)
				if err != nil {
					return nil, err
				}
				compiled.Auth = &cred
			}
		}
		cfg.Upstreams[name] = compiled
	}
	if raw.RouteSets != nil && mode == Agent {
		return nil, errors.New("proxy.route_sets: is not supported by the agent, which has no proxy clients")
	}
	if raw.TLS != nil && mode == Agent {
		return nil, errors.New("proxy.tls: is not supported by the agent, which has no proxy listener")
	}
	var err error
	if cfg.Certificates, err = ParseTLS("proxy.tls", path, raw.TLS); err != nil {
		return nil, err
	}
	p, err := compilePolicy(raw, cfg.Upstreams)
	if err != nil {
		return nil, err
	}
	cfg.policy = p
	if err := cfg.compileRouteSets(raw); err != nil {
		return nil, err
	}
	return cfg, nil
}

// parseClients validates the users of proxy.auth, keyed by username, and
// returns them sorted by username, so that errors do not depend on map order.
func parseClients(clients map[string]*rawClient) (*AuthConfig, error) {
	if len(clients) == 0 {
		return nil, errors.New("proxy.auth: must not be empty")
	}
	auth := &AuthConfig{Credentials: make([]Credential, 0, len(clients))}
	for _, name := range slices.Sorted(maps.Keys(clients)) {
		client := clients[name]
		field := configfile.Key("proxy.auth", name)
		if err := ValidateUsername(field, name); err != nil {
			return nil, err
		}
		if client == nil {
			return nil, fmt.Errorf("%s: must be an object", field)
		}
		if client.Password == nil {
			return nil, fmt.Errorf("%s.password: is required", field)
		}
		if err := ValidatePassword(field+".password", *client.Password); err != nil {
			return nil, err
		}
		auth.Credentials = append(auth.Credentials, Credential{Username: name, Password: *client.Password, Routes: client.Routes})
	}
	return auth, nil
}

// compileRouteSets compiles the route sets of raw, and checks the route set that
// each credential names.
func (cfg *Config) compileRouteSets(raw Settings) error {
	if len(raw.RouteSets) > 0 && cfg.Auth == nil {
		return errors.New("proxy.route_sets: requires proxy.auth, whose credentials choose the route set of each user")
	}
	cfg.routeSets = make(map[string]policy, len(raw.RouteSets))
	for name, set := range raw.RouteSets {
		field := configfile.Key("proxy.route_sets", name)
		if err := validateRouteSetName(field, name); err != nil {
			return err
		}
		if set == nil {
			return fmt.Errorf("%s: must be an object", field)
		}
		p, err := compileRouteSet(field, cfg.policy, set, cfg.Upstreams)
		if err != nil {
			return err
		}
		cfg.routeSets[name] = p
	}
	if cfg.Auth == nil {
		return nil
	}
	for _, cred := range cfg.Auth.Credentials {
		if cred.Routes == nil {
			continue
		}
		field := configfile.Key("proxy.auth", cred.Username) + ".routes"
		if *cred.Routes == "" {
			return fmt.Errorf("%s: must not be empty", field)
		}
		if _, ok := cfg.routeSets[*cred.Routes]; !ok {
			return fmt.Errorf("%s: unknown route set %q", field, *cred.Routes)
		}
	}
	return nil
}

// withRoutes returns cfg as it applies to a client whose credential names the
// route set called name: the same configuration, with the rules of the set. An
// empty name is a client without a route set.
func (cfg *Config) withRoutes(name string) *Config {
	if name == "" {
		return cfg
	}
	p, ok := cfg.routeSets[name]
	if !ok {
		return cfg
	}
	routed := *cfg
	routed.policy = p
	routed.base = cfg.snapshot()
	return &routed
}

// snapshot returns the configuration that a reload replaces, which is cfg
// itself unless withRoutes made cfg.
func (cfg *Config) snapshot() *Config {
	if cfg.base != nil {
		return cfg.base
	}
	return cfg
}

// Warnings describes insecure settings that the program should log.
func (cfg *Config) Warnings() []string {
	var warnings []string
	if cfg.Auth != nil && len(cfg.Certificates) == 0 {
		warnings = append(warnings, "proxy.auth is enabled on a plain HTTP listener, so client credentials are not encrypted")
	}
	// With credentials, a request that comes back has none, and a TLS
	// listener does not accept the plain request that is forwarded.
	if cfg.DisableLoopDetection && cfg.Auth == nil && len(cfg.Certificates) == 0 {
		warnings = append(warnings, "proxy.loop_detection is disabled without proxy.auth on a plain HTTP listener, so one request can make the proxy forward to itself repeatedly")
	}
	return warnings
}

// LogWarnings logs the warnings about cfg at the warn level.
func (cfg *Config) LogWarnings(log *logging.Logger) {
	for _, warning := range cfg.Warnings() {
		log.Warnf("%s", warning)
	}
}

// LoadCA loads a "ca" setting of the configuration file at path. It returns
// nil, meaning the system trust pool, when the setting is absent, and
// otherwise the system trust pool with the file's certificates added.
func LoadCA(path string, file *string) (*x509.CertPool, error) {
	if file == nil {
		return nil, nil
	}
	if *file == "" {
		return nil, errors.New("must not be empty")
	}
	return loadCAFile(configfile.Resolve(path, *file))
}

func loadCAFile(path string) (*x509.CertPool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		return nil, fmt.Errorf("load system CA pool: %w", err)
	}
	if err := AddCACertificates(pool, data); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return pool, nil
}

// ParseBasicAuth validates a Basic credential configured at field.
func ParseBasicAuth(field string, auth *BasicAuth) (Credential, error) {
	if auth.Type != "basic" {
		return Credential{}, fmt.Errorf(`%s.type: must be "basic"`, field)
	}
	cred := Credential{Username: auth.Username, Password: auth.Password}
	if err := ValidateCredential(field, cred); err != nil {
		return Credential{}, err
	}
	return cred, nil
}

const (
	maxUsernameLength     = 63
	maxUpstreamNameLength = 127
)

func isLowerAlnum(c rune) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

func validateIdentifier(field, value, allowedDesc string, maxLen int, allow func(rune) bool) error {
	if value == "" {
		return fmt.Errorf("%s: must not be empty", field)
	}
	for _, c := range value {
		if !allow(c) {
			return fmt.Errorf("%s: must contain only %s", field, allowedDesc)
		}
	}
	if len(value) > maxLen {
		return fmt.Errorf("%s: must be at most %d characters", field, maxLen)
	}
	return nil
}

// ValidUsername reports whether name has the format that ValidateUsername
// requires.
func ValidUsername(name string) bool {
	return ValidateUsername("", name) == nil
}

// ValidateUsername applies the username rules shared by proxy clients,
// upstreams, and agents to the username configured at field.
func ValidateUsername(field, name string) error {
	return validateIdentifier(field, name, "lowercase ASCII letters and digits", maxUsernameLength, isLowerAlnum)
}

// ValidatePassword applies the password rules shared by proxy clients,
// upstreams, and agents to the password configured at field.
func ValidatePassword(field, password string) error {
	if password == "" {
		return fmt.Errorf("%s: must not be empty", field)
	}
	if !utf8.ValidString(password) {
		return fmt.Errorf("%s: must be valid UTF-8", field)
	}
	for _, c := range password {
		if unicode.IsControl(c) {
			return fmt.Errorf("%s: must not contain control characters", field)
		}
	}
	return nil
}

func validateRouteSetName(field, name string) error {
	return validateIdentifier(field, name, "lowercase ASCII letters, digits, and hyphens", maxUpstreamNameLength, func(c rune) bool {
		return isLowerAlnum(c) || c == '-'
	})
}

func validateUpstreamName(field, name string) error {
	return validateIdentifier(field, name, "lowercase ASCII letters, digits, and hyphens", maxUpstreamNameLength, func(c rune) bool {
		return isLowerAlnum(c) || c == '-'
	})
}

// ValidateCredential applies the credential rules shared by proxy clients,
// upstreams, and agents. Errors name the username or password under field.
func ValidateCredential(field string, cred Credential) error {
	if err := ValidateUsername(field+".username", cred.Username); err != nil {
		return err
	}
	return ValidatePassword(field+".password", cred.Password)
}

// ParseProxyURL parses an HTTP proxy URL, or also an HTTPS one if allowHTTPS.
// Credentials belong in a separate auth object, not in the URL.
func ParseProxyURL(s string, allowHTTPS bool) (*url.URL, error) {
	kind := "an HTTP"
	if allowHTTPS {
		kind = "an HTTP or HTTPS"
	}
	u, err := url.Parse(s)
	if err != nil || !(u.Scheme == "http" || allowHTTPS && u.Scheme == "https") || !BareURL(s, u) {
		return nil, fmt.Errorf("must be %s proxy URL without credentials, path, query, or fragment, such as \"http://proxy.example.net:3128\"", kind)
	}
	if err := ValidateURLHost(u); err != nil {
		return nil, err
	}
	return u, nil
}

// BareURL reports whether u, which was parsed from s, is only a scheme, a host,
// and a port, with at most a "/" after them: it has a host, and no credentials,
// path, query, or fragment. The parser drops an empty query and an empty
// fragment, "http://proxy?" and "http://proxy#", so s is checked for them too.
func BareURL(s string, u *url.URL) bool {
	return u.Hostname() != "" && u.User == nil && (u.Path == "" || u.Path == "/") && u.RawQuery == "" && !u.ForceQuery &&
		u.Fragment == "" && u.Opaque == "" && !strings.ContainsAny(s, "?#")
}

// ValidateURLHost checks the address and port of a parsed URL. What it accepts
// is also what a program can connect to: the rules are those of destination.
func ValidateURLHost(u *url.URL) error {
	if strings.Contains(u.Hostname(), ":") {
		if !strings.HasPrefix(u.Host, "[") {
			return errors.New("IPv6 addresses must be enclosed in brackets")
		}
		if _, err := netip.ParseAddr(u.Hostname()); err != nil {
			return errors.New("invalid IPv6 address")
		}
	}
	if strings.HasSuffix(u.Host, ":") {
		return errors.New("port must not be empty")
	}
	if p := u.Port(); p != "" && !validPort(p) {
		if n, err := strconv.Atoi(p); err == nil && n >= 1 && n <= 65535 {
			return fmt.Errorf("port must not have leading zeros, not %q", p)
		}
		return fmt.Errorf("port must be a number from 1 to 65535, not %q", p)
	}
	// What is left is what destination has to say, so that no host that this
	// accepts is one that every later dial rejects.
	if _, err := destination(u.Host, "80"); err != nil {
		return err
	}
	return nil
}

// AddCACertificates adds a PEM file containing only certificates to pool.
func AddCACertificates(pool *x509.CertPool, data []byte) error {
	count := 0
	for {
		data = bytes.TrimSpace(data)
		if len(data) == 0 {
			break
		}
		if !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) {
			return errors.New("expected a PEM certificate")
		}
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" {
			return errors.New("invalid PEM certificate")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("invalid certificate: %w", err)
		}
		pool.AddCert(cert)
		count++
		data = rest
	}
	if count == 0 {
		return errors.New("contains no certificates")
	}
	return nil
}
