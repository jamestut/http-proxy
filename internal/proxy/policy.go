package proxy

import (
	"fmt"
	"net/netip"
	"strings"

	"http-proxy/internal/configfile"
)

type ipRule struct {
	prefix netip.Prefix
	route  *string
}

type domainRule struct {
	suffix   string
	wildcard bool
	route    *string
}

type policy struct {
	defaults rawDefaults
	ips      []ipRule
	domains  []domainRule
}

func compilePolicy(raw rawConfig, upstreams map[string]*Upstream) (policy, error) {
	p := policy{defaults: raw.Defaults}
	check := func(field string, route *string) error {
		if route == nil {
			return nil
		}
		if _, ok := upstreams[*route]; !ok {
			return fmt.Errorf("%s: unknown upstream %q", field, *route)
		}
		return nil
	}
	for _, d := range []struct {
		field string
		route *string
	}{
		{"proxy.defaults.ip", raw.Defaults.IP},
		{"proxy.defaults.domain", raw.Defaults.Domain},
		{"proxy.defaults.unqualified_domain", raw.Defaults.UnqualifiedDomain},
	} {
		if err := check(d.field, d.route); err != nil {
			return policy{}, err
		}
	}
	prefixes := make(map[netip.Prefix]string)
	routes := make(map[netip.Prefix]*string)
	for input, route := range raw.IP {
		field := configfile.Key("proxy.ip", input)
		if err := check(field, route); err != nil {
			return policy{}, err
		}
		prefix, err := netip.ParsePrefix(input)
		if err != nil {
			return policy{}, fmt.Errorf("%s: must be an IPv4 or IPv6 CIDR prefix such as \"10.0.0.0/8\"", field)
		}
		prefix = prefix.Masked()
		if other, ok := prefixes[prefix]; ok {
			if !sameRoute(routes[prefix], route) {
				return policy{}, fmt.Errorf("%s: conflicts with rule %q for the same prefix %s", field, other, prefix)
			}
			continue
		}
		prefixes[prefix] = input
		routes[prefix] = route
		p.ips = append(p.ips, ipRule{prefix, route})
	}
	patterns := make(map[string]string)
	domainRoutes := make(map[string]*string)
	for input, route := range raw.Domain {
		field := configfile.Key("proxy.domain", input)
		if err := check(field, route); err != nil {
			return policy{}, err
		}
		pattern := canonicalDomain(input)
		wildcard := strings.HasPrefix(pattern, "*.")
		suffix := pattern
		if wildcard {
			suffix = strings.TrimPrefix(pattern, "*.")
		}
		if err := validateDomain(suffix); err != nil {
			return policy{}, fmt.Errorf("%s: must be a domain name or *.domain pattern: %w", field, err)
		}
		if other, ok := patterns[pattern]; ok {
			if !sameRoute(domainRoutes[pattern], route) {
				return policy{}, fmt.Errorf("%s: conflicts with rule %q for the same name %s", field, other, pattern)
			}
			continue
		}
		patterns[pattern] = input
		domainRoutes[pattern] = route
		p.domains = append(p.domains, domainRule{suffix, wildcard, route})
	}
	return p, nil
}

func sameRoute(a, b *string) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

func (cfg *Config) RouteIP(addr netip.Addr) *string {
	addr = addr.Unmap()
	best := -1
	route := cfg.policy.defaults.IP
	for _, rule := range cfg.policy.ips {
		if rule.prefix.Bits() > best && rule.prefix.Contains(addr) {
			best = rule.prefix.Bits()
			route = rule.route
		}
	}
	return route
}

func (cfg *Config) RouteDomain(host string) *string {
	host = canonicalDomain(host)
	route := cfg.policy.defaults.Domain
	if !strings.Contains(host, ".") {
		route = cfg.policy.defaults.UnqualifiedDomain
	}
	best := -1
	for _, rule := range cfg.policy.domains {
		if !rule.wildcard && host == rule.suffix {
			return rule.route
		}
		if rule.wildcard && strings.HasSuffix(host, "."+rule.suffix) && len(rule.suffix) > best {
			best = len(rule.suffix)
			route = rule.route
		}
	}
	return route
}

func canonicalDomain(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

func validateDomain(name string) error {
	if name == "" || len(name) > 253 {
		return fmt.Errorf("name is empty or longer than 253 characters")
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return fmt.Errorf("invalid label %q", label)
		}
		for _, c := range label {
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return fmt.Errorf("label %q contains a character other than a-z, 0-9, or -", label)
			}
		}
	}
	return nil
}
