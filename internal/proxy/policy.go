package proxy

import (
	"fmt"
	"net/netip"
	"strings"

	"http-proxy/internal/configfile"
)

type ipRule struct {
	prefix netip.Prefix
	route  Route
}

type domainRule struct {
	suffix   string
	wildcard bool
	route    Route
}

type policy struct {
	defaults rawDefaults
	ips      []ipRule
	domains  []domainRule
}

func compilePolicy(raw Settings, upstreams map[string]*Upstream) (policy, error) {
	return compileRules("proxy", raw.Defaults, raw.IP, raw.Domain, upstreams)
}

// compileRules validates and compiles routing rules that are written under
// field, which is "proxy" or a route set of it.
func compileRules(field string, defaults rawDefaults, ipRules, domainRules map[string]Route, upstreams map[string]*Upstream) (policy, error) {
	p := policy{defaults: defaults}
	check := func(at string, route Route) error {
		if name, ok := route.Upstream(); ok {
			if _, ok := upstreams[name]; !ok {
				return fmt.Errorf("%s: unknown upstream %q", at, name)
			}
		}
		return nil
	}
	for _, d := range []struct {
		field string
		route Route
	}{
		{field + ".defaults.ip", defaults.IP},
		{field + ".defaults.domain", defaults.Domain},
		{field + ".defaults.unqualified_domain", defaults.UnqualifiedDomain},
	} {
		if err := check(d.field, d.route); err != nil {
			return policy{}, err
		}
	}
	prefixes := make(map[netip.Prefix]string)
	routes := make(map[netip.Prefix]Route)
	for input, route := range ipRules {
		field := configfile.Key(field+".ip", input)
		if err := check(field, route); err != nil {
			return policy{}, err
		}
		prefix, err := netip.ParsePrefix(input)
		if err != nil {
			return policy{}, fmt.Errorf("%s: must be an IPv4 or IPv6 CIDR prefix such as \"10.0.0.0/8\"", field)
		}
		prefix = prefix.Masked()
		if other, ok := prefixes[prefix]; ok {
			if routes[prefix] != route {
				return policy{}, fmt.Errorf("%s: conflicts with rule %q for the same prefix %s", field, other, prefix)
			}
			continue
		}
		prefixes[prefix] = input
		routes[prefix] = route
		p.ips = append(p.ips, ipRule{prefix, route})
	}
	patterns := make(map[string]string)
	domainRoutes := make(map[string]Route)
	for input, route := range domainRules {
		field := configfile.Key(field+".domain", input)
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
			if domainRoutes[pattern] != route {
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

// compileRouteSet compiles a route set that extends base. Each default that the
// set gives replaces the one of base. The rules of the set are added to those
// of base, and a rule for the same prefix or domain pattern replaces the one of
// base, so that the most specific rule of the two wins as it does within one
// set of rules. field is where the set is written.
func compileRouteSet(field string, base policy, set *rawRouteSet, upstreams map[string]*Upstream) (policy, error) {
	defaults := base.defaults
	for _, d := range []struct {
		dst *Route
		src optionalRoute
	}{
		{&defaults.IP, set.Defaults.IP},
		{&defaults.Domain, set.Defaults.Domain},
		{&defaults.UnqualifiedDomain, set.Defaults.UnqualifiedDomain},
	} {
		if d.src.set {
			*d.dst = d.src.route
		}
	}
	own, err := compileRules(field, defaults, set.IP, set.Domain, upstreams)
	if err != nil {
		return policy{}, err
	}
	merged := policy{defaults: defaults}
	ownIPs := make(map[netip.Prefix]bool, len(own.ips))
	for _, rule := range own.ips {
		ownIPs[rule.prefix] = true
	}
	for _, rule := range base.ips {
		if !ownIPs[rule.prefix] {
			merged.ips = append(merged.ips, rule)
		}
	}
	merged.ips = append(merged.ips, own.ips...)
	type domainKey struct {
		suffix   string
		wildcard bool
	}
	ownDomains := make(map[domainKey]bool, len(own.domains))
	for _, rule := range own.domains {
		ownDomains[domainKey{rule.suffix, rule.wildcard}] = true
	}
	for _, rule := range base.domains {
		if !ownDomains[domainKey{rule.suffix, rule.wildcard}] {
			merged.domains = append(merged.domains, rule)
		}
	}
	merged.domains = append(merged.domains, own.domains...)
	return merged, nil
}

func (cfg *Config) RouteIP(addr netip.Addr) Route {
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

func (cfg *Config) RouteDomain(host string) Route {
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
