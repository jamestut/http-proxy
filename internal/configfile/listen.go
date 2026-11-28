package configfile

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
)

// ListenEntry is one entry of a "listen" list in the configuration file, such
// as an element of "listen" or "agent_listener.listen". Both fields are
// required.
type ListenEntry struct {
	Host *string `json:"host"`
	// Port is a float so that a fractional value is reported as an invalid
	// port instead of a type error.
	Port *float64 `json:"port"`
}

// Listen is a validated "listen" list: the addresses to listen on.
type Listen struct {
	// Addrs are canonical addresses without duplicates, in file order. Each
	// listens only for its own address family, so 0.0.0.0 means all IPv4
	// addresses and :: means all IPv6 addresses.
	Addrs []netip.AddrPort
	// Default is true when the configuration did not set the list, so that
	// Addrs are the defaults.
	Default bool
}

// DefaultListenHosts returns the hosts of the default listen list: the IPv4
// and IPv6 loopback addresses.
func DefaultListenHosts() []netip.Addr {
	return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")}
}

// ParseListen validates the optional listen list entries found at field, such
// as "listen". A nil list selects the default hosts on defaultPort. Errors
// start with the path of the offending field.
func ParseListen(field string, entries []ListenEntry, defaultPort int) (Listen, error) {
	if entries == nil {
		l := Listen{Default: true}
		for _, host := range DefaultListenHosts() {
			l.Addrs = append(l.Addrs, netip.AddrPortFrom(host, uint16(defaultPort)))
		}
		return l, nil
	}
	if len(entries) == 0 {
		return Listen{}, fmt.Errorf("%s: must not be empty", field)
	}
	addrs := make([]netip.AddrPort, len(entries))
	spelled := make([]string, len(entries))
	for i, entry := range entries {
		at := fmt.Sprintf("%s[%d]", field, i)
		if entry.Host == nil {
			return Listen{}, fmt.Errorf("%s.host: is required", at)
		}
		host, err := netip.ParseAddr(*entry.Host)
		if err != nil {
			return Listen{}, fmt.Errorf("%s.host: must be an IP address such as \"127.0.0.1\" or \"::1\", not %q", at, *entry.Host)
		}
		if entry.Port == nil {
			return Listen{}, fmt.Errorf("%s.port: is required", at)
		}
		port := *entry.Port
		text := strconv.FormatFloat(port, 'f', -1, 64)
		if port < 1 || port > 65535 || port != float64(int(port)) {
			return Listen{}, fmt.Errorf("%s.port: must be a whole number from 1 to 65535, not %s", at, text)
		}
		addrs[i] = netip.AddrPortFrom(host.Unmap(), uint16(port))
		spelled[i] = net.JoinHostPort(*entry.Host, text)
		for j := range i {
			if addrs[j] != addrs[i] {
				continue
			}
			if spelled[j] == spelled[i] {
				return Listen{}, fmt.Errorf("%s: %q is listed twice", at, spelled[i])
			}
			return Listen{}, fmt.Errorf("%s: %q is already listed as %q", at, spelled[i], spelled[j])
		}
	}
	for i, addr := range addrs {
		for j := range i {
			switch {
			case covers(addrs[j], addr):
				return Listen{}, fmt.Errorf("%s[%d]: %q is already covered by %q", field, i, addr, addrs[j])
			case covers(addr, addrs[j]):
				return Listen{}, fmt.Errorf("%s[%d]: %q covers %q, which is already listed", field, i, addr, addrs[j])
			}
		}
	}
	return Listen{Addrs: addrs}, nil
}

// Strings returns the "host:port" form of each address, with IPv6 hosts in
// brackets.
func (l Listen) Strings() []string {
	addresses := make([]string, len(l.Addrs))
	for i, addr := range l.Addrs {
		addresses[i] = addr.String()
	}
	return addresses
}

// covers reports whether wildcard is the catch-all address of the family and
// port of the specific address, such as 0.0.0.0:8080 for 127.0.0.1:8080.
func covers(wildcard, specific netip.AddrPort) bool {
	return wildcard.Addr().IsUnspecified() && !specific.Addr().IsUnspecified() &&
		wildcard.Addr().Is4() == specific.Addr().Is4() && wildcard.Port() == specific.Port()
}

// CheckListenOverlap checks the lists second, found at secondField, against
// first, found at firstField, for the same addresses and catch-all addresses
// that ParseListen rejects within one list. Errors are reported on an entry
// the configuration wrote: second's, such as `agent_listener.listen[0]:
// "127.0.0.1:8443" is already listed in listen`, or first's when second is the
// default list. A default list on the other side is named as such, as in "in
// the default listen".
func CheckListenOverlap(firstField string, first Listen, secondField string, second Listen) error {
	field, list, otherField, other := secondField, second, firstField, first
	if second.Default && !first.Default {
		field, list, otherField, other = firstField, first, secondField, second
	}
	where := "in " + otherField
	if other.Default {
		where = "in the default " + otherField
	}
	for i, addr := range list.Addrs {
		entry := fmt.Sprintf("%s[%d]", field, i)
		if list.Default {
			entry = field
		}
		for _, o := range other.Addrs {
			switch {
			case o == addr:
				return fmt.Errorf("%s: %q is already listed %s", entry, addr, where)
			case covers(o, addr):
				return fmt.Errorf("%s: %q is already covered by %q %s", entry, addr, o, where)
			case covers(addr, o):
				return fmt.Errorf("%s: %q covers %q, which is already listed %s", entry, addr, o, where)
			}
		}
	}
	return nil
}
