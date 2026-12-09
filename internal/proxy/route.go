package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
)

// ErrBlocked is the error of a destination that a routing rule blocks. The
// proxy answers such a request with 403 Forbidden, and an agent that blocks a
// destination makes the reverse proxy answer the same.
var ErrBlocked = errors.New("blocked by routing rule")

type routeKind uint8

const (
	routeDirect routeKind = iota
	routeUpstream
	routeBlocked
)

// Route is where the rules of the proxy object send a destination: through a
// named upstream, directly (the JSON null, and the zero value), or nowhere
// because the destination is blocked (the JSON false). Routes are comparable.
type Route struct {
	kind     routeKind
	upstream string
}

// UpstreamRoute returns the route through the upstream called name.
func UpstreamRoute(name string) Route { return Route{kind: routeUpstream, upstream: name} }

// BlockedRoute returns the route of a blocked destination.
func BlockedRoute() Route { return Route{kind: routeBlocked} }

// IsDirect reports whether the route is the direct one, which for a host name
// means resolving it here and routing by its addresses.
func (r Route) IsDirect() bool { return r.kind == routeDirect }

// IsBlocked reports whether the route refuses the destination.
func (r Route) IsBlocked() bool { return r.kind == routeBlocked }

// Upstream returns the name of the upstream that the route goes through, and
// false if it goes through none.
func (r Route) Upstream() (string, bool) { return r.upstream, r.kind == routeUpstream }

// String is the route as the access log records it: "(direct)", "(blocked)",
// or the name of the upstream.
func (r Route) String() string {
	switch r.kind {
	case routeBlocked:
		return "(blocked)"
	case routeUpstream:
		return r.upstream
	}
	return "(direct)"
}

var errBadRoute = errors.New("must be an upstream name, null, or false")

// UnmarshalJSON accepts an upstream name, null, or false. Whether the
// upstream exists is checked when the policy is compiled.
func (r *Route) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	switch {
	case bytes.Equal(data, []byte("null")):
		*r = Route{}
	case bytes.Equal(data, []byte("false")):
		*r = BlockedRoute()
	case len(data) > 0 && data[0] == '"':
		var name string
		if err := json.Unmarshal(data, &name); err != nil {
			return errBadRoute
		}
		*r = UpstreamRoute(name)
	default:
		return errBadRoute
	}
	return nil
}

// optionalRoute is a route that a route set may leave out, to inherit the one
// of the rules it extends. The JSON null is a route, the direct one, and not an
// absent value.
type optionalRoute struct {
	route Route
	set   bool
}

// UnmarshalJSON accepts what Route does, and records that a value was given.
func (o *optionalRoute) UnmarshalJSON(data []byte) error {
	if err := o.route.UnmarshalJSON(data); err != nil {
		return err
	}
	o.set = true
	return nil
}
