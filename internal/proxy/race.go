package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"http-proxy/internal/deadline"
)

// raceStagger is how long a connection attempt runs alone before the attempt
// for the next address of the same host starts beside it.
const raceStagger = 250 * time.Millisecond

// dialHost connects to a host name that no rule routes by name. The host
// resolves to addresses, and each address is routed by its own rules.
//
// The whole connection, from the DNS lookup to the first completed handshake,
// has to take less than the connect timeout of cfg. A run of addresses that
// are routed directly is raced (see race). An address routed through an
// upstream proxy is tried alone, in order after the addresses before it, and
// the connection never falls back to a direct one when it fails. An address
// that is blocked ends the walk in the same way, without a connection: the
// addresses after it are never tried, and the error is ErrBlocked unless
// direct attempts failed before it, which then lead.
func (p *proxyHandler) dialHost(ctx context.Context, cfg *Config, host, port string, info *requestInfo) (net.Conn, error) {
	// The limit ends with this function, but a connection that it returns
	// does not depend on it.
	limited, cancel := context.WithTimeout(ctx, cfg.connectTimeout())
	defer cancel()
	// An upstream proxy that is tried after the direct addresses gets what is
	// left of the limit. It cannot use limited itself, because a tunnel lives
	// as long as ctx, and canceling limited when this function returns would
	// end it.
	end, _ := limited.Deadline()
	routed := deadline.With(ctx, end)
	addrs, err := p.lookupHost(limited, host)
	if err != nil {
		return nil, err
	}
	addrs = alternateFamilies(addrs)
	var first error
	for i := 0; i < len(addrs); {
		if route := cfg.RouteIP(addrs[i]); !route.IsDirect() {
			// A selected proxy failure must never become an implicit direct fallback.
			conn, err := p.dialRoute(routed, cfg, route, net.JoinHostPort(addrs[i].String(), port), info)
			if err != nil && first != nil {
				// The first attempt leads, and the last resort's error says
				// why it failed. A block that follows failures is not the
				// error of the request, so ErrBlocked, which makes the
				// reply a 403, is kept out of the chain.
				if name, ok := route.Upstream(); !ok {
					err = fmt.Errorf("%w (then %s)", first, err)
				} else if errors.Is(err, ErrBlocked) {
					err = fmt.Errorf("%w (then through upstream %q: %s)", first, name, err)
				} else {
					err = fmt.Errorf("%w (then through upstream %q: %w)", first, name, err)
				}
			}
			return conn, err
		}
		end := i
		var targets []string
		for ; end < len(addrs) && cfg.RouteIP(addrs[end]).IsDirect(); end++ {
			targets = append(targets, net.JoinHostPort(addrs[end].String(), port))
		}
		info.setRoute(Route{})
		conn, err := p.race(limited, cfg, targets)
		if err == nil {
			return conn, nil
		}
		if first == nil {
			first = err
		}
		if limited.Err() != nil {
			break
		}
		i = end
	}
	if first == nil {
		first = errors.New("no addresses")
	}
	return nil, first
}

func (p *proxyHandler) lookupHost(ctx context.Context, host string) ([]netip.Addr, error) {
	if p.lookup != nil {
		return p.lookup(ctx, host)
	}
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

func (p *proxyHandler) staggerTimer(d time.Duration) (<-chan time.Time, func()) {
	if p.wait != nil {
		return p.wait(d)
	}
	t := time.NewTimer(d)
	return t.C, func() { t.Stop() }
}

// alternateFamilies orders addresses for connecting: the family of the first
// address, then the other, and so on, each family in the resolver's order.
func alternateFamilies(addrs []netip.Addr) []netip.Addr {
	if len(addrs) < 2 {
		return addrs
	}
	var v6, v4 []netip.Addr
	for _, a := range addrs {
		if a.Unmap().Is4() {
			v4 = append(v4, a)
		} else {
			v6 = append(v6, a)
		}
	}
	first, second := v6, v4
	if addrs[0].Unmap().Is4() {
		first, second = v4, v6
	}
	out := make([]netip.Addr, 0, len(addrs))
	for len(first) > 0 || len(second) > 0 {
		if len(first) > 0 {
			out, first = append(out, first[0]), first[1:]
		}
		if len(second) > 0 {
			out, second = append(out, second[0]), second[1:]
		}
	}
	return out
}

type raceResult struct {
	index int
	conn  net.Conn
	err   error
}

// race connects to one of the targets, which are directly routed addresses of
// one host in the order to try them.
//
// It starts with the first target. While nothing has connected, it starts the
// next target every raceStagger and leaves the earlier attempts running, and
// it starts the next at once when an attempt fails. The first handshake to
// complete wins: the other attempts are canceled, and any that connected
// anyway are closed. If every attempt fails, or ctx ends first, the error is
// that of the first attempt.
func (p *proxyHandler) race(ctx context.Context, cfg *Config, targets []string) (net.Conn, error) {
	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Every attempt sends its result, so that none is left blocked.
	results := make(chan raceResult, len(targets))
	started := 0
	start := func() {
		i := started
		started++
		go func() {
			conn, err := p.rawDial(raceCtx, cfg, targets[i])
			results <- raceResult{i, conn, err}
		}()
	}
	errs := make([]error, len(targets))
	start()
	fire, stop := p.staggerTimer(raceStagger)
	defer func() { stop() }()
	for pending := 1; ; {
		select {
		case r := <-results:
			pending--
			if r.err == nil {
				cancel()
				if pending > 0 {
					go closeLosers(results, pending)
				}
				return r.conn, nil
			}
			errs[r.index] = r.err
			if started < len(targets) && ctx.Err() == nil {
				stop()
				start()
				pending++
				fire, stop = p.staggerTimer(raceStagger)
			} else if pending == 0 {
				return nil, firstError(errs[:started])
			}
		case <-fire:
			fire = nil
			if started < len(targets) && ctx.Err() == nil {
				start()
				pending++
				fire, stop = p.staggerTimer(raceStagger)
			}
		}
	}
}

// closeLosers closes the connections of the attempts that connected after the
// race was won.
func closeLosers(results <-chan raceResult, pending int) {
	for ; pending > 0; pending-- {
		if r := <-results; r.conn != nil {
			r.conn.Close()
		}
	}
}

func firstError(errs []error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return errors.New("no addresses")
}
