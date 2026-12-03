// Package authlimit limits how often one client address may fail to log in,
// which slows down the guessing of passwords.
//
// An address, an IPv6 one being its /64 prefix, may fail burst times in a row,
// and regains one failure every refill. While it has none left, every login
// from it is refused, whether its credentials are right or not, because the
// answer would otherwise still tell a guess apart. A refused login costs
// nothing, so a client that retries is let in again after refill.
package authlimit

import (
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"http-proxy/internal/logging"
)

const (
	burst  = 10
	refill = 6 * time.Second
	// maxAddresses is how many addresses are remembered. While that many have
	// failed lately, the failures of further addresses are not limited, so
	// that a flood from many addresses cannot lock everyone else out.
	maxAddresses = 10000
	// sweepInterval is the least time between two searches of a full table for
	// addresses to forget.
	sweepInterval = time.Second
)

// Message is the text of the reply to a refused login.
const Message = "too many failed logins"

// ErrBlocked is the error of a refused login in the access log.
var ErrBlocked = logging.NewEvent(logging.KindAuthBlocked, "", Message)

// Limiter limits the failed logins of one kind. A nil Limiter limits nothing.
type Limiter struct {
	log *logging.Logger
	// login names the logins in log lines, such as "client".
	login string
	// now is time.Now unless a test replaces it.
	now func() time.Time

	mu      sync.Mutex
	enabled bool
	// full is, for each address that failed lately, when it has all its
	// failures back.
	full  map[netip.Prefix]time.Time
	swept time.Time
}

// New returns a limiter of the logins that login names, such as "client",
// which warns in log, which may be nil, when it cannot count the failures of
// more addresses. The caller writes the logins that are refused to the access
// log, see ErrBlocked.
func New(log *logging.Logger, login string, enabled bool) *Limiter {
	return &Limiter{log: log, login: login, now: time.Now, enabled: enabled, full: map[netip.Prefix]time.Time{}}
}

// SetEnabled turns the limit on or off. Turning it off forgets the failures.
func (l *Limiter) SetEnabled(enabled bool) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.enabled = enabled
	if !enabled {
		clear(l.full)
	}
}

// Attempt records a login with credentials from the client address, such as
// "203.0.113.9:51234", and whether it failed. It reports whether the login
// must be refused, and if so, how long the address has to wait. The caller
// asks after checking the credentials, so that logins that run at the same
// time cannot all pass before any of them is counted.
func (l *Limiter) Attempt(client string, failed bool) (wait time.Duration, blocked bool) {
	if l == nil {
		return 0, false
	}
	wait, blocked, untracked := l.attempt(logging.ClientPrefix(client), failed)
	if untracked {
		msg := "failed " + l.login + " logins: " + strconv.Itoa(maxAddresses) + " addresses are being counted, so failures from further addresses are not limited"
		l.log.WarnAggregated(msg, msg, "")
	}
	return wait, blocked
}

func (l *Limiter) attempt(client netip.Prefix, failed bool) (wait time.Duration, blocked, untracked bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.enabled {
		return 0, false, false
	}
	now := l.now()
	full, known := l.full[client]
	if full.Before(now) {
		full = now
	}
	// The address has a failure left while it is missing fewer than burst.
	if over := full.Sub(now) - (burst-1)*refill; over > 0 {
		return over, true, false
	}
	if !failed {
		return 0, false, false
	}
	if !known && len(l.full) >= maxAddresses {
		l.sweep(now)
		if len(l.full) >= maxAddresses {
			return 0, false, true
		}
	}
	l.full[client] = full.Add(refill)
	return 0, false, false
}

// sweep forgets the addresses that have all their failures back, with the lock
// held.
func (l *Limiter) sweep(now time.Time) {
	if now.Sub(l.swept) < sweepInterval {
		return
	}
	l.swept = now
	for client, full := range l.full {
		if !full.After(now) {
			delete(l.full, client)
		}
	}
}

// SetRetryAfter sets the Retry-After header of the reply to a refused login to
// wait, rounded up to whole seconds.
func SetRetryAfter(h http.Header, wait time.Duration) {
	h.Set("Retry-After", strconv.FormatInt(int64((wait+time.Second-1)/time.Second), 10))
}
