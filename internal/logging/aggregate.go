package logging

import (
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Windows of the aggregation of repeated log lines. Within a window, the first
// event of each kind is logged in full at once, and later ones are only
// counted. A line that says how many there were follows when the window ends.
const (
	// accessWindow is the window of the access log lines that peers can
	// repeat at will, see Kind, and of the main log lines of the standard
	// library.
	accessWindow = 10 * time.Second
	// retryWindow is the window of the warnings of a client that retries
	// forever, see Logger.WarnAggregated.
	retryWindow = time.Minute
	// maxAggregateKeys is how many different events a window tells apart.
	// Further ones are counted together, see aggregator.
	maxAggregateKeys = 10000
	// maxStdlibKey caps the text that tells apart the lines of the standard
	// library, and maxRetryKey that of the warnings of a retrying client.
	maxStdlibKey = 256
	maxRetryKey  = 1024
)

// Clock is the source of time of a Logger. Tests replace it to move through
// the windows of aggregation without waiting.
type Clock interface {
	Now() time.Time
	// AfterFunc calls f in its own goroutine after d, unless stop is called
	// first.
	AfterFunc(d time.Duration, f func()) (stop func())
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

func (realClock) AfterFunc(d time.Duration, f func()) (stop func()) {
	t := time.AfterFunc(d, f)
	return func() { t.Stop() }
}

// aggregator counts the events of a window by key. The first event of a key
// in a window is reported to its caller, so that it can be written in full.
// The others are counted, and a summary of the counts is emitted when the
// window ends at a multiple of its length on the wall clock, whether events
// came or not.
//
// A window tells apart at most maxAggregateKeys keys. Events of further keys
// are counted by the key that fold returns for them, and are never written in
// full. The folded keys must come from a small set.
type aggregator[K comparable] struct {
	window  time.Duration
	maxKeys int
	clock   Clock
	// fold returns the key that counts the events whose own key does not fit.
	fold func(K) K
	// clone returns a copy of a key that shares no memory with the event
	// that it came from. The aggregator keeps the key of a new event for the
	// length of the window, and a string in it may be a piece of a much
	// larger one.
	clone func(K) K
	// emit writes the summary of a key: n is the number of events after the
	// first, or, if overflow is set, the number of all events.
	emit func(key K, n int, overflow bool)

	// mu is held while a line is written, whether the first line of an event
	// or a summary, so that the summaries of a window come before the first
	// lines of the next window, and close waits for a tick in progress.
	mu         sync.Mutex
	keys       map[K]*int
	order      []K
	other      map[K]*int
	otherOrder []K
	stop       func()
	stopped    bool
}

func newAggregator[K comparable](clock Clock, window time.Duration, fold, clone func(K) K, emit func(K, int, bool)) *aggregator[K] {
	a := &aggregator[K]{window: window, maxKeys: maxAggregateKeys, clock: clock, fold: fold, clone: clone, emit: emit}
	a.reset()
	a.schedule()
	return a
}

func (a *aggregator[K]) reset() {
	a.keys, a.order = make(map[K]*int), nil
	a.other, a.otherOrder = make(map[K]*int), nil
}

// event counts an event. If it is the first of its key in the window, event
// calls first, while holding the lock, so that the line of the first event
// comes before the summary that counts the later ones.
func (a *aggregator[K]) event(key K, first func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stopped {
		return
	}
	if n, ok := a.keys[key]; ok {
		*n++
		return
	}
	if len(a.keys) >= a.maxKeys {
		folded := a.fold(key)
		n, ok := a.other[folded]
		if !ok {
			n = new(int)
			folded = a.clone(folded)
			a.other[folded] = n
			a.otherOrder = append(a.otherOrder, folded)
		}
		*n++
		return
	}
	key = a.clone(key)
	a.keys[key] = new(int)
	a.order = append(a.order, key)
	first()
}

// schedule arranges for the next tick, at the next multiple of the window.
func (a *aggregator[K]) schedule() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stopped {
		return
	}
	now := a.clock.Now()
	next := now.Truncate(a.window).Add(a.window)
	a.stop = a.clock.AfterFunc(next.Sub(now), func() {
		a.tick()
		a.schedule()
	})
}

// tick emits the summaries of the window and starts the next one. It holds the
// lock until the last summary is written: an event of the next window that
// has the key of one of them waits for the summary, so that its first line is
// not written before it.
func (a *aggregator[K]) tick() {
	a.mu.Lock()
	defer a.mu.Unlock()
	keys, order, other, otherOrder := a.keys, a.order, a.other, a.otherOrder
	a.reset()
	for _, key := range order {
		if n := *keys[key]; n > 0 {
			a.emit(key, n, false)
		}
	}
	for _, key := range otherOrder {
		a.emit(key, *other[key], true)
	}
}

// close stops the timer and emits the summaries of the window that is not over,
// after those of a tick that is running. Later events are ignored.
func (a *aggregator[K]) close() {
	a.mu.Lock()
	a.stopped = true
	if a.stop != nil {
		a.stop()
	}
	a.mu.Unlock()
	a.tick()
}

// Kind tells the failures of unauthenticated peers and connections that the
// access log aggregates from every other event. A Kind and its detail say
// what is the same event, see NewEvent.
type Kind uint8

// The kinds of aggregated access log events. Every other event of the access
// log, including every request that passed authentication, is written as it
// happens.
const (
	kindNone Kind = iota
	// KindNoCredentials is a request without proxy credentials.
	KindNoCredentials
	// KindInvalidCredentials is a request whose credentials are malformed.
	KindInvalidCredentials
	// KindInvalidUsername is a failed login by a name that cannot be a username.
	KindInvalidUsername
	// KindAuthFailed is a failed login by a name that could be a username. The
	// detail is the name.
	KindAuthFailed
	// KindAuthTimeout is a connection that was closed for making no accepted
	// request in time. The detail is the time.
	KindAuthTimeout
	// KindTLSHandshake is a failed TLS handshake.
	KindTLSHandshake
	// KindHTTP2Preface is a failure to read the HTTP/2 preface.
	KindHTTP2Preface
	// KindHTTP2ConnError is an HTTP/2 connection error of the server.
	KindHTTP2ConnError
	// KindGoAway is an HTTP/2 GOAWAY frame with an error that a peer sent.
	KindGoAway
	// KindSettingsTimeout is a peer that did not send HTTP/2 SETTINGS in time.
	KindSettingsTimeout
	// KindHTTP2Required is a request to the agent listener that is not an
	// HTTP/2 POST.
	KindHTTP2Required
	// KindAuthBlocked is a login that was refused because its address failed
	// too often.
	KindAuthBlocked
	// KindMaxConnections is a connection that was closed because too many are
	// open. The detail is the limit.
	KindMaxConnections
	// KindMaxPending is a connection that was closed because too many from its
	// address have no accepted request. The detail is the limit.
	KindMaxPending
	// KindPendingRead is a connection that was closed for sending too much
	// without an accepted request. The detail is the limit with its unit.
	KindPendingRead
)

// text is what a summary says about events of a kind. The detail is empty in
// the summary of events that did not fit in their window.
func (k Kind) text(detail string) string {
	switch k {
	case KindNoCredentials:
		return "no credentials"
	case KindInvalidCredentials:
		return "invalid credentials"
	case KindInvalidUsername:
		return "authentication failed: invalid username"
	case KindAuthFailed:
		if detail == "" {
			return "authentication failed"
		}
		return "authentication failed as " + strconv.QuoteToASCII(detail)
	case KindAuthTimeout:
		if detail == "" {
			return "closed: no accepted request"
		}
		return "closed: no accepted request within " + detail
	case KindTLSHandshake:
		return "TLS handshake error"
	case KindHTTP2Preface:
		return "HTTP/2 preface error"
	case KindHTTP2ConnError:
		return "http2: server connection error"
	case KindGoAway:
		return "http2: received GOAWAY"
	case KindSettingsTimeout:
		return "timeout waiting for SETTINGS frames"
	case KindHTTP2Required:
		return "HTTP/2 POST required"
	case KindAuthBlocked:
		return "too many failed logins"
	case KindMaxConnections:
		if detail == "" {
			return "closed: over advanced.listeners.max_connections"
		}
		return "closed: over the limit of " + detail + " open connections (advanced.listeners.max_connections)"
	case KindMaxPending:
		if detail == "" {
			return "closed: over advanced.listeners.max_pending_per_address"
		}
		return "closed: over the limit of " + detail + " pending connections from one address (advanced.listeners.max_pending_per_address)"
	case KindPendingRead:
		if detail == "" {
			return "closed: sent too much without an accepted request"
		}
		return "closed: sent more than " + detail + " without an accepted request"
	}
	return ""
}

// Event is an error that the access log aggregates: when the same event
// happens again within a window, only its first line is written in full, and
// a summary counts the others. Use it as the Err of an AccessRecord.
type Event struct {
	Kind Kind
	// Detail tells apart events of the same kind. It must be short.
	Detail string
	msg    string
}

// NewEvent returns an Event. msg is its error text.
func NewEvent(kind Kind, detail, msg string) *Event {
	return &Event{Kind: kind, Detail: detail, msg: msg}
}

func (e *Event) Error() string { return e.msg }

// accessKey tells apart the events that the access log aggregates. It is
// small and comparable, so that counting an event does not allocate.
type accessKey struct {
	// client is the address of the client, an IPv6 one as its /64 prefix. It
	// is the zero value if unknown.
	client netip.Prefix
	route  string
	kind   Kind
	status int
	detail string
}

// foldAccessKey is the key of the events that do not fit in a window: those
// of a kind, status, and route, whoever the client is.
func foldAccessKey(k accessKey) accessKey {
	return accessKey{route: k.route, kind: k.kind, status: k.status}
}

// cloneAccessKey copies the strings of k. The detail of a new event may be a
// piece of a larger string, such as the username inside a decoded credential
// that holds the password too.
func cloneAccessKey(k accessKey) accessKey {
	k.route, k.detail = strings.Clone(k.route), strings.Clone(k.detail)
	return k
}

func cloneMainKey(k mainKey) mainKey {
	k.text = strings.Clone(k.text)
	return k
}

// ClientPrefix returns the prefix that identifies the client of an address
// such as "203.0.113.9:51234": the address of an IPv4 client, or the /64 prefix
// of an IPv6 client. It returns the zero value for an address that cannot be
// parsed.
func ClientPrefix(client string) netip.Prefix {
	var addr netip.Addr
	if ap, err := netip.ParseAddrPort(client); err == nil {
		addr = ap.Addr()
	} else if a, err := netip.ParseAddr(client); err == nil {
		addr = a
	} else {
		return netip.Prefix{}
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is4() {
		return netip.PrefixFrom(addr, 32)
	}
	return netip.PrefixFrom(addr, 64).Masked()
}

// mainKey tells apart the events that the main log aggregates.
type mainKey struct {
	level slog.Level
	text  string
}

// otherMessages stands for the events of the main log that did not fit in
// their window.
const otherMessages = "(other messages)"
