package advanced

import (
	"fmt"
	"time"

	"http-proxy/internal/configfile"
	"http-proxy/internal/logging"
)

// Defaults of the "listeners" group.
const (
	DefaultAuthTimeout   = 10 * time.Second
	DefaultHeaderTimeout = 10 * time.Second
	DefaultIdleTimeout   = 120 * time.Second
	DefaultPingIdle      = 30 * time.Second
	DefaultPingTimeout   = 15 * time.Second

	DefaultMaxConnections       = 4096
	DefaultMaxPendingPerAddress = 64
	DefaultLimitAuthFailures    = true

	// The buffers, in KiB.
	DefaultPendingBuffer    = 128
	DefaultStreamBuffer     = 1024
	DefaultConnectionBuffer = 1024
	// MinPendingBuffer leaves room for a TLS handshake and for the largest
	// headers of a request, which have to arrive before it can be accepted.
	MinPendingBuffer = 96
	// MinStreamBuffer and MinConnectionBuffer are the default HTTP/2 window.
	// net/http ignores a smaller connection window.
	MinStreamBuffer     = 64
	MinConnectionBuffer = 64
	// MaxBuffer is the largest of the buffers: the largest HTTP/2 window is
	// 2^31-1 bytes.
	MaxBuffer = 2097151
)

// ListenersConfig tunes the connections that a program accepts.
type ListenersConfig struct {
	// AuthTimeout is how long a new connection has to make its first
	// accepted request before it is closed.
	AuthTimeout time.Duration
	// HeaderTimeout is http.Server.ReadHeaderTimeout.
	HeaderTimeout time.Duration
	// IdleTimeout is http.Server.IdleTimeout.
	IdleTimeout time.Duration
	// PingIdle is how long an HTTP/2 connection may be quiet before an HTTP/2
	// PING frame is sent.
	PingIdle time.Duration
	// PingTimeout is how long to wait for the reply to that frame.
	PingTimeout time.Duration
	// MaxConnections is how many connections may be open on the addresses of
	// one listen setting.
	MaxConnections int
	// MaxPendingPerAddress is how many of those connections one client
	// address may have without an accepted request.
	MaxPendingPerAddress int
	// LimitAuthFailures limits how often one client address may fail to log
	// in.
	LimitAuthFailures bool
	// PendingBuffer is how many KiB are read from a client connection before
	// its first accepted request. Reading then waits until it is accepted.
	PendingBuffer int
	// StreamBuffer is the receive window of one HTTP/2 stream of a client, in
	// KiB.
	StreamBuffer int
	// ConnectionBuffer is the receive window of an HTTP/2 connection of a
	// client, in KiB.
	ConnectionBuffer int
}

type listenersRaw struct {
	AuthTimeout   *int `json:"auth_timeout"`
	HeaderTimeout *int `json:"header_timeout"`
	IdleTimeout   *int `json:"idle_timeout"`
	PingIdle      *int `json:"ping_idle"`
	PingTimeout   *int `json:"ping_timeout"`

	MaxConnections       *int  `json:"max_connections"`
	MaxPendingPerAddress *int  `json:"max_pending_per_address"`
	LimitAuthFailures    *bool `json:"limit_auth_failures"`

	PendingBuffer    *int `json:"pending_buffer"`
	StreamBuffer     *int `json:"stream_buffer"`
	ConnectionBuffer *int `json:"connection_buffer"`
}

func parseListeners(cfg *Config, raw *listenersRaw) error {
	if raw == nil {
		raw = &listenersRaw{}
	}
	l := &cfg.Listeners
	for _, s := range []struct {
		key      string
		value    *int
		fallback time.Duration
		into     *time.Duration
	}{
		{"auth_timeout", raw.AuthTimeout, DefaultAuthTimeout, &l.AuthTimeout},
		{"header_timeout", raw.HeaderTimeout, DefaultHeaderTimeout, &l.HeaderTimeout},
		{"idle_timeout", raw.IdleTimeout, DefaultIdleTimeout, &l.IdleTimeout},
		{"ping_idle", raw.PingIdle, DefaultPingIdle, &l.PingIdle},
		{"ping_timeout", raw.PingTimeout, DefaultPingTimeout, &l.PingTimeout},
	} {
		d, err := configfile.Seconds(Field+".listeners."+s.key, s.value, s.fallback)
		if err != nil {
			return err
		}
		*s.into = d
	}
	for _, c := range []struct {
		key      string
		value    *int
		fallback int
		into     *int
	}{
		{"max_connections", raw.MaxConnections, DefaultMaxConnections, &l.MaxConnections},
		{"max_pending_per_address", raw.MaxPendingPerAddress, DefaultMaxPendingPerAddress, &l.MaxPendingPerAddress},
	} {
		n, err := configfile.Count(Field+".listeners."+c.key, c.value, c.fallback)
		if err != nil {
			return err
		}
		*c.into = n
	}
	for _, b := range []struct {
		key               string
		value             *int
		fallback, minimum int
		into              *int
	}{
		{"pending_buffer", raw.PendingBuffer, DefaultPendingBuffer, MinPendingBuffer, &l.PendingBuffer},
		{"stream_buffer", raw.StreamBuffer, DefaultStreamBuffer, MinStreamBuffer, &l.StreamBuffer},
		{"connection_buffer", raw.ConnectionBuffer, DefaultConnectionBuffer, MinConnectionBuffer, &l.ConnectionBuffer},
	} {
		field := Field + ".listeners." + b.key
		n, err := configfile.Count(field, b.value, b.fallback)
		if err != nil {
			return err
		}
		if n < b.minimum {
			return fmt.Errorf("%s: must be at least %d KiB, not %d", field, b.minimum, n)
		}
		if n > MaxBuffer {
			return fmt.Errorf("%s: must not be more than %d KiB, not %d", field, MaxBuffer, n)
		}
		*b.into = n
	}
	if l.StreamBuffer > l.ConnectionBuffer {
		return fmt.Errorf("%s.listeners.stream_buffer: must not be more than connection_buffer, but is %d KiB and %d KiB", Field, l.StreamBuffer, l.ConnectionBuffer)
	}
	l.LimitAuthFailures = DefaultLimitAuthFailures
	if raw.LimitAuthFailures != nil {
		l.LimitAuthFailures = *raw.LimitAuthFailures
	}
	return nil
}

func checkListeners(old, cfg *Config) error {
	const field = Field + ".listeners."
	o, c := old.Listeners, cfg.Listeners
	for _, err := range []error{
		changedRestart(field+"header_timeout", "the header timeout", o.HeaderTimeout, c.HeaderTimeout),
		changedRestart(field+"idle_timeout", "the idle timeout", o.IdleTimeout, c.IdleTimeout),
		changedRestart(field+"ping_idle", "the ping idle time", o.PingIdle, c.PingIdle),
		changedRestart(field+"ping_timeout", "the ping timeout", o.PingTimeout, c.PingTimeout),
		changedRestart(field+"stream_buffer", "the stream buffer", o.StreamBuffer, c.StreamBuffer),
		changedRestart(field+"connection_buffer", "the connection buffer", o.ConnectionBuffer, c.ConnectionBuffer),
	} {
		if err != nil {
			return err
		}
	}
	return nil
}

func warnListeners(log *logging.Logger, old, cfg *Config) {
	const field, later = Field + ".listeners.", "connections accepted afterwards"
	o, c := old.Listeners, cfg.Listeners
	warnChanged(log, field+"auth_timeout", later, o.AuthTimeout, c.AuthTimeout)
	warnChanged(log, field+"max_connections", later, o.MaxConnections, c.MaxConnections)
	warnChanged(log, field+"max_pending_per_address", later, o.MaxPendingPerAddress, c.MaxPendingPerAddress)
	warnChanged(log, field+"pending_buffer", later, o.PendingBuffer, c.PendingBuffer)
}
