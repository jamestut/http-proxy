package advanced

import (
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
}

type listenersRaw struct {
	AuthTimeout   *int `json:"auth_timeout"`
	HeaderTimeout *int `json:"header_timeout"`
	IdleTimeout   *int `json:"idle_timeout"`
	PingIdle      *int `json:"ping_idle"`
	PingTimeout   *int `json:"ping_timeout"`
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
	} {
		if err != nil {
			return err
		}
	}
	return nil
}

func warnListeners(log *logging.Logger, old, cfg *Config) {
	warnChanged(log, Field+".listeners.auth_timeout", "connections accepted afterwards", old.Listeners.AuthTimeout, cfg.Listeners.AuthTimeout)
}
