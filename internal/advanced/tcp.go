package advanced

import (
	"errors"
	"fmt"
	"net"
	"runtime"
	"syscall"
	"time"

	"http-proxy/internal/configfile"
	"http-proxy/internal/logging"
)

// Defaults of the "tcp" group. There is no default retransmit timeout: the
// socket option stays unset.
const (
	DefaultKeepAliveIdle     = 15 * time.Second
	DefaultKeepAliveInterval = 15 * time.Second
	DefaultKeepAliveCount    = 9
)

// TCPConfig tunes every TCP connection that a program accepts or opens. The
// zero value stands for the defaults.
type TCPConfig struct {
	// KeepAliveIdle is how long a connection may be quiet before the first
	// TCP keepalive probe, KeepAliveInterval the time between probes, and
	// KeepAliveCount the number of unanswered probes that end it.
	KeepAliveIdle, KeepAliveInterval time.Duration
	KeepAliveCount                   int
	// RetransmitTimeout is how long sent data may stay unacknowledged before
	// the system closes the connection. Zero leaves the system default.
	RetransmitTimeout time.Duration
}

type tcpRaw struct {
	RetransmitTimeout *int `json:"retransmit_timeout"`
	KeepAliveIdle     *int `json:"keepalive_idle"`
	KeepAliveInterval *int `json:"keepalive_interval"`
	KeepAliveCount    *int `json:"keepalive_count"`
}

// retransmitSupported reports whether this OS can set RetransmitTimeout.
// Tests replace it.
var retransmitSupported = osRetransmitSupported

// RetransmitSupported reports whether this OS can set the retransmit timeout
// of a connection. If it cannot, a configuration that sets it is invalid.
func RetransmitSupported() bool { return retransmitSupported }

func parseTCP(cfg *Config, raw *tcpRaw) error {
	if raw == nil {
		raw = &tcpRaw{}
	}
	t := &cfg.TCP
	var err error
	if raw.RetransmitTimeout != nil {
		const field = Field + ".tcp.retransmit_timeout"
		if !retransmitSupported {
			return fmt.Errorf("%s: is not supported on %s", field, runtime.GOOS)
		}
		if t.RetransmitTimeout, err = configfile.Seconds(field, raw.RetransmitTimeout, 0); err != nil {
			return err
		}
	}
	for _, s := range []struct {
		key      string
		value    *int
		fallback time.Duration
		into     *time.Duration
	}{
		{"keepalive_idle", raw.KeepAliveIdle, DefaultKeepAliveIdle, &t.KeepAliveIdle},
		{"keepalive_interval", raw.KeepAliveInterval, DefaultKeepAliveInterval, &t.KeepAliveInterval},
	} {
		if *s.into, err = configfile.Seconds(Field+".tcp."+s.key, s.value, s.fallback); err != nil {
			return err
		}
	}
	t.KeepAliveCount, err = configfile.Count(Field+".tcp.keepalive_count", raw.KeepAliveCount, DefaultKeepAliveCount)
	return err
}

func warnTCP(log *logging.Logger, old, cfg *Config) {
	const later = "connections accepted or opened afterwards"
	o, c := old.TCP, cfg.TCP
	warnChanged(log, Field+".tcp.keepalive_idle", later, o.KeepAliveIdle, c.KeepAliveIdle)
	warnChanged(log, Field+".tcp.keepalive_interval", later, o.KeepAliveInterval, c.KeepAliveInterval)
	warnChanged(log, Field+".tcp.keepalive_count", later, o.KeepAliveCount, c.KeepAliveCount)
	warnChanged(log, Field+".tcp.retransmit_timeout", later, o.RetransmitTimeout, c.RetransmitTimeout)
}

// withDefaults fills in the keepalive settings that are zero.
func (c TCPConfig) withDefaults() TCPConfig {
	if c.KeepAliveIdle <= 0 {
		c.KeepAliveIdle = DefaultKeepAliveIdle
	}
	if c.KeepAliveInterval <= 0 {
		c.KeepAliveInterval = DefaultKeepAliveInterval
	}
	if c.KeepAliveCount <= 0 {
		c.KeepAliveCount = DefaultKeepAliveCount
	}
	return c
}

// KeepAliveConfig returns the keepalive settings in the form of package net.
func (c TCPConfig) KeepAliveConfig() net.KeepAliveConfig {
	c = c.withDefaults()
	return net.KeepAliveConfig{Enable: true, Idle: c.KeepAliveIdle, Interval: c.KeepAliveInterval, Count: c.KeepAliveCount}
}

// Dialer returns a dialer whose connections have these settings, with no
// time limit of its own.
func (c TCPConfig) Dialer() *net.Dialer {
	d := &net.Dialer{KeepAliveConfig: c.KeepAliveConfig()}
	if c.RetransmitTimeout > 0 {
		d.Control = func(_, _ string, rc syscall.RawConn) error {
			return controlRetransmit(rc, c.RetransmitTimeout)
		}
	}
	return d
}

// Apply gives an accepted connection these settings. A connection that is not
// TCP, such as the one of a test, is left as it is.
func (c TCPConfig) Apply(conn net.Conn) error {
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return nil
	}
	err := tc.SetKeepAliveConfig(c.KeepAliveConfig())
	if c.RetransmitTimeout > 0 {
		rc, rerr := tc.SyscallConn()
		if rerr == nil {
			rerr = controlRetransmit(rc, c.RetransmitTimeout)
		}
		err = errors.Join(err, rerr)
	}
	return err
}

// controlRetransmit sets the retransmit timeout of the socket of rc.
func controlRetransmit(rc syscall.RawConn, d time.Duration) error {
	var serr error
	if err := rc.Control(func(fd uintptr) { serr = setRetransmit(fd, d) }); err != nil {
		return err
	}
	return serr
}
