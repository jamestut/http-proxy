package advanced

import (
	"time"

	"http-proxy/internal/configfile"
)

// UpstreamsConfig tunes the shared HTTP/2 connections to upstream proxies.
// Reloading changes it for new requests, which use new connections, so it needs
// no reload check or warning.
type UpstreamsConfig struct {
	// PingIdle is how long such a connection may be quiet before an HTTP/2
	// PING frame is sent.
	PingIdle time.Duration
	// PingTimeout is how long to wait for the reply to that frame.
	PingTimeout time.Duration
}

type upstreamsRaw struct {
	PingIdle    *int `json:"ping_idle"`
	PingTimeout *int `json:"ping_timeout"`
}

func parseUpstreams(cfg *Config, raw *upstreamsRaw) error {
	if raw == nil {
		raw = &upstreamsRaw{}
	}
	var err error
	if cfg.Upstreams.PingIdle, err = configfile.Seconds(Field+".upstreams.ping_idle", raw.PingIdle, DefaultPingIdle); err != nil {
		return err
	}
	cfg.Upstreams.PingTimeout, err = configfile.Seconds(Field+".upstreams.ping_timeout", raw.PingTimeout, DefaultPingTimeout)
	return err
}
