package advanced

import (
	"time"

	"http-proxy/internal/configfile"
)

// DefaultConnectTimeout is the default of targets.connect_timeout.
const DefaultConnectTimeout = 30 * time.Second

// TargetsConfig tunes how a program reaches the destinations of its requests.
type TargetsConfig struct {
	// ConnectTimeout is how long a request has to reach its destination by
	// any route: the DNS lookup, connecting to its addresses, an upstream
	// proxy's CONNECT reply, or an agent opening the tunnel. Reloading changes
	// it for new requests, so it needs no reload check or warning.
	ConnectTimeout time.Duration
}

type targetsRaw struct {
	ConnectTimeout *int `json:"connect_timeout"`
}

func parseTargets(cfg *Config, raw *targetsRaw) error {
	if raw == nil {
		raw = &targetsRaw{}
	}
	d, err := configfile.Seconds(Field+".targets.connect_timeout", raw.ConnectTimeout, DefaultConnectTimeout)
	if err != nil {
		return err
	}
	cfg.Targets.ConnectTimeout = d
	return nil
}
