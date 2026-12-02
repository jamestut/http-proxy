package main

import (
	"context"
	"errors"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"http-proxy/internal/advanced"
	"http-proxy/internal/cli"
	"http-proxy/internal/configfile"
	"http-proxy/internal/logging"
	"http-proxy/internal/proxy"
	"http-proxy/internal/reverse"
)

var program = cli.Program{
	Name:        "agent",
	Description: "Agent that connects to a reverse proxy and routes its traffic directly or through HTTP proxies.",
	RunSummary:  "Start the agent",
	Start:       start,
}

func main() {
	program.Main()
}

type service struct {
	path    string
	current atomic.Pointer[proxy.Config]
	options atomic.Pointer[reverse.ClientOptions]
	// advanced is the "advanced" setting of the active configuration. Reload
	// holds mu while it uses it.
	advanced advanced.Config
	handler  proxy.Handler
	log      *logging.Logger
	mu       sync.Mutex
}

func start(path string) (cli.Service, error) {
	return newService(path)
}

func (s *service) Logger() *logging.Logger { return s.log }

func newService(path string) (*service, error) {
	cfg, err := loadConfig(path)
	if err != nil {
		return nil, err
	}
	s := &service{path: path}
	if s.log, err = logging.Open(cfg.log, os.Stderr); err != nil {
		return nil, configfile.Wrap(path, err)
	}
	s.current.Store(cfg.proxy)
	s.handler = proxy.NewProxyHandler(&s.current, s.log)
	cfg.options.Handler = s.handler
	cfg.options.Log = s.log
	cfg.options.Change = reverse.NewChange()
	s.options.Store(&cfg.options)
	s.advanced = cfg.advanced
	s.log.Infof("connecting to %s", cfg.describe())
	cfg.log.LogWarnings(s.log)
	cfg.logWarnings(s.log)
	return s, nil
}

func (s *service) Reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, err := loadConfig(s.path)
	if err != nil {
		return err
	}
	if err := advanced.CheckReload(s.advanced, cfg.advanced); err != nil {
		return configfile.Wrap(s.path, err)
	}
	// The log reload is the last step that can fail, and it changes nothing when it does.
	if err := s.log.Reload(cfg.log); err != nil {
		return configfile.Wrap(s.path, err)
	}
	cfg.options.Handler = s.handler
	cfg.options.Log = s.log
	old := s.options.Load()
	changed, later := changedSettings(old, &cfg.options)
	if len(changed) == 0 {
		cfg.options.Change = old.Change
	} else {
		cfg.options.Change = reverse.NewChange()
	}
	s.current.Store(cfg.proxy)
	// The new options must be in place before the old connection ends, so
	// that the client reconnects with them.
	s.options.Store(&cfg.options)
	cfg.log.LogWarnings(s.log)
	cfg.logWarnings(s.log)
	advanced.WarnReload(s.log, s.advanced, cfg.advanced)
	s.advanced = cfg.advanced
	if len(changed) > 0 {
		old.Change.Trigger(strings.Join(changed, ", "))
		return nil
	}
	for _, field := range later {
		s.log.Warnf("%s changed; the new value applies from the next connection", field)
	}
	return nil
}

// changedSettings compares the connection settings of two sets of options. It
// returns the settings that need a new connection to apply, which the agent
// reconnects for, and the settings that only apply to the next connection,
// which the agent does not reconnect for.
func changedSettings(old, cfg *reverse.ClientOptions) (reconnect, later []string) {
	if old.Address != cfg.Address {
		reconnect = append(reconnect, "agent.address")
	}
	if old.Username != cfg.Username || old.Password != cfg.Password {
		reconnect = append(reconnect, "agent.auth")
	}
	if !sameProxy(old.ProxyURL, cfg.ProxyURL) {
		reconnect = append(reconnect, "agent.connect_proxy")
	}
	if !old.Roots.Equal(cfg.Roots) {
		reconnect = append(reconnect, "agent.ca")
	}
	for _, d := range []struct {
		field    string
		old, new time.Duration
	}{
		{"agent.connect_timeout", old.ConnectTimeout, cfg.ConnectTimeout},
		{"agent.retry_delay", old.RetryDelay, cfg.RetryDelay},
	} {
		if d.old != d.new {
			later = append(later, d.field)
		}
	}
	later = append(later, advanced.AgentLinkChanges(old.AgentLink, cfg.AgentLink, true)...)
	return reconnect, later
}

func sameProxy(a, b *url.URL) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.String() == b.String()
}

func (s *service) Serve(ctx context.Context) error {
	err := reverse.Run(ctx, func() reverse.ClientOptions { return *s.options.Load() })
	if errors.Is(err, context.Canceled) && ctx.Err() != nil {
		return nil
	}
	return err
}
