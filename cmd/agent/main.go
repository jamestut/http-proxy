package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"sync"
	"sync/atomic"

	"http-proxy/internal/cli"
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
	handler http.Handler
	mu      sync.Mutex
}

func start(path string) (cli.Service, error) {
	return newService(path)
}

func newService(path string) (*service, error) {
	cfg, err := loadConfig(path)
	if err != nil {
		return nil, err
	}
	s := &service{path: path}
	s.current.Store(cfg.proxy)
	s.handler = proxy.NewProxyHandler(&s.current)
	cfg.options.Handler = s.handler
	s.options.Store(&cfg.options)
	log.Printf("connecting to %s", cfg.describe())
	return s, nil
}

func (s *service) Reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, err := loadConfig(s.path)
	if err != nil {
		return err
	}
	cfg.options.Handler = s.handler
	s.current.Store(cfg.proxy)
	s.options.Store(&cfg.options)
	return nil
}

func (s *service) Serve(ctx context.Context) error {
	err := reverse.Run(ctx, func() reverse.ClientOptions { return *s.options.Load() })
	if errors.Is(err, context.Canceled) && ctx.Err() != nil {
		return nil
	}
	return err
}
