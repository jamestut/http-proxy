package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"http-proxy/internal/cli"
	"http-proxy/internal/configfile"
	"http-proxy/internal/proxy"
)

type service struct {
	path        string
	current     atomic.Pointer[config]
	proxyConfig atomic.Pointer[proxy.Config]
	listener    net.Listener
	http        *http.Server
	mu          sync.Mutex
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
	s.current.Store(cfg)
	s.proxyConfig.Store(cfg.proxy)
	s.listener, err = net.Listen("tcp", cfg.listen)
	if err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}
	s.http = &http.Server{Handler: proxy.NewProxyHandler(&s.proxyConfig), ReadHeaderTimeout: 10 * time.Second}
	if cfg.proxy.Certificate != nil {
		s.http.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				return s.proxyConfig.Load().Certificate, nil
			},
		}
	}
	log.Printf("listening on %s (%s)", s.listener.Addr(), scheme(cfg.proxy))
	logWarnings(cfg.proxy)
	return s, nil
}

func scheme(cfg *proxy.Config) string {
	if cfg.Certificate != nil {
		return "HTTPS"
	}
	return "HTTP"
}

func logWarnings(cfg *proxy.Config) {
	for _, warning := range cfg.Warnings() {
		log.Printf("warning: %s", warning)
	}
}

func (s *service) Reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, err := loadConfig(s.path)
	if err != nil {
		return err
	}
	old := s.current.Load()
	if cfg.listen != old.listen {
		return configfile.Wrap(s.path, errors.New("listen: changing the listen address requires a restart"))
	}
	if (cfg.proxy.Certificate == nil) != (old.proxy.Certificate == nil) {
		return configfile.Wrap(s.path, errors.New("proxy.tls: switching the listener between HTTP and HTTPS requires a restart"))
	}
	s.current.Store(cfg)
	s.proxyConfig.Store(cfg.proxy)
	logWarnings(cfg.proxy)
	return nil
}

func (s *service) Serve(ctx context.Context) error {
	defer s.listener.Close()
	stopped := make(chan struct{})
	defer close(stopped)
	go func() {
		select {
		case <-ctx.Done():
			_ = s.http.Close()
		case <-stopped:
		}
	}()
	var err error
	if s.proxyConfig.Load().Certificate != nil {
		err = s.http.ServeTLS(s.listener, "", "")
	} else {
		err = s.http.Serve(s.listener)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
