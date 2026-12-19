package main

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"net/http"
	"os"
	"sync"
	"sync/atomic"

	"http-proxy/internal/advanced"
	"http-proxy/internal/authlimit"
	"http-proxy/internal/cli"
	"http-proxy/internal/configfile"
	"http-proxy/internal/inflight"
	"http-proxy/internal/listen"
	"http-proxy/internal/logging"
	"http-proxy/internal/proxy"
	"http-proxy/internal/reverse"
)

var program = cli.Program{
	Name:        "reverse-proxy",
	Description: "Reverse proxy that accepts proxy clients and forwards their traffic through connected agents.",
	RunSummary:  "Start the reverse proxy",
	Start:       start,
}

func main() {
	program.Main()
}

type service struct {
	path string
	// shared says that agents connect to clientListener. agentHTTP and
	// agentListener are then nil.
	shared         bool
	current        atomic.Pointer[config]
	proxyConfig    atomic.Pointer[proxy.Config]
	reverse        *reverse.Server
	clientHTTP     *http.Server
	clientHandler  proxy.Handler
	agentHTTP      *http.Server
	clientListener *listen.Group
	agentListener  *listen.Group
	clientLimit    *authlimit.Limiter
	agentLimit     *authlimit.Limiter
	log            *logging.Logger
	mu             sync.Mutex
}

func (s *service) Logger() *logging.Logger { return s.log }

func start(path string) (cli.Service, error) {
	return newService(path)
}

func newService(path string) (_ *service, err error) {
	cfg, err := loadConfig(path)
	if err != nil {
		return nil, err
	}
	s := &service{path: path, shared: cfg.shared}
	if s.log, err = logging.Open(cfg.log, os.Stderr); err != nil {
		return nil, configfile.Wrap(path, err)
	}
	defer func() {
		if err != nil {
			s.log.Close()
		}
	}()
	s.current.Store(cfg)
	s.proxyConfig.Store(cfg.proxy)
	s.clientListener, err = listen.Open(listenOptions(cfg, "listen", cfg.peers(), "", cfg.proxy.Certificates), cfg.listen, s.log)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			s.clientListener.Close()
		}
	}()
	if !s.shared {
		s.agentListener, err = listen.Open(listenOptions(cfg, "agent_listener.listen", "agents", "(agent)", cfg.certificates), cfg.agentListen, s.log)
		if err != nil {
			return nil, err
		}
	}
	s.reverse = reverse.NewServer(s.authenticate, cfg.advanced.AgentLink.ShutdownTimeout, s.log)
	s.reverse.SetAgentLink(cfg.advanced.AgentLink)
	s.reverse.SetConnectTimeout(cfg.advanced.Targets.ConnectTimeout)
	s.clientHandler = proxy.NewReverseProxyHandler(&s.proxyConfig, s.reverse.Dial, s.log)
	s.clientLimit = authlimit.New(s.log, "client", cfg.advanced.Listeners.LimitAuthFailures)
	s.clientHandler.SetAuthLimiter(s.clientLimit)
	s.agentLimit = authlimit.New(s.log, "agent", cfg.advanced.Listeners.LimitAuthFailures)
	s.reverse.SetAuthLimiter(s.agentLimit)
	agentHandler := s.reverse.Handler()
	var clientHandler http.Handler = s.clientHandler
	if s.shared {
		clientHandler = sharedHandler(s.clientHandler, agentHandler)
	}
	s.clientHTTP = listen.NewServer(clientHandler, cfg.advanced.Listeners, s.log)
	if len(cfg.proxy.Certificates) > 0 {
		s.clientHTTP.TLSConfig = proxy.ServerTLSConfig(func() []tls.Certificate { return s.proxyConfig.Load().Certificates })
	}
	if !s.shared {
		s.agentHTTP = listen.NewServer(agentHandler, cfg.advanced.Listeners, s.log)
		if len(cfg.certificates) > 0 {
			s.agentHTTP.TLSConfig = proxy.ServerTLSConfig(func() []tls.Certificate { return s.current.Load().certificates })
		}
	}
	for _, g := range s.listeners() {
		g.LogListening()
	}
	cfg.log.LogWarnings(s.log)
	cfg.proxy.LogWarnings(s.log)
	cfg.logWarnings(s.log)
	return s, nil
}

// listenOptions returns the options of the listeners of one listen setting,
// which serve HTTPS if there are certificates.
func listenOptions(cfg *config, field, peers, route string, certificates []tls.Certificate) listen.Options {
	scheme := "HTTP"
	if len(certificates) > 0 {
		scheme = "HTTPS"
	}
	return listen.Options{Field: field, For: peers, Scheme: scheme, Route: route, AuthTimeout: cfg.advanced.Listeners.AuthTimeout, TCP: cfg.advanced.TCP, Limits: listen.LimitsOf(cfg.advanced.Listeners)}
}

// sharedHandler serves clients and agents on the same addresses.
func sharedHandler(clients, agents http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reverse.IsAgentRequest(r) {
			agents.ServeHTTP(w, r)
			return
		}
		clients.ServeHTTP(w, r)
	})
}

// listeners returns the groups that the service has open.
func (s *service) listeners() []*listen.Group {
	if s.shared {
		return []*listen.Group{s.clientListener}
	}
	return []*listen.Group{s.clientListener, s.agentListener}
}

func (s *service) authenticate(username, password string) (string, bool) {
	for name, up := range s.current.Load().proxy.Upstreams {
		cred := up.Auth
		if cred != nil && subtle.ConstantTimeCompare([]byte(username), []byte(cred.Username))&subtle.ConstantTimeCompare([]byte(password), []byte(cred.Password)) == 1 {
			return name, true
		}
	}
	return "", false
}

func (s *service) Reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, err := loadConfig(s.path)
	if err != nil {
		return err
	}
	old := s.current.Load()
	if cfg.shared != old.shared {
		return configfile.Wrap(s.path, errors.New("agent_listener: adding or removing the agent listener requires a restart"))
	}
	if (len(cfg.proxy.Certificates) == 0) != (len(old.proxy.Certificates) == 0) {
		return configfile.Wrap(s.path, errors.New("proxy.tls: switching the client listener between HTTP and HTTPS requires a restart"))
	}
	if (len(cfg.certificates) == 0) != (len(old.certificates) == 0) {
		return configfile.Wrap(s.path, errors.New("agent_listener.tls: switching the agent listener between HTTP and HTTPS requires a restart"))
	}
	if err := advanced.CheckReload(old.advanced, cfg.advanced); err != nil {
		return configfile.Wrap(s.path, err)
	}
	// The log reload is the last step that can fail, and it changes nothing when it does.
	if err := s.log.Reload(cfg.log); err != nil {
		return configfile.Wrap(s.path, err)
	}
	s.current.Store(cfg)
	s.proxyConfig.Store(cfg.proxy)
	s.reverse.SetAgentLink(cfg.advanced.AgentLink)
	s.reverse.SetConnectTimeout(cfg.advanced.Targets.ConnectTimeout)
	s.reverse.SetShutdownTimeout(cfg.advanced.AgentLink.ShutdownTimeout)
	for name := range old.proxy.Upstreams {
		if _, ok := cfg.proxy.Upstreams[name]; !ok {
			s.reverse.Remove(name)
		}
	}
	// The new credentials are in place, so this keeps agents that logged in
	// with them and drops those that did not.
	s.reverse.Revalidate("the credentials of its upstream changed, so it must authenticate again")
	s.warnAgentListenerChanges(old, cfg)
	advanced.WarnReload(s.log, old.advanced, cfg.advanced)
	for _, g := range s.listeners() {
		g.SetAuthTimeout(cfg.advanced.Listeners.AuthTimeout)
		g.SetTCP(cfg.advanced.TCP)
		g.SetLimits(listen.LimitsOf(cfg.advanced.Listeners))
	}
	s.clientLimit.SetEnabled(cfg.advanced.Listeners.LimitAuthFailures)
	s.agentLimit.SetEnabled(cfg.advanced.Listeners.LimitAuthFailures)
	cfg.log.LogWarnings(s.log)
	cfg.proxy.LogWarnings(s.log)
	cfg.logWarnings(s.log)
	proxy.WarnCertificateChange(s.log, "proxy.tls", cfg.peers(), old.proxy.Certificates, cfg.proxy.Certificates)
	// Opening the listen addresses is the only step that can fail without
	// rejecting the reload.
	changes := []listen.Change{{Group: s.clientListener, Listen: cfg.listen}}
	if !s.shared {
		changes = append(changes, listen.Change{Group: s.agentListener, Listen: cfg.agentListen})
	}
	listen.ReloadGroups(changes...)
	return nil
}

// warnAgentListenerChanges warns about the agent link and agent listener
// settings that apply only to agents that connect after the reload, because
// agents that are already connected keep the connection they made. The limit
// on tunnels applies to new requests, and the shutdown timeout to later exits, so
// they are not among them.
func (s *service) warnAgentListenerChanges(old, cfg *config) {
	const afterwards = "the new value applies to agents that connect afterwards"
	for _, field := range advanced.AgentLinkChanges(old.advanced.AgentLink, cfg.advanced.AgentLink, false) {
		s.log.Warnf("%s changed; %s", field, afterwards)
	}
	proxy.WarnCertificateChange(s.log, "agent_listener.tls", "agents", old.certificates, cfg.certificates)
}

func (s *service) Serve(ctx context.Context) error {
	defer s.reverse.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errs := make(chan error, 2)
	go func() {
		errs <- s.clientListener.Serve(ctx, s.clientHTTP, len(s.proxyConfig.Load().Certificates) > 0)
	}()
	if !s.shared {
		go func() {
			errs <- s.agentListener.Serve(ctx, s.agentHTTP, len(s.current.Load().certificates) > 0)
		}()
	}
	var err error
	stopped := 0
	select {
	case <-ctx.Done():
	case err = <-errs:
		stopped++
	}
	// Either group stopping, or the shutdown, ends both.
	cancel()
	for ; stopped < len(s.listeners()); stopped++ {
		<-errs
	}
	// The connections are closed, so the requests that ran on them end and write
	// their lines, the access log lines of the clients' and the lines about the
	// agents' connections ending, before the log is closed. They have what is
	// left of the time that the connections had.
	deadline := listen.ShutdownDeadline(s.listeners()...)
	s.clientHandler.WaitIdle(inflight.ShutdownEvent, deadline)
	s.reverse.WaitIdle(inflight.ShutdownEvent, deadline)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
