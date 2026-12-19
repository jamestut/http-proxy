package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"http-proxy/internal/listen/listentest"
)

type logTestEnv struct {
	t       *testing.T
	dir     string
	path    string
	mainLog string
	cert    string
	key     string
	clients string
	agents  string
	// shared leaves agent_listener out of the configuration, so that agents use
	// the addresses of the clients.
	shared bool
	// clientAddrs and agentAddrs are the listen addresses that write puts in
	// the configuration. They default to clients and agents.
	clientAddrs []string
	agentAddrs  []string
	// proxy is the "proxy" object that write puts in the configuration.
	proxy map[string]any
	// advanced is the "advanced" object that write puts in the configuration,
	// if it is not nil.
	advanced map[string]any
}

func newLogTestEnv(t *testing.T) *logTestEnv {
	t.Helper()
	dir := t.TempDir()
	runtimeDir, err := os.MkdirTemp("/tmp", "rp-log-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(runtimeDir) })
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)
	cert, key, _ := testCertificate(t, dir)
	return &logTestEnv{t: t, dir: dir, path: filepath.Join(dir, "config.json"), mainLog: filepath.Join(dir, "main.log"), cert: cert, key: key, clients: freeAddress(t), agents: freeAddress(t)}
}

// write writes a configuration with the given agent_listener settings and log
// object.
func (e *logTestEnv) write(agentListener map[string]any, log map[string]any) {
	e.t.Helper()
	agentAddrs, clientAddrs := e.agentAddrs, e.clientAddrs
	if agentAddrs == nil {
		agentAddrs = []string{e.agents}
	}
	if clientAddrs == nil {
		clientAddrs = []string{e.clients}
	}
	listener := map[string]any{"listen": listenObject(e.t, agentAddrs...)}
	if e.cert != "" || e.key != "" {
		listener["tls"] = []any{map[string]any{"cert": e.cert, "key": e.key}}
	}
	// The keys of advanced.agent_link go in that group, so that the tests
	// can pass them with the settings of the agent listener.
	link := map[string]any{}
	for k, v := range agentListener {
		switch k {
		case "ping_idle", "ping_timeout", "max_tunnels", "tunnel_buffer", "shutdown_timeout":
			link[k] = v
		default:
			listener[k] = v
		}
	}
	value := map[string]any{"listen": listenObject(e.t, clientAddrs...), "agent_listener": listener, "log": log, "proxy": map[string]any{}}
	if e.shared {
		delete(value, "agent_listener")
	}
	if e.proxy != nil {
		value["proxy"] = e.proxy
	}
	if e.advanced != nil || len(link) > 0 {
		adv := map[string]any{}
		for k, v := range e.advanced {
			adv[k] = v
		}
		if len(link) > 0 {
			adv["agent_link"] = link
		}
		value["advanced"] = adv
	}
	data, err := json.Marshal(value)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(e.path, data, 0600); err != nil {
		e.t.Fatal(err)
	}
}

func (e *logTestEnv) start() *service {
	e.t.Helper()
	s, err := newService(e.path)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() {
		for _, g := range s.listeners() {
			g.Close()
		}
		s.reverse.Close()
		s.log.Close()
	})
	return s
}

func (e *logTestEnv) logWithAccess() map[string]any {
	return map[string]any{"file": e.mainLog, "access": map[string]any{"enabled": true, "file": filepath.Join(e.dir, "access.log")}}
}

func (e *logTestEnv) log() string {
	e.t.Helper()
	data, err := os.ReadFile(e.mainLog)
	if err != nil {
		e.t.Fatal(err)
	}
	return string(data)
}

func TestLogConfigParsing(t *testing.T) {
	e := newLogTestEnv(t)
	e.write(nil, map[string]any{"level": "debug", "file": "main.log", "access": map[string]any{"enabled": true, "file": "access.log"}})
	cfg, err := loadConfig(e.path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.log.Level.String() != "DEBUG" || cfg.log.File != e.mainLog || !cfg.log.Access.Enabled || cfg.log.Access.File != filepath.Join(e.dir, "access.log") {
		t.Errorf("log config = %+v", cfg.log)
	}
	e.write(nil, map[string]any{"file": ""})
	if _, err := loadConfig(e.path); err == nil || err.Error() != "config "+e.path+": log.file: must not be empty" {
		t.Errorf("error = %v", err)
	}
}

func TestReloadLogSettingsAndLogFileRejection(t *testing.T) {
	e := newLogTestEnv(t)
	e.write(nil, map[string]any{"level": "warn", "file": e.mainLog})
	s := e.start()
	e.write(map[string]any{"ping_idle": 10}, map[string]any{"level": "info", "file": e.mainLog, "access": map[string]any{"enabled": true}})
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	if !s.log.AccessEnabled() {
		t.Error("access log not enabled by reload")
	}
	s.log.Infof("visible at info")
	if !strings.Contains(e.log(), "[info] visible at info\n") {
		t.Errorf("level did not change:\n%s", e.log())
	}

	before := s.current.Load()
	e.write(map[string]any{"ping_idle": 20}, map[string]any{"file": filepath.Join(e.dir, "other.log")})
	if err := s.Reload(); err == nil || err.Error() != "config "+e.path+": log.file: changing the log file requires a restart" {
		t.Fatalf("error = %v", err)
	}
	if s.current.Load() != before || strings.Count(e.log(), "advanced.agent_link.ping_idle changed") != 1 {
		t.Errorf("rejected reload applied changes:\n%s", e.log())
	}
}

func TestReloadWarnsAboutAgentListenerSettings(t *testing.T) {
	e := newLogTestEnv(t)
	logCfg := e.logWithAccess()
	e.write(nil, logCfg)
	s := e.start()

	// A reload that changes nothing is silent.
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(e.log(), "[warn]") {
		t.Fatalf("unchanged reload warned:\n%s", e.log())
	}

	e.write(map[string]any{"ping_idle": 10}, logCfg)
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	e.write(map[string]any{"ping_idle": 10, "ping_timeout": 5}, logCfg)
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	log := e.log()
	for _, want := range []string{
		" [warn] advanced.agent_link.ping_idle changed; the new value applies to agents that connect afterwards\n",
		" [warn] advanced.agent_link.ping_timeout changed; the new value applies to agents that connect afterwards\n",
	} {
		if strings.Count(log, want) != 1 {
			t.Errorf("log lacks exactly one %q:\n%s", want, log)
		}
	}

	// A new agent certificate warns, and the settings that apply immediately
	// do not.
	otherDir := filepath.Join(e.dir, "other")
	if err := os.Mkdir(otherDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cert, key, _ := testCertificate(t, otherDir)
	e.write(map[string]any{"ping_idle": 10, "ping_timeout": 5, "shutdown_timeout": 2, "tls": []any{map[string]any{"cert": cert, "key": key}}}, logCfg)
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(e.log(), "[warn]"); n != 3 {
		t.Errorf("%d warnings, want 3:\n%s", n, e.log())
	}
}

// TestReloadWarnsAboutNewCertificates checks that a reload that changes what
// a listener serves, by new files or by renewing the files in place, warns once
// for that listener, and that a reload that serves the same certificate is
// silent.
func TestReloadWarnsAboutNewCertificates(t *testing.T) {
	e := newLogTestEnv(t)
	logCfg := e.logWithAccess()
	clientDir := filepath.Join(e.dir, "clients")
	if err := os.Mkdir(clientDir, 0o700); err != nil {
		t.Fatal(err)
	}
	clientCert, clientKey, _ := testCertificate(t, clientDir)
	e.proxy = map[string]any{"tls": []any{map[string]any{"cert": clientCert, "key": clientKey}}}
	e.write(nil, logCfg)
	s := e.start()
	const (
		clientWarning = " [warn] proxy.tls changed; the new certificates apply to clients that connect afterwards, and connections already open keep the one they have\n"
		agentWarning  = " [warn] agent_listener.tls changed; the new certificates apply to agents that connect afterwards, and connections already open keep the one they have\n"
	)
	reload := func() {
		t.Helper()
		if err := s.Reload(); err != nil {
			t.Fatal(err)
		}
	}
	count := func(want string) int { return strings.Count(e.log(), want) }

	reload()
	if strings.Contains(e.log(), "[warn]") {
		t.Fatalf("a reload with the same certificates warned:\n%s", e.log())
	}

	// New files for the agent listener only.
	agentDir := filepath.Join(e.dir, "agents")
	if err := os.Mkdir(agentDir, 0o700); err != nil {
		t.Fatal(err)
	}
	agentCert, agentKey, _ := testCertificate(t, agentDir)
	e.write(map[string]any{"tls": []any{map[string]any{"cert": agentCert, "key": agentKey}}}, logCfg)
	reload()
	if count(agentWarning) != 1 || count("[warn]") != 1 {
		t.Fatalf("new agent certificate:\n%s", e.log())
	}
	reload()
	if count("[warn]") != 1 {
		t.Fatalf("an unchanged reload warned again:\n%s", e.log())
	}

	// The client certificate renewed in place, under the same file names.
	testCertificate(t, clientDir)
	reload()
	if count(clientWarning) != 1 || count("[warn]") != 2 {
		t.Fatalf("renewed client certificate:\n%s", e.log())
	}

	// Both at once, each warned about once. The key is never logged.
	testCertificate(t, clientDir)
	testCertificate(t, agentDir)
	reload()
	if count(clientWarning) != 2 || count(agentWarning) != 2 || count("[warn]") != 4 {
		t.Fatalf("both certificates renewed:\n%s", e.log())
	}
	if strings.Contains(e.log(), "PRIVATE") {
		t.Errorf("log has key material:\n%s", e.log())
	}

	// Removing proxy.tls is still rejected, and warns about nothing.
	e.proxy = map[string]any{}
	e.write(nil, logCfg)
	if err := s.Reload(); err == nil || err.Error() != "config "+e.path+": proxy.tls: switching the client listener between HTTP and HTTPS requires a restart" {
		t.Errorf("removing proxy.tls: error = %v", err)
	}
	if count("[warn]") != 4 {
		t.Errorf("rejected reload warned:\n%s", e.log())
	}
}

func TestRejectedReloadDoesNotWarn(t *testing.T) {
	e := newLogTestEnv(t)
	logCfg := e.logWithAccess()
	e.write(nil, logCfg)
	s := e.start()
	e.write(map[string]any{"ping_idle": 10, "listen": []any{}}, logCfg)
	if err := s.Reload(); err == nil {
		t.Fatal("empty agent listen list accepted")
	}
	e.write(map[string]any{"ping_idle": "bogus"}, logCfg)
	if err := s.Reload(); err == nil {
		t.Fatal("invalid duration accepted")
	}
	if strings.Contains(e.log(), "[warn]") {
		t.Errorf("rejected reload warned:\n%s", e.log())
	}
	if s.current.Load().advanced.AgentLink.PingIdle == 10*time.Second {
		t.Error("rejected reload changed the ping setting")
	}
}

func TestAgentListenerFailureClosesClientListeners(t *testing.T) {
	e := newLogTestEnv(t)
	occupied, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	e.agents = net.JoinHostPort("0.0.0.0", strconv.Itoa(occupied.Addr().(*net.TCPAddr).Port))
	e.write(nil, map[string]any{"file": e.mainLog})
	s, err := newService(e.path)
	if err == nil {
		s.clientListener.Close()
		s.agentListener.Close()
		s.log.Close()
		t.Fatal("service started with the agent port in use")
	}
	if want := "agent_listener.listen[0]: listen tcp4 0.0.0.0:"; !strings.HasPrefix(err.Error(), want) || !strings.Contains(err.Error(), "address already in use") {
		t.Errorf("error = %v, want prefix %q", err, want)
	}
	// The client listener opened first must have been closed again.
	ln, err := net.Listen("tcp4", e.clients)
	if err != nil {
		t.Fatalf("client listener was left open: %v", err)
	}
	ln.Close()
}

// serve runs the service until the test ends, so that its listeners accept
// connections.
func (e *logTestEnv) serve(s *service) {
	e.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	e.t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				e.t.Errorf("Serve: %v", err)
			}
		case <-time.After(5 * time.Second):
			e.t.Error("Serve did not return")
		}
	})
}

func localAddr(port int) string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) }

// dialClient and dialAgent open the connections that a client and an agent
// make: plain HTTP and TLS with HTTP/2.
func dialClient(t *testing.T, address string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", address, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func dialAgent(t *testing.T, address string) net.Conn {
	t.Helper()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", address, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// connClosed reads until the peer closes the connection, or fails if that
// takes longer than a few seconds.
func connClosed(conn net.Conn) bool {
	buf := make([]byte, 512)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		if _, err := conn.Read(buf); err != nil {
			var netErr net.Error
			if !errors.As(err, &netErr) || !netErr.Timeout() {
				return true
			}
		}
	}
	return false
}

// connAlive reports whether the peer keeps the connection open for a moment.
func connAlive(conn net.Conn) bool {
	buf := make([]byte, 512)
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		conn.SetReadDeadline(deadline)
		if _, err := conn.Read(buf); err != nil {
			var netErr net.Error
			return errors.As(err, &netErr) && netErr.Timeout()
		}
	}
	return true
}

func TestReloadAddsAndRemovesAddressesInBothGroups(t *testing.T) {
	e := newLogTestEnv(t)
	ports := listentest.FreePorts(t, 4)
	c1, c2, a1, a2 := localAddr(ports[0]), localAddr(ports[1]), localAddr(ports[2]), localAddr(ports[3])
	logObject := map[string]any{"file": e.mainLog}
	e.clientAddrs, e.agentAddrs = []string{c1}, []string{a1}
	e.write(nil, logObject)
	s := e.start()
	e.serve(s)

	// Adding addresses to both groups leaves the existing connections alone.
	client1, agent1 := dialClient(t, c1), dialAgent(t, a1)
	e.clientAddrs, e.agentAddrs = []string{c1, c2}, []string{a1, a2}
	e.write(nil, logObject)
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		" [info] listening for clients on " + c2 + " (HTTP)\n",
		" [info] listening for agents on " + a2 + " (HTTPS)\n",
	} {
		if !strings.Contains(e.log(), want) {
			t.Errorf("log lacks %q:\n%s", want, e.log())
		}
	}
	client2, agent2 := dialClient(t, c2), dialAgent(t, a2)
	if !connAlive(client1) || !connAlive(agent1) {
		t.Error("a reload that only added addresses closed a connection")
	}

	// Removing the first address of each group closes its connections only.
	e.clientAddrs, e.agentAddrs = []string{c2}, []string{a2}
	e.write(nil, logObject)
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	if !connClosed(client1) {
		t.Error("client connection of the removed address stayed open")
	}
	if !connClosed(agent1) {
		t.Error("agent connection of the removed address stayed open")
	}
	if !connAlive(client2) || !connAlive(agent2) {
		t.Error("a connection on an unchanged address was closed")
	}
	for _, want := range []string{
		" [info] stopped listening for clients on " + c1 + " (HTTP) because it was removed from the config; closed 1 open connection\n",
		" [info] stopped listening for agents on " + a1 + " (HTTPS) because it was removed from the config; closed 1 open connection\n",
	} {
		if !strings.Contains(e.log(), want) {
			t.Errorf("log lacks %q:\n%s", want, e.log())
		}
	}
	for _, address := range []string{c1, a1} {
		if conn, err := net.DialTimeout("tcp", address, time.Second); err == nil {
			conn.Close()
			t.Errorf("%s still accepts connections", address)
		}
	}

	// An agent address that cannot be opened is logged with its entry, the
	// reload still applies, and a group without any address is reported.
	occupied, err := net.Listen("tcp4", a1)
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	e.clientAddrs, e.agentAddrs = []string{c2}, []string{a1}
	e.write(map[string]any{"ping_idle": 10}, logObject)
	before := s.current.Load()
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	if s.current.Load() == before {
		t.Error("reload did not replace configuration")
	}
	for _, want := range []string{
		" [error] agent_listener.listen[0]: listen tcp4 " + a1 + ": bind: address already in use\n",
		" [error] agent_listener.listen: not listening on any address\n",
	} {
		if !strings.Contains(e.log(), want) {
			t.Errorf("log lacks %q:\n%s", want, e.log())
		}
	}
	if strings.Contains(e.log(), "[error] listen") {
		t.Errorf("client group reported an error:\n%s", e.log())
	}
	occupied.Close()
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	if got := s.agentListener.Addrs(); len(got) != 1 || got[0].String() != a1 {
		t.Errorf("agent addresses after the retry = %v", got)
	}
}

func TestReloadMovesAnAddressBetweenGroups(t *testing.T) {
	e := newLogTestEnv(t)
	ports := listentest.FreePorts(t, 3)
	c1, a1, a2 := localAddr(ports[0]), localAddr(ports[1]), localAddr(ports[2])
	logObject := map[string]any{"file": e.mainLog}
	e.clientAddrs, e.agentAddrs = []string{c1}, []string{a1, a2}
	e.write(nil, logObject)
	s := e.start()
	e.serve(s)

	// The agent address moves to the clients and the client address to the
	// agents in one reload. Both are closed before either is opened.
	e.clientAddrs, e.agentAddrs = []string{a1}, []string{c1, a2}
	e.write(nil, logObject)
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(e.log(), "[error]") {
		t.Errorf("unexpected error:\n%s", e.log())
	}
	if got := s.clientListener.Addrs(); len(got) != 1 || got[0].String() != a1 {
		t.Errorf("client addresses = %v, want only %s", got, a1)
	}
	if got := s.agentListener.Addrs(); len(got) != 2 {
		t.Errorf("agent addresses = %v, want %s and %s", got, c1, a2)
	}
	conn := dialClient(t, a1)
	if !connAlive(conn) {
		t.Errorf("%s does not keep a client connection open", a1)
	}
	agent := dialAgent(t, c1)
	if !connAlive(agent) {
		t.Errorf("%s does not keep an agent connection open", c1)
	}
}

func TestListenListsMustNotOverlap(t *testing.T) {
	e := newLogTestEnv(t)
	ports := listentest.FreePorts(t, 2)
	c1, a1 := localAddr(ports[0]), localAddr(ports[1])
	logObject := map[string]any{"file": e.mainLog}
	e.clientAddrs, e.agentAddrs = []string{c1}, []string{a1}
	e.write(nil, logObject)
	s := e.start()
	e.serve(s)
	before := s.current.Load()

	// A reload with an address in both lists is rejected, and changes nothing.
	e.agentAddrs = []string{c1}
	e.write(map[string]any{"ping_idle": 10}, logObject)
	err := s.Reload()
	if want := "config " + e.path + ": agent_listener.listen[0]: " + strconv.Quote(c1) + " is already listed in listen"; err == nil || err.Error() != want {
		t.Errorf("reload error = %v, want %q", err, want)
	}
	if got := s.agentListener.Addrs(); s.current.Load() != before || len(got) != 1 || got[0].String() != a1 {
		t.Errorf("rejected reload changed something: %v", got)
	}

	// So is the same overlap at startup.
	if s2, err := newService(e.path); err == nil {
		s2.clientListener.Close()
		s2.agentListener.Close()
		s2.log.Close()
		t.Fatal("service started with overlapping listen lists")
	} else if want := "config " + e.path + ": agent_listener.listen[0]: " + strconv.Quote(c1) + " is already listed in listen"; err.Error() != want {
		t.Errorf("startup error = %v, want %q", err, want)
	}
}

func TestReloadRejectsAgentListenerModeSwitch(t *testing.T) {
	wantErr := "agent_listener.tls: switching the agent listener between HTTP and HTTPS requires a restart"

	// HTTPS -> HTTP is rejected.
	e := newLogTestEnv(t)
	logCfg := e.logWithAccess()
	e.write(nil, logCfg)
	s := e.start()
	e.write(map[string]any{"tls": nil}, logCfg)
	if err := s.Reload(); err == nil || err.Error() != "config "+e.path+": "+wantErr {
		t.Fatalf("removing agent_listener.tls: error = %v", err)
	}
	if s.current.Load().certificates == nil {
		t.Error("rejected reload cleared agent certificate")
	}
	if strings.Contains(e.log(), "[warn]") {
		t.Errorf("rejected reload warned:\n%s", e.log())
	}

	// HTTP -> HTTPS is rejected.
	e2 := newLogTestEnv(t)
	logCfg2 := e2.logWithAccess()
	cert, key := e2.cert, e2.key
	e2.cert, e2.key = "", ""
	e2.write(nil, logCfg2)
	s2 := e2.start()
	e2.write(map[string]any{"tls": []any{map[string]any{"cert": cert, "key": key}}}, logCfg2)
	if err := s2.Reload(); err == nil || err.Error() != "config "+e2.path+": "+wantErr {
		t.Fatalf("adding agent_listener.tls: error = %v", err)
	}
	if s2.current.Load().certificates != nil {
		t.Error("rejected reload set agent certificate")
	}
	if count := strings.Count(e2.log(), "[warn]"); count != 1 {
		t.Errorf("expected only startup warning, got %d:\n%s", count, e2.log())
	}
}

func TestPlainAgentListenerLogsAndReloads(t *testing.T) {
	e := newLogTestEnv(t)
	ports := listentest.FreePorts(t, 2)
	a1, a2 := localAddr(ports[0]), localAddr(ports[1])
	e.cert, e.key = "", ""
	e.agentAddrs = []string{a1}
	e.write(nil, map[string]any{"file": e.mainLog})
	s := e.start()

	const plainWarning = " [warn] agent_listener.tls is not set, so agent credentials and traffic are not encrypted\n"
	if log := e.log(); !strings.Contains(log, " [info] listening for agents on "+a1+" (HTTP)\n") || strings.Count(log, plainWarning) != 1 {
		t.Fatalf("startup log:\n%s", log)
	}

	e.agentAddrs = []string{a1, a2}
	e.write(nil, map[string]any{"file": e.mainLog})
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	if log := e.log(); !strings.Contains(log, " [info] listening for agents on "+a2+" (HTTP)\n") || strings.Count(log, plainWarning) != 2 {
		t.Fatalf("reload log:\n%s", log)
	}
}
