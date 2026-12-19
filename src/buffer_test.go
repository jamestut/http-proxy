package main

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"http-proxy/internal/listen/listentest"
)

type bufferEnv struct {
	t       *testing.T
	path    string
	mainLog string
	address string
	proxy   string
}

// newBufferEnv prepares configurations with the given "advanced.listeners"
// object, with a client listener that serves TLS if useTLS is true.
func newBufferEnv(t *testing.T, useTLS bool) *bufferEnv {
	t.Helper()
	dir := runtimeTestDir(t)
	e := &bufferEnv{t: t, path: filepath.Join(dir, "config.json"), mainLog: filepath.Join(dir, "main.log"), address: runtimeTestAddress(t), proxy: `{}`}
	if useTLS {
		cert, key := runtimeCert(t, dir, "buffer.test")
		e.proxy = fmt.Sprintf(`{"tls":[{"cert":%q,"key":%q}]}`, cert, key)
	}
	return e
}

func (e *bufferEnv) write(listeners string) {
	e.t.Helper()
	runtimeWrite(e.t, e.path, fmt.Sprintf(`{"listen":%s,"log":{"file":%q},"proxy":%s,"advanced":{"listeners":%s}}`, runtimeListen(e.address), e.mainLog, e.proxy, listeners))
}

func (e *bufferEnv) wantWindows(useTLS bool, stream, connection int) {
	e.t.Helper()
	c := listentest.DialHTTP2(e.t, e.address, useTLS)
	if c.StreamWindow != stream<<10 || c.ConnectionWindow != connection<<10 {
		e.t.Errorf("windows = %d and %d bytes, want %d and %d KiB", c.StreamWindow, c.ConnectionWindow, stream, connection)
	}
}

func TestBufferConfig(t *testing.T) {
	e := newBufferEnv(t, false)
	e.write(`{}`)
	cfg, err := loadConfig(e.path)
	if err != nil {
		t.Fatal(err)
	}
	if l := cfg.advanced.Listeners; l.PendingBuffer != 128 || l.StreamBuffer != 1024 || l.ConnectionBuffer != 1024 {
		t.Errorf("defaults = %+v", l)
	}
	e.write(`{"pending_buffer":96,"stream_buffer":64,"connection_buffer":2097151}`)
	if cfg, err = loadConfig(e.path); err != nil {
		t.Fatal(err)
	}
	if l := cfg.advanced.Listeners; l.PendingBuffer != 96 || l.StreamBuffer != 64 || l.ConnectionBuffer != 2097151 {
		t.Errorf("config = %+v", l)
	}
	for listeners, want := range map[string]string{
		`{"pending_buffer":0}`:          "advanced.listeners.pending_buffer: must be a number greater than 0, not 0",
		`{"pending_buffer":95}`:         "advanced.listeners.pending_buffer: must be at least 96 KiB, not 95",
		`{"stream_buffer":2097152}`:     "advanced.listeners.stream_buffer: must not be more than 2097151 KiB, not 2097152",
		`{"connection_buffer":-64}`:     "advanced.listeners.connection_buffer: must be a number greater than 0, not -64",
		`{"stream_buffer":2048}`:        "advanced.listeners.stream_buffer: must not be more than connection_buffer, but is 2048 KiB and 1024 KiB",
		`{"connection_buffer":512}`:     "advanced.listeners.stream_buffer: must not be more than connection_buffer, but is 1024 KiB and 512 KiB",
		`{"connection_buffers":512}`:    `advanced.listeners: unknown field "connection_buffers"`,
		`{"pending_buffer":"128 KiB"}`:  "advanced.listeners.pending_buffer: must be a number, not a string",
		`{"connection_buffer":2097152}`: "advanced.listeners.connection_buffer: must not be more than 2097151 KiB, not 2097152",
	} {
		e.write(listeners)
		if _, err := loadConfig(e.path); err == nil || err.Error() != "config "+e.path+": "+want {
			t.Errorf("%s: error = %v, want %q", listeners, err, want)
		}
	}
}

// TestBufferWindows checks the windows that the client listener announces.
// net/http silently replaces a window that is out of its range.
func TestBufferWindows(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		for _, tc := range []struct {
			listeners          string
			stream, connection int
		}{
			{`{}`, 1024, 1024},
			{`{"stream_buffer":64,"connection_buffer":68}`, 64, 68},
			{`{"stream_buffer":64}`, 64, 1024},
			{`{"connection_buffer":8192}`, 1024, 8192},
			{`{"stream_buffer":8192,"connection_buffer":8192}`, 8192, 8192},
			{`{"stream_buffer":300,"connection_buffer":500}`, 300, 500},
			{`{"stream_buffer":2097151,"connection_buffer":2097151}`, 2097151, 2097151},
		} {
			t.Run(fmt.Sprintf("tls=%t/%s", useTLS, tc.listeners), func(t *testing.T) {
				e := newBufferEnv(t, useTLS)
				e.write(tc.listeners)
				runtimeStart(t, e.path)
				e.wantWindows(useTLS, tc.stream, tc.connection)
			})
		}
	}
}

func TestBufferReloadRejectsWindowChanges(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		t.Run(fmt.Sprintf("tls=%t", useTLS), func(t *testing.T) {
			e := newBufferEnv(t, useTLS)
			e.write(`{"pending_buffer":96,"stream_buffer":100,"connection_buffer":200}`)
			s := runtimeStart(t, e.path)
			current, proxyConfig := s.current.Load(), s.proxyConfig.Load()

			const stream = "advanced.listeners.stream_buffer: changing the stream buffer requires a restart"
			const connection = "advanced.listeners.connection_buffer: changing the connection buffer requires a restart"
			for listeners, want := range map[string]string{
				`{"pending_buffer":96,"stream_buffer":101,"connection_buffer":200}`:  stream,
				`{"pending_buffer":96,"stream_buffer":100,"connection_buffer":201}`:  connection,
				`{"pending_buffer":200,"stream_buffer":150,"connection_buffer":200}`: stream,
				`{"pending_buffer":200,"stream_buffer":100,"connection_buffer":300}`: connection,
				`{"pending_buffer":200}`: stream,
				`{"pending_buffer":200,"stream_buffer":300,"connection_buffer":200}`: "advanced.listeners.stream_buffer: must not be more than connection_buffer, but is 300 KiB and 200 KiB",
				`{"pending_buffer":95,"stream_buffer":100,"connection_buffer":200}`:  "advanced.listeners.pending_buffer: must be at least 96 KiB, not 95",
			} {
				e.write(listeners)
				if err := s.Reload(); err == nil || err.Error() != "config "+e.path+": "+want {
					t.Errorf("%s: reload error = %v, want %q", listeners, err, want)
				}
				if s.current.Load() != current || s.proxyConfig.Load() != proxyConfig {
					t.Fatalf("%s: a rejected reload changed the configuration", listeners)
				}
			}
			if log := readLog(t, e.mainLog); strings.Contains(log, "advanced.listeners.") {
				t.Errorf("a rejected reload warned:\n%s", log)
			}
			e.wantWindows(useTLS, 100, 200)
			if !useTLS {
				c := listentest.DialHTTP2(t, e.address, false)
				if got, want := c.PingsAnswered(t, 10000), listentest.PingsWithin(96<<10); got != want {
					t.Errorf("%d PINGs answered after the rejected reloads, want %d", got, want)
				}
			}
		})
	}
}

// TestBufferReloadPending checks that a new pending_buffer warns and applies to
// the connections accepted afterwards only. The PING frames that a connection
// without a request gets answers to show how much of it is read.
func TestBufferReloadPending(t *testing.T) {
	e := newBufferEnv(t, false)
	e.write(`{"pending_buffer":96}`)
	s := runtimeStart(t, e.path)
	before := listentest.DialHTTP2(t, e.address, false)

	e.write(`{"pending_buffer":128}`)
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	const warning = " [warn] advanced.listeners.pending_buffer changed; the new value applies to connections accepted afterwards\n"
	if log := readLog(t, e.mainLog); strings.Count(log, warning) != 1 || strings.Count(log, "advanced.listeners.") != 1 {
		t.Errorf("log lacks exactly one warning:\n%s", log)
	}
	if got := s.current.Load().advanced.Listeners.PendingBuffer; got != 128 {
		t.Errorf("pending_buffer = %d", got)
	}
	after := listentest.DialHTTP2(t, e.address, false)

	// Leaving the key out is the same value, so it does not warn.
	e.write(`{}`)
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	if log := readLog(t, e.mainLog); strings.Count(log, "advanced.listeners.") != 1 {
		t.Errorf("writing out the default warned:\n%s", log)
	}

	if got, want := before.PingsAnswered(t, 10000), listentest.PingsWithin(96<<10); got != want {
		t.Errorf("connection from before the reload: %d PINGs answered, want %d", got, want)
	}
	if got, want := after.PingsAnswered(t, 10000), listentest.PingsWithin(128<<10); got != want {
		t.Errorf("connection from after the reload: %d PINGs answered, want %d", got, want)
	}
}
