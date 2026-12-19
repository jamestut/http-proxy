package main

import (
	"fmt"
	"math"
	"strings"
	"testing"

	"http-proxy/internal/listen/listentest"
)

// newBufferEnv prepares a reverse proxy whose client and agent listeners both
// serve TLS if useTLS is true, and neither otherwise.
func newBufferEnv(t *testing.T, useTLS bool) *logTestEnv {
	t.Helper()
	e := newLogTestEnv(t)
	if useTLS {
		e.proxy = map[string]any{"tls": []any{map[string]any{"cert": e.cert, "key": e.key}}}
	} else {
		e.cert, e.key = "", ""
	}
	return e
}

func writeBuffers(e *logTestEnv, listeners map[string]any) {
	e.t.Helper()
	e.advanced = map[string]any{"listeners": listeners}
	e.write(nil, map[string]any{"file": e.mainLog})
}

func buffers(pending, stream, connection int) map[string]any {
	return map[string]any{"pending_buffer": pending, "stream_buffer": stream, "connection_buffer": connection}
}

func wantWindows(t *testing.T, name, address string, useTLS bool, stream, connection int) {
	t.Helper()
	c := listentest.DialHTTP2(t, address, useTLS)
	if c.StreamWindow != stream || c.ConnectionWindow != connection {
		t.Errorf("%s listener: windows = %d and %d bytes, want %d and %d", name, c.StreamWindow, c.ConnectionWindow, stream, connection)
	}
}

func TestBufferConfig(t *testing.T) {
	e := newBufferEnv(t, false)
	writeBuffers(e, map[string]any{})
	cfg, err := loadConfig(e.path)
	if err != nil {
		t.Fatal(err)
	}
	if l := cfg.advanced.Listeners; l.PendingBuffer != 128 || l.StreamBuffer != 1024 || l.ConnectionBuffer != 1024 {
		t.Errorf("defaults = %+v", l)
	}
	writeBuffers(e, buffers(96, 64, 2097151))
	if cfg, err = loadConfig(e.path); err != nil {
		t.Fatal(err)
	}
	if l := cfg.advanced.Listeners; l.PendingBuffer != 96 || l.StreamBuffer != 64 || l.ConnectionBuffer != 2097151 {
		t.Errorf("config = %+v", l)
	}
	for _, tc := range []struct {
		listeners map[string]any
		want      string
	}{
		{map[string]any{"pending_buffer": 0}, "advanced.listeners.pending_buffer: must be a number greater than 0, not 0"},
		{map[string]any{"pending_buffer": 95}, "advanced.listeners.pending_buffer: must be at least 96 KiB, not 95"},
		{map[string]any{"pending_buffer": 2097152}, "advanced.listeners.pending_buffer: must not be more than 2097151 KiB, not 2097152"},
		{map[string]any{"stream_buffer": 63}, "advanced.listeners.stream_buffer: must be at least 64 KiB, not 63"},
		{map[string]any{"connection_buffer": -64}, "advanced.listeners.connection_buffer: must be a number greater than 0, not -64"},
		{map[string]any{"stream_buffer": 2048}, "advanced.listeners.stream_buffer: must not be more than connection_buffer, but is 2048 KiB and 1024 KiB"},
		{map[string]any{"connection_buffer": 512}, "advanced.listeners.stream_buffer: must not be more than connection_buffer, but is 1024 KiB and 512 KiB"},
	} {
		writeBuffers(e, tc.listeners)
		if _, err := loadConfig(e.path); err == nil || err.Error() != "config "+e.path+": "+tc.want {
			t.Errorf("%v: error = %v, want %q", tc.listeners, err, tc.want)
		}
	}
}

// TestBufferWindows checks the windows that both listeners announce. The keys
// set those of the client listener. Those of the agent listener are always the
// largest that HTTP/2 allows.
func TestBufferWindows(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		for _, tc := range []struct {
			listeners          map[string]any
			stream, connection int
		}{
			{map[string]any{}, 1024, 1024},
			{buffers(96, 64, 68), 64, 68},
			{buffers(128, 300, 500), 300, 500},
			{buffers(8192, 8192, 8192), 8192, 8192},
			{buffers(2097151, 2097151, 2097151), 2097151, 2097151},
		} {
			t.Run(fmt.Sprintf("tls=%t/%d/%d", useTLS, tc.stream, tc.connection), func(t *testing.T) {
				e := newBufferEnv(t, useTLS)
				writeBuffers(e, tc.listeners)
				s := e.start()
				e.serve(s)
				wantWindows(t, "client", e.clients, useTLS, tc.stream<<10, tc.connection<<10)
				wantWindows(t, "agent", e.agents, useTLS, math.MaxInt32, math.MaxInt32)
			})
		}
	}
}

func TestBufferReloadRejectsWindowChanges(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		t.Run(fmt.Sprintf("tls=%t", useTLS), func(t *testing.T) {
			e := newBufferEnv(t, useTLS)
			writeBuffers(e, buffers(96, 100, 200))
			s := e.start()
			e.serve(s)
			current, proxyConfig := s.current.Load(), s.proxyConfig.Load()

			const stream = "advanced.listeners.stream_buffer: changing the stream buffer requires a restart"
			const connection = "advanced.listeners.connection_buffer: changing the connection buffer requires a restart"
			for _, tc := range []struct {
				listeners map[string]any
				want      string
			}{
				{buffers(96, 101, 200), stream},
				{buffers(96, 100, 201), connection},
				{buffers(200, 150, 200), stream},
				{buffers(200, 100, 300), connection},
				{map[string]any{"pending_buffer": 200}, stream},
				{buffers(200, 300, 200), "advanced.listeners.stream_buffer: must not be more than connection_buffer, but is 300 KiB and 200 KiB"},
				{buffers(95, 100, 200), "advanced.listeners.pending_buffer: must be at least 96 KiB, not 95"},
			} {
				writeBuffers(e, tc.listeners)
				if err := s.Reload(); err == nil || err.Error() != "config "+e.path+": "+tc.want {
					t.Errorf("%v: reload error = %v, want %q", tc.listeners, err, tc.want)
				}
				if s.current.Load() != current || s.proxyConfig.Load() != proxyConfig {
					t.Fatalf("%v: a rejected reload changed the configuration", tc.listeners)
				}
			}
			if log := e.log(); strings.Contains(log, "advanced.listeners.") {
				t.Errorf("a rejected reload warned:\n%s", log)
			}
			wantWindows(t, "client", e.clients, useTLS, 100<<10, 200<<10)
			wantWindows(t, "agent", e.agents, useTLS, math.MaxInt32, math.MaxInt32)
			if !useTLS {
				c := listentest.DialHTTP2(t, e.clients, false)
				if got, want := c.PingsAnswered(t, 10000), listentest.PingsWithin(96<<10); got != want {
					t.Errorf("%d PINGs answered after the rejected reloads, want %d", got, want)
				}
			}
		})
	}
}

// TestBufferReloadPending checks that a new pending_buffer warns and applies to
// the client connections accepted afterwards only. The PING frames that a
// connection without a request gets answers to show how much of it is read.
func TestBufferReloadPending(t *testing.T) {
	e := newBufferEnv(t, false)
	writeBuffers(e, map[string]any{"pending_buffer": 96})
	s := e.start()
	e.serve(s)
	before := listentest.DialHTTP2(t, e.clients, false)

	writeBuffers(e, map[string]any{"pending_buffer": 128})
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	const warning = " [warn] advanced.listeners.pending_buffer changed; the new value applies to connections accepted afterwards\n"
	if log := e.log(); strings.Count(log, warning) != 1 || strings.Count(log, "advanced.listeners.") != 1 {
		t.Errorf("log lacks exactly one warning:\n%s", log)
	}
	if got := s.current.Load().advanced.Listeners.PendingBuffer; got != 128 {
		t.Errorf("pending_buffer = %d", got)
	}
	after := listentest.DialHTTP2(t, e.clients, false)
	wantWindows(t, "agent", e.agents, false, math.MaxInt32, math.MaxInt32)

	// Leaving the key out is the same value, so it does not warn.
	writeBuffers(e, map[string]any{})
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	if log := e.log(); strings.Count(log, "advanced.listeners.") != 1 {
		t.Errorf("writing out the default warned:\n%s", log)
	}

	if got, want := before.PingsAnswered(t, 10000), listentest.PingsWithin(96<<10); got != want {
		t.Errorf("connection from before the reload: %d PINGs answered, want %d", got, want)
	}
	if got, want := after.PingsAnswered(t, 10000), listentest.PingsWithin(128<<10); got != want {
		t.Errorf("connection from after the reload: %d PINGs answered, want %d", got, want)
	}
}
