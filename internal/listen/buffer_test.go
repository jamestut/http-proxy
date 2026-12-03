package listen

import (
	"fmt"
	"net/http"
	"testing"

	"http-proxy/internal/advanced"
	"http-proxy/internal/listen/listentest"
)

func TestBufferSettingsAreInBytes(t *testing.T) {
	log, _ := testLogger(t)
	cfg := advanced.ListenersConfig{PendingBuffer: 96, StreamBuffer: 64, ConnectionBuffer: advanced.MaxBuffer}
	srv := NewServer(http.NotFoundHandler(), cfg, log)
	if h := srv.HTTP2; h.MaxReceiveBufferPerStream != 64<<10 || h.MaxReceiveBufferPerConnection != 2097151<<10 {
		t.Errorf("HTTP2 = %+v", h)
	}
	if got := LimitsOf(cfg).PendingBuffer; got != 96<<10 {
		t.Errorf("pending buffer = %d bytes", got)
	}
}

// TestBufferWindowsAreAnnounced checks what the server tells a client, over
// h2c and over TLS, which are set up differently. A zero window is the default
// of net/http, which is 1 MiB.
func TestBufferWindowsAreAnnounced(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		for _, tc := range []struct{ stream, connection, wantStream, wantConnection int }{
			{0, 0, 1 << 20, 1 << 20},
			{64, 68, 64 << 10, 68 << 10},
			{64, 8192, 64 << 10, 8192 << 10},
			{300, 500, 300 << 10, 500 << 10},
			{advanced.MaxBuffer, advanced.MaxBuffer, 2097151 << 10, 2097151 << 10},
		} {
			t.Run(fmt.Sprintf("tls=%t/%d/%d", useTLS, tc.stream, tc.connection), func(t *testing.T) {
				settings := authLimits()
				settings.StreamBuffer, settings.ConnectionBuffer = tc.stream, tc.connection
				_, address, _ := authServer(t, useTLS, settings)
				c := listentest.DialHTTP2(t, address, useTLS)
				if c.StreamWindow != tc.wantStream || c.ConnectionWindow != tc.wantConnection {
					t.Errorf("windows = %d and %d, want %d and %d", c.StreamWindow, c.ConnectionWindow, tc.wantStream, tc.wantConnection)
				}
			})
		}
	}
}

// TestBufferSmallestConnectionWindowsAreAnnounced checks every connection_buffer
// from the minimum up to 68 KiB. net/http starts a connection with a window of
// 65535 bytes, and holds back an increase of less than 4 KiB until it has more
// to give back, so below 68 KiB the connection starts at 65535 bytes.
func TestBufferSmallestConnectionWindowsAreAnnounced(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		for kib := advanced.MinConnectionBuffer; kib <= 68; kib++ {
			t.Run(fmt.Sprintf("tls=%t/%d", useTLS, kib), func(t *testing.T) {
				cfg, err := advanced.Parse(fmt.Appendf(nil, `{"listeners":{"stream_buffer":64,"connection_buffer":%d}}`, kib), advanced.Listeners)
				if err != nil {
					t.Fatal(err)
				}
				settings := authLimits()
				settings.StreamBuffer, settings.ConnectionBuffer = cfg.Listeners.StreamBuffer, cfg.Listeners.ConnectionBuffer
				_, address, _ := authServer(t, useTLS, settings)
				want := kib << 10
				if want-65535 < 4<<10 {
					want = 65535
				}
				if got := listentest.DialHTTP2(t, address, useTLS).ConnectionWindow; got != want {
					t.Errorf("connection window = %d bytes, want %d", got, want)
				}
			})
		}
	}
}
