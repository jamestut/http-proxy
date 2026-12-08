package proxy

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"http-proxy/internal/peerhttp/peertest"
)

func h2cConnTo(t *testing.T, address string) (*Config, net.Conn) {
	t.Helper()
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return &Config{}, conn
}

// The errors of an HTTP/2 connection quote what the peer sent, such as the
// debug data of a GOAWAY and a header that is not valid. None of it may be in
// what a caller logs.
func TestConnectH2ErrorsHaveNothingTheUpstreamSent(t *testing.T) {
	for _, mode := range peertest.Modes {
		t.Run(mode.String(), func(t *testing.T) {
			cfg, conn := h2cConnTo(t, peertest.Listen(t, mode))
			cc, err := upstreamTransport(cfg, true).NewClientConn(conn)
			if err != nil {
				t.Fatal(err)
			}
			defer cc.Close()
			tunnel, err := connectH2(context.Background(), cc, nil, "example.com:443", time.Now().Add(5*time.Second))
			if err == nil {
				tunnel.Close()
				t.Fatal("the CONNECT worked")
			}
			if strings.Contains(err.Error(), "secret") {
				t.Errorf("the error has what the upstream sent: %v", err)
			}
			if mode == peertest.GoAway && !strings.Contains(err.Error(), `LastStreamID=1, ErrCode=ENHANCE_YOUR_CALM, debug=""`) {
				t.Errorf("error = %v, want the GOAWAY without its debug data", err)
			}
		})
	}
}

// The same for a client's CONNECT and a plain HTTP request that go through the
// upstream, as the access log has them.
func TestAccessLogHasNothingAnH2UpstreamSent(t *testing.T) {
	for _, mode := range peertest.Modes {
		for _, method := range []string{http.MethodConnect, http.MethodGet} {
			t.Run(mode.String()+"/"+method, func(t *testing.T) {
				address := peertest.Listen(t, mode)
				upstreamURL, err := url.Parse("http://" + address)
				if err != nil {
					t.Fatal(err)
				}
				name := "up"
				cfg := &Config{Upstreams: map[string]*Upstream{name: {URL: upstreamURL, H2C: true}}, policy: policy{defaults: rawDefaults{IP: UpstreamRoute(name)}}}
				log, out := accessLogger(t, true)
				server := loggedProxy(t, cfg, log)
				request := "GET http://192.0.2.1/ HTTP/1.1\r\nHost: 192.0.2.1\r\n\r\n"
				if method == http.MethodConnect {
					request = "CONNECT 192.0.2.1:443 HTTP/1.1\r\nHost: x\r\n\r\n"
				}
				resp := rawExchange(t, server, request)
				io.Copy(io.Discard, resp.Body)
				if resp.StatusCode != http.StatusBadGateway {
					t.Errorf("status = %d, want 502", resp.StatusCode)
				}
				out.waitFor(t, ` 502 sent=\d+ received=0 duration=\S+ route=up error=".+"$`)
				if strings.Contains(out.String(), "secret") {
					t.Errorf("the log has what the upstream sent:\n%s", out)
				}
			})
		}
	}
}
