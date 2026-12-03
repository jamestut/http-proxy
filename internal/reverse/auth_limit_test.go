package reverse

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"http-proxy/internal/authlimit"
)

func TestFailedAgentLoginsAreLimited(t *testing.T) {
	log, out := testLogger(t)
	s := NewServer(func(u, p string) (string, bool) { return u, p == "secret" }, time.Second, log)
	defer s.Close()
	s.SetAuthLimiter(authlimit.New(log, "agent", true))
	address := preauthServer(t, s, log)
	tr := &http2.Transport{AllowHTTP: true, DialTLSContext: func(ctx context.Context, network, a string, _ *tls.Config) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, a)
	}}
	defer tr.CloseIdleConnections()
	login := func(header string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, "http://"+address, nil)
		if header != "" {
			req.Header.Set("Authorization", header)
		}
		resp, err := (&http.Client{Transport: tr, Timeout: 3 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode, resp.Header.Get("Retry-After")
	}
	basic := func(password string) string {
		r := &http.Request{Header: http.Header{}}
		r.SetBasicAuth("agent", password)
		return r.Header.Get("Authorization")
	}
	for range 15 {
		if status, _ := login(""); status != http.StatusUnauthorized {
			t.Fatalf("without credentials: status %d", status)
		}
	}
	for i := range 10 {
		header := basic("wrong")
		if i%2 == 0 {
			header = "Basic !"
		}
		if status, _ := login(header); status != http.StatusUnauthorized {
			t.Fatalf("failure %d: status %d", i+1, status)
		}
	}
	for _, header := range []string{basic("secret"), basic("wrong"), "Basic !"} {
		if status, retry := login(header); status != http.StatusTooManyRequests || retry == "" {
			t.Fatalf("%q: status %d, Retry-After %q, want 429", header, status, retry)
		}
	}
	waitForLog(t, out, `429 sent=23 received=0 duration=0s route=(agent) error="too many failed logins"`, 1)
	if strings.Contains(out.String(), "[warn]") {
		t.Errorf("a refused login is only in the access log:\n%s", out.String())
	}
}
