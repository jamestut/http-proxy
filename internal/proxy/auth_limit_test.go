package proxy

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"http-proxy/internal/authlimit"
)

func TestFailedLoginsAreLimited(t *testing.T) {
	log, out := accessLogger(t, true)
	var current atomic.Pointer[Config]
	current.Store(&Config{Auth: &AuthConfig{Credentials: []Credential{{Username: "alice", Password: "secret"}}}})
	h := NewProxyHandler(&current, log)
	h.SetAuthLimiter(authlimit.New(log, "client", true))

	// The destination is invalid, so that a login that passes is answered with
	// 400 without connecting anywhere.
	status := func(header string) (int, http.Header) {
		r := httptest.NewRequest(http.MethodGet, "http://a..example/", nil)
		if header != "" {
			r.Header.Set("Proxy-Authorization", header)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code, w.Header()
	}
	basic := func(password string) string {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:"+password))
	}
	// Requests without credentials are not logins.
	for _, header := range []string{"", "Bearer token"} {
		for range 20 {
			if got, _ := status(header); got != http.StatusProxyAuthRequired {
				t.Fatalf("%q: status %d", header, got)
			}
		}
	}
	for i := range 10 {
		header := basic("wrong")
		if i%2 == 0 {
			header = "Basic !"
		}
		if got, _ := status(header); got != http.StatusProxyAuthRequired {
			t.Fatalf("failure %d: status %d", i+1, got)
		}
		// A login that passes does not count.
		if got, _ := status(basic("secret")); i < 9 && got != http.StatusBadRequest {
			t.Fatalf("login after failure %d: status %d", i+1, got)
		}
	}
	for _, header := range []string{basic("secret"), basic("wrong"), "Basic !"} {
		got, reply := status(header)
		if got != http.StatusTooManyRequests {
			t.Fatalf("%q: status %d, want 429", header, got)
		}
		if reply.Get("Retry-After") == "" || reply.Get("Connection") != "close" {
			t.Errorf("headers = %v", reply)
		}
	}
	if got, _ := status(""); got != http.StatusProxyAuthRequired {
		t.Errorf("without credentials: status %d", got)
	}
	if want := `429 sent=23 received=0 duration=0s route=(undef) error="too many failed logins"`; !strings.Contains(out.String(), want) {
		t.Errorf("log lacks %q:\n%s", want, out.String())
	}
	// A proxy without authentication has no logins to limit.
	current.Store(&Config{})
	if got, _ := status(basic("wrong")); got != http.StatusBadRequest {
		t.Errorf("without proxy.auth: status %d", got)
	}
}
