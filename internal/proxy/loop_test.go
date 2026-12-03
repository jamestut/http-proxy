package proxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// loopServer serves a proxy with cfg and counts the requests that reach it. It
// refuses the requests after the first ten, so that a loop that is not detected
// ends.
func loopServer(t *testing.T, cfg *Config) (address string, hits *atomic.Int32) {
	t.Helper()
	var current atomic.Pointer[Config]
	current.Store(cfg)
	handler := NewProxyHandler(&current, nil)
	hits = new(atomic.Int32)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) > 10 {
			w.WriteHeader(http.StatusTeapot)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	return strings.TrimPrefix(server.URL, "http://"), hits
}

// rawStatus sends head, the request line and headers, to address and returns
// the status of the response.
func rawStatus(t *testing.T, address, head string) int {
	t.Helper()
	conn, err := net.DialTimeout("tcp", address, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, head+"Connection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

func TestRequestLoopIsRefused(t *testing.T) {
	for _, form := range []struct{ name, target string }{
		{"absolute URL", "http://%s/"},
		{"path", "/"},
	} {
		t.Run(form.name, func(t *testing.T) {
			address, hits := loopServer(t, &Config{})
			target := form.target
			if strings.Contains(target, "%s") {
				target = fmt.Sprintf(target, address)
			}
			status := rawStatus(t, address, "GET "+target+" HTTP/1.1\r\nHost: "+address+"\r\n")
			if status != http.StatusLoopDetected || hits.Load() != 2 {
				t.Fatalf("status %d after %d requests, want 508 after 2", status, hits.Load())
			}
		})
	}
}

func TestRequestLoopThroughUpstreamIsRefused(t *testing.T) {
	upstream, _ := loopServer(t, &Config{})
	cfg, err := ParseConfig([]byte(`{"upstreams":{"next":{"host":"http://`+upstream+`"}},"defaults":{"ip":"next"}}`), "/config.json", Standalone)
	if err != nil {
		t.Fatal(err)
	}
	address, hits := loopServer(t, cfg)
	status := rawStatus(t, address, "GET http://"+address+"/ HTTP/1.1\r\nHost: "+address+"\r\n")
	if status != http.StatusLoopDetected || hits.Load() != 2 {
		t.Fatalf("status %d after %d requests, want 508 after 2", status, hits.Load())
	}
}

// viaOrigin is a destination that keeps the Via headers of the last request.
type viaOrigin struct {
	address string
	mu      sync.Mutex
	via     []string
}

func newViaOrigin(t *testing.T) *viaOrigin {
	t.Helper()
	o := &viaOrigin{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		o.mu.Lock()
		defer o.mu.Unlock()
		o.via = r.Header.Values("Via")
	}))
	t.Cleanup(server.Close)
	o.address = strings.TrimPrefix(server.URL, "http://")
	return o
}

// get sends a request for the origin with the headers through the proxy at
// address, and returns the status and the Via headers that the origin got.
func (o *viaOrigin) get(t *testing.T, address, headers string) (int, []string) {
	t.Helper()
	o.mu.Lock()
	o.via = nil
	o.mu.Unlock()
	status := rawStatus(t, address, "GET http://"+o.address+"/ HTTP/1.1\r\nHost: "+o.address+"\r\n"+headers)
	o.mu.Lock()
	defer o.mu.Unlock()
	return status, o.via
}

func TestForwardedRequestHasVia(t *testing.T) {
	origin := newViaOrigin(t)
	address, _ := loopServer(t, &Config{})
	for _, tc := range []struct {
		name, headers string
		kept          []string
	}{
		{"none", "", nil},
		{"of the client", "Via: 1.0 first, 1.1 second (comment)\r\nVia: 1.1 third\r\n", []string{"1.0 first, 1.1 second (comment)", "1.1 third"}},
		{"removed by the client", "Via: 1.1 first\r\nConnection: Via\r\n", nil},
	} {
		status, via := origin.get(t, address, tc.headers)
		if status != http.StatusOK || len(via) != len(tc.kept)+1 || !slices.Equal(via[:len(tc.kept)], tc.kept) {
			t.Fatalf("%s: status %d, Via %q", tc.name, status, via)
		}
		if protocol, token, _ := strings.Cut(via[len(via)-1], " "); protocol != "1.1" || len(token) < 20 {
			t.Fatalf("%s: own Via entry %q", tc.name, via[len(via)-1])
		}
	}
}

func TestLoopDetectionDisabled(t *testing.T) {
	origin := newViaOrigin(t)
	address, _ := loopServer(t, &Config{})
	_, via := origin.get(t, address, "")
	if len(via) != 1 {
		t.Fatalf("Via = %q", via)
	}
	own := via[0]
	disabled, _ := loopServer(t, &Config{DisableLoopDetection: true})
	if status, via := origin.get(t, disabled, ""); status != http.StatusOK || len(via) != 0 {
		t.Fatalf("status %d, Via %q, want none", status, via)
	}
	if status, via := origin.get(t, disabled, "Via: "+own+"\r\n"); status != http.StatusOK || !slices.Equal(via, []string{own}) {
		t.Fatalf("status %d, Via %q, want only the client's", status, via)
	}
}

func TestViaTokenRotation(t *testing.T) {
	origin := newViaOrigin(t)
	var current atomic.Pointer[Config]
	current.Store(&Config{})
	handler := NewProxyHandler(&current, nil).(*proxyHandler)
	start := time.Now()
	var offset atomic.Int64
	handler.now = func() time.Time { return start.Add(time.Duration(offset.Load())) }
	server := httptest.NewServer(handler)
	defer server.Close()
	address := strings.TrimPrefix(server.URL, "http://")
	// at sends a request at the time after, and returns the entry that the
	// proxy added to it.
	at := func(after time.Duration) string {
		t.Helper()
		offset.Store(int64(after))
		status, via := origin.get(t, address, "")
		if status != http.StatusOK || len(via) != 1 {
			t.Fatalf("at %s: status %d, Via %q", after, status, via)
		}
		return via[0]
	}
	// comesBack reports whether a request with the entry is refused at the
	// time after.
	comesBack := func(after time.Duration, entry string) bool {
		t.Helper()
		offset.Store(int64(after))
		status, _ := origin.get(t, address, "Via: "+entry+"\r\n")
		if status != http.StatusOK && status != http.StatusLoopDetected {
			t.Fatalf("at %s: status %d", after, status)
		}
		return status == http.StatusLoopDetected
	}

	first := at(0)
	if again := at(viaPeriod - time.Second); again != first {
		t.Fatalf("the token changed within its period: %q, %q", first, again)
	}
	second := at(viaPeriod)
	if second == first {
		t.Fatal("the token did not change after its period")
	}
	if !comesBack(2*viaPeriod-time.Second, first) || !comesBack(2*viaPeriod-time.Second, second) {
		t.Fatal("the current or the previous token was not recognized")
	}
	if comesBack(2*viaPeriod, first) {
		t.Fatal("a token older than the previous one was recognized")
	}
	if !comesBack(2*viaPeriod, second) {
		t.Fatal("the previous token was not recognized")
	}
	// After a long idle time, both tokens are gone.
	third := at(2 * viaPeriod)
	if comesBack(10*viaPeriod, second) || comesBack(10*viaPeriod, third) {
		t.Fatal("a token was recognized after a long idle time")
	}
}

func TestLoopDetectionConfig(t *testing.T) {
	const auth = `"auth":{"type":"basic","credentials":[{"username":"a","password":"b"}]}`
	const warning = "proxy.loop_detection is disabled"
	for _, mode := range []Mode{Standalone, Reverse} {
		for _, tc := range []struct {
			body           string
			disabled, warn bool
		}{
			{`{}`, false, false},
			{`{"loop_detection":true}`, false, false},
			{`{"loop_detection":false}`, true, true},
			{`{"loop_detection":false,` + auth + `}`, true, false},
		} {
			cfg, err := ParseConfig([]byte(tc.body), "/config.json", mode)
			if err != nil {
				t.Fatalf("mode %v %s: %v", mode, tc.body, err)
			}
			warned := slices.ContainsFunc(cfg.Warnings(), func(w string) bool { return strings.HasPrefix(w, warning) })
			if cfg.DisableLoopDetection != tc.disabled || warned != tc.warn {
				t.Errorf("mode %v %s: disabled %v, warnings %q", mode, tc.body, cfg.DisableLoopDetection, cfg.Warnings())
			}
		}
	}
}
