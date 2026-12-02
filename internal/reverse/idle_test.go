package reverse

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"http-proxy/internal/inflight"
)

// idleRecorder is a handler that records the events it is asked to wait for.
type idleRecorder struct {
	http.Handler
	events    chan string
	deadlines chan time.Time
}

func (h *idleRecorder) WaitIdle(event string, deadline time.Time) {
	select {
	case h.events <- event:
		h.deadlines <- deadline
	default:
	}
}

func TestRunWaitsForRunningRequestsWhenTheLinkEnds(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(s *Server, cancel context.CancelFunc, trigger func())
		want func(address string) string
	}{
		{"shutdown", func(_ *Server, cancel context.CancelFunc, _ func()) { cancel() }, func(string) string { return "at shutdown" }},
		{"exit requested", func(s *Server, _ context.CancelFunc, _ func()) { s.Remove("agent") }, func(string) string { return "at shutdown" }},
		{"reconnect", func(_ *Server, _ context.CancelFunc, trigger func()) { trigger() }, func(address string) string {
			return "when the connection to " + address + " ended"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewServer(func(u, p string) (string, bool) { return u, p == "secret" }, time.Second, nil)
			defer s.Close()
			address := startH2CServer(t, s.Handler())
			handler := &idleRecorder{Handler: echoConnectHandler(t), events: make(chan string, 16), deadlines: make(chan time.Time, 16)}
			// A change is used once, so the options carry a new one after it.
			var mu sync.Mutex
			change := NewChange()
			trigger := func() {
				mu.Lock()
				old := change
				change = NewChange()
				mu.Unlock()
				old.Trigger("agent.address")
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				done <- Run(ctx, func() ClientOptions {
					mu.Lock()
					defer mu.Unlock()
					return ClientOptions{Address: address, Username: "agent", Password: "secret", RetryDelay: time.Hour, Handler: handler, Change: change}
				})
			}()
			waitConnected(t, s)
			tc.end(s, cancel, trigger)
			select {
			case event := <-handler.events:
				if want := tc.want(address); event != want {
					t.Errorf("event = %q, want %q", event, want)
				}
				// The requests get five seconds from the end of the link.
				if left := time.Until(<-handler.deadlines); left <= 0 || left > inflight.ShutdownLimit {
					t.Errorf("the requests have %v, want up to %v", left, inflight.ShutdownLimit)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("WaitIdle was not called when the link ended")
			}
			cancel()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("Run did not return")
			}
		})
	}
}
