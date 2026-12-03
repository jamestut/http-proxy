package authlimit

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"http-proxy/internal/logging"
)

const address = "203.0.113.9:51234"

// testLimiter returns a limiter whose time moves only with advance.
func testLimiter(log *logging.Logger) (l *Limiter, advance func(time.Duration)) {
	l = New(log, "client", true)
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	l.now = func() time.Time { return now }
	return l, func(d time.Duration) { now = now.Add(d) }
}

func fail(t *testing.T, l *Limiter, client string, n int) {
	t.Helper()
	for i := range n {
		if _, blocked := l.Attempt(client, true); blocked {
			t.Fatalf("failure %d of %s was refused", i+1, client)
		}
	}
}

func TestBurstAndRefill(t *testing.T) {
	l, advance := testLimiter(nil)
	fail(t, l, address, 10)
	// Right and wrong credentials are refused alike, and cost nothing.
	for _, failed := range []bool{true, false, true, false} {
		if wait, blocked := l.Attempt(address, failed); !blocked || wait != 6*time.Second {
			t.Fatalf("failed=%v: wait %v, blocked %v", failed, wait, blocked)
		}
	}
	advance(5 * time.Second)
	if wait, blocked := l.Attempt(address, false); !blocked || wait != time.Second {
		t.Fatalf("wait %v, blocked %v", wait, blocked)
	}
	advance(time.Second)
	for range 3 {
		if _, blocked := l.Attempt(address, false); blocked {
			t.Fatal("a successful login after the wait was refused")
		}
	}
	fail(t, l, address, 1)
	if _, blocked := l.Attempt(address, false); !blocked {
		t.Fatal("one regained failure allowed two")
	}
	advance(time.Hour)
	fail(t, l, address, 10)
}

func TestAddresses(t *testing.T) {
	l, _ := testLimiter(nil)
	fail(t, l, address, 10)
	if _, blocked := l.Attempt("203.0.113.9:1", false); !blocked {
		t.Error("another port of the address is not refused")
	}
	if _, blocked := l.Attempt("203.0.113.10:1", false); blocked {
		t.Error("another IPv4 address is refused")
	}
	fail(t, l, "[2001:db8:1:2::1]:1", 10)
	if _, blocked := l.Attempt("[2001:db8:1:2:ffff::9]:1", false); !blocked {
		t.Error("an address of the same /64 is not refused")
	}
	if _, blocked := l.Attempt("[2001:db8:1:3::1]:1", false); blocked {
		t.Error("an address of another /64 is refused")
	}
}

func TestDisable(t *testing.T) {
	l, _ := testLimiter(nil)
	fail(t, l, address, 10)
	l.SetEnabled(false)
	for range 30 {
		if _, blocked := l.Attempt(address, true); blocked {
			t.Fatal("a disabled limiter refused a login")
		}
	}
	l.SetEnabled(true)
	fail(t, l, address, 10)
	var none *Limiter
	none.SetEnabled(true)
	if _, blocked := none.Attempt(address, true); blocked {
		t.Error("a nil limiter refused a login")
	}
}

func TestFullTable(t *testing.T) {
	file := filepath.Join(t.TempDir(), "main.log")
	log, err := logging.Open(logging.Config{Level: slog.LevelInfo, File: file}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	l, advance := testLimiter(log)
	for i := range maxAddresses {
		fail(t, l, fmt.Sprintf("10.%d.%d.1:1", i/256, i%256), 1)
	}
	fail(t, l, address, 30)
	if n := len(l.full); n != maxAddresses {
		t.Fatalf("%d addresses are remembered", n)
	}
	data, _ := os.ReadFile(file)
	if want := "[warn] failed client logins: 10000 addresses are being counted, so failures from further addresses are not limited"; !strings.Contains(string(data), want) {
		t.Errorf("log = %q, want %q", data, want)
	}
	// Addresses that got their failures back make room.
	advance(time.Minute)
	fail(t, l, address, 10)
	if _, blocked := l.Attempt(address, false); !blocked {
		t.Error("the address is not limited after room was made")
	}
	if n := len(l.full); n != 1 {
		t.Errorf("%d addresses are remembered, want 1", n)
	}
	// A refused login is for the access log, which the caller writes.
	data, _ = os.ReadFile(file)
	if strings.Contains(string(data), Message) {
		t.Errorf("main log = %q", data)
	}
}

func TestConcurrentFailuresCannotPassTheLimit(t *testing.T) {
	l, _ := testLimiter(nil)
	var passed atomic.Int32
	var wg sync.WaitGroup
	for range 200 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, blocked := l.Attempt(address, true); !blocked {
				passed.Add(1)
			}
		}()
	}
	wg.Wait()
	if n := passed.Load(); n != burst {
		t.Errorf("%d failures passed, want %d", n, burst)
	}
}

func TestSetRetryAfter(t *testing.T) {
	for wait, want := range map[time.Duration]string{time.Millisecond: "1", time.Second: "1", 5500 * time.Millisecond: "6"} {
		h := http.Header{}
		SetRetryAfter(h, wait)
		if got := h.Get("Retry-After"); got != want {
			t.Errorf("%v: %q, want %q", wait, got, want)
		}
	}
}
