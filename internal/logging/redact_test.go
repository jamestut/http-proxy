package logging

import (
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestRedactBeforeStack(t *testing.T) {
	const stack = "\ngoroutine 7 [running]:\nmain.f(\"kept\")\n\t/src/main.go:12 +0x1d"
	for _, tc := range []struct{ in, want string }{
		{"panic \"SECRET\" value" + stack, "panic \"...\" value" + stack},
		{"panic with\nsecond line \"SECRET\"\nthird \"SECRET\"" + stack, "panic with\nsecond line \"...\"\nthird \"...\"" + stack},
		{"no stack\nsecond line \"SECRET\"", "no stack\nsecond line \"...\""},
		// Text that is not the header of the stack does not end the value.
		{"err\ngoroutine state\nheader \"SECRET\"" + stack, "err\ngoroutine state\nheader \"...\"" + stack},
		{"err\ngoroutine without a number [running]:\n\"SECRET\"" + stack, "err\ngoroutine without a number [running]:\n\"...\"" + stack},
		// Nor does one that looks like it, before the stack that is real.
		{"err\ngoroutine 1 [running]:\nfake \"SECRET\"" + stack, "err\ngoroutine 1 [running]:\nfake \"...\"" + stack},
		{"err\ngoroutine 1 [running]:\nmain.f(\"SECRET\")\n\ngoroutine 2 [chan receive]:\nx \"SECRET\"" + stack, "err\ngoroutine 1 [running]:\nmain.f(\"...\")\n\ngoroutine 2 [chan receive]:\nx \"...\"" + stack},
		{"err \"SECRET\"\ngoroutine 7 [running]:", "err \"...\"\ngoroutine 7 [running]:"},
		{"no quotes", "no quotes"},
	} {
		if got := redactBeforeStack(tc.in); got != tc.want {
			t.Errorf("redactBeforeStack(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// Library messages quote what a peer sent. None of it reaches a log, whichever
// way the message comes: from http.Server.ErrorLog, in the access log or the
// main log, from MainErrorLog, or from the standard log package.
func TestLibraryMessagesHaveNothingTheyQuote(t *testing.T) {
	messages := []string{
		`http2: server: error reading preface from client 10.0.0.1:5000: bogus greeting "SECRETBYTES-0123456789ab"`,
		`Unsolicited response received on idle HTTP channel starting with "HTTP/1.1 200 OK\r\nX: SECRETBYTES"; err=<nil>`,
		`http: TLS handshake error from 10.0.0.1:5000: tls: client requested unsupported application protocols (["SECRETBYTES"])`,
		`http: TLS handshake error from 10.0.0.1:5000: tls: no server name "SECRETBYTES" known`,
		`http2: server connection error from 10.0.0.1:5000: invalid header field name "SECRETBYTES"`,
		`http2: received GOAWAY [FrameHeader GOAWAY len=19], starting graceful shutdown`,
		`http2: server sent GOAWAY and closed the connection; LastStreamID=1, ErrCode=NO_ERROR, debug="SECRETBYTES"`,
		`http: Accept error: accept tcp 0.0.0.0:80: weird "SECRETBYTES"; retrying in 5ms`,
	}
	writers := map[string]func(l *Logger, msg string){
		"ErrorLog":      func(l *Logger, msg string) { l.ErrorLog().Print(msg) },
		"ErrorLogFor":   func(l *Logger, msg string) { l.ErrorLogFor("(agent)").Print(msg) },
		"MainErrorLog":  func(l *Logger, msg string) { l.MainErrorLog().Print(msg) },
		"standard logs": func(l *Logger, msg string) { stdlibWrite(l, msg) },
	}
	for name, write := range writers {
		l, stderr := open(t, Config{Level: slog.LevelDebug, Access: AccessConfig{Enabled: true}})
		for _, msg := range messages {
			write(l, msg)
		}
		got := stderr.String()
		if got == "" || strings.Contains(got, "SECRETBYTES") {
			t.Errorf("%s: the log is empty or has what the library quoted:\n%s", name, got)
		}
		if !strings.Contains(got, `"...`) && !strings.Contains(got, `\"...`) {
			t.Errorf("%s: no placeholder in:\n%s", name, got)
		}
	}
}

// What is needed to classify a message is read from it as it is.
func TestRedactionKeepsWhatClassificationNeeds(t *testing.T) {
	l, stderr := open(t, Config{Level: slog.LevelDebug, Access: AccessConfig{Enabled: true}})
	l.ErrorLogFor("(agent)").Print(`http2: server: error reading preface from client 10.0.0.1:5000: bogus greeting "SECRETBYTES"`)
	l.ErrorLog().Print(`http: TLS handshake error from 10.0.0.2:6000: tls: client requested unsupported application protocols (["SECRET"])`)
	got := lines(stderr)
	if len(got) != 2 {
		t.Fatalf("lines = %q", got)
	}
	if !strings.Contains(got[0], ` 10.0.0.1:5000 - - - sent=0 received=0 duration=0s route=(agent) error="HTTP/2 preface error: bogus greeting \"...\""`) {
		t.Errorf("preface line = %q", got[0])
	}
	if !strings.Contains(got[1], ` 10.0.0.2:6000 - - - `) || !strings.Contains(got[1], `error="TLS handshake error: `) {
		t.Errorf("handshake line = %q", got[1])
	}

	// A panic is still a panic, with its value redacted and its stack as it is.
	l.ErrorLog().Print("http: panic serving 10.0.0.3:7000: invalid header field name \"SECRETBYTES\"\ngoroutine 7 [running]:\nmain.handler(0x1, \"kept\")\n\t/src/main.go:12 +0x1d")
	got = lines(stderr)[2:]
	if len(got) != 1 || !strings.Contains(got[0], "[error] http: panic serving 10.0.0.3:7000: invalid header field name \"...\"\\ngoroutine 7 [running]:\\nmain.handler(0x1, \"kept\")") {
		t.Errorf("panic lines = %q", got)
	}
	if strings.Contains(strings.Join(lines(stderr), "\n"), "SECRETBYTES") {
		t.Errorf("a panic has what a peer sent:\n%s", stderr)
	}
}

// Messages that differ only in what they quote are one event, so that a peer
// cannot make each one different to get past the aggregation.
func TestRedactedMessagesAreAggregatedAsOne(t *testing.T) {
	l, stderr, clock := aggregated(t, Config{Level: slog.LevelDebug, Access: AccessConfig{Enabled: true}})
	for _, s := range []string{"aaa", "bbb", "ccc", "ddd"} {
		l.MainErrorLog().Print(`http2: Framer: unexpected frame "` + s + `"`)
		l.ErrorLog().Print(`Unsolicited response received on idle HTTP channel starting with "` + s + `"; err=<nil>`)
	}
	if got := lines(stderr); len(got) != 2 {
		t.Fatalf("lines = %q", got)
	}
	clock.Advance(10 * time.Second)
	got := lines(stderr)[2:]
	if len(got) != 2 || !strings.HasSuffix(got[0], "(3 more events happened)") || !strings.HasSuffix(got[1], "(3 more events happened)") {
		t.Errorf("summaries = %q", got)
	}
}

// The value of a panic can have several lines, and the quoted parts of all of
// them are replaced, in the report of net/http and in that of HTTP/2.
func TestPanicValueWithTextLikeAStackHeaderIsRedacted(t *testing.T) {
	l, stderr := open(t, Config{Level: slog.LevelDebug, Access: AccessConfig{Enabled: true}})
	l.ErrorLog().Print("http: panic serving 10.0.0.1:5000: err\ngoroutine state\nheader \"SECRETBYTES\"\ngoroutine 7 [running]:\nmain.handler(0x1)\n\t/src/main.go:12 +0x1d")
	got := stderr.String()
	if strings.Contains(got, "SECRETBYTES") || !strings.Contains(got, `header "..."`) || !strings.Contains(got, "goroutine 7 [running]:") {
		t.Errorf("report:\n%s", got)
	}
}

func TestMultiLinePanicValueIsRedacted(t *testing.T) {
	for _, prefix := range []string{"http: panic serving", "http2: panic serving"} {
		l, stderr := open(t, Config{Level: slog.LevelDebug, Access: AccessConfig{Enabled: true}})
		l.ErrorLog().Print(prefix + " 10.0.0.3:7000: first line \"SECRETBYTES\"\nsecond line \"SECRETBYTES\"\nthird\ngoroutine 7 [running]:\nmain.handler(0x1, \"kept\")\n\t/src/main.go:12 +0x1d")
		got := stderr.String()
		if strings.Contains(got, "SECRETBYTES") {
			t.Errorf("%s: the report has what the value quoted:\n%s", prefix, got)
		}
		if !strings.Contains(got, `second line "..."`) || !strings.Contains(got, `goroutine 7 [running]:`) || !strings.Contains(got, `main.handler(0x1, "kept")`) {
			t.Errorf("%s: the report lacks its redacted lines or its stack:\n%s", prefix, got)
		}
	}
}
