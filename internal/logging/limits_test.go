package logging

import (
	"errors"
	"log/slog"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
	"unsafe"

	"http-proxy/internal/logging/logtest"
)

// lines returns the lines that out holds.
func lines(out *safeBuffer) []string {
	s := strings.TrimSuffix(out.String(), "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

var marker = regexp.MustCompile(`\[\.\.\.(\d+)[ _]bytes[ _]omitted\.\.\.\]`)

// omitted returns the number in the marker of s, or -1 if there is none.
func omitted(t *testing.T, s string) int {
	t.Helper()
	m := marker.FindStringSubmatch(s)
	if m == nil {
		return -1
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestAccessFieldsAreCapped(t *testing.T) {
	l, stderr := open(t, Config{Level: slog.LevelInfo, Access: AccessConfig{Enabled: true}})
	request := "GET http://example.com/" + strings.Repeat("a", 100000) + "END HTTP/1.1"
	l.Access(AccessRecord{
		Client: "START" + strings.Repeat("c", 5000) + "END", User: "START" + strings.Repeat("u", 5000) + "END",
		Request: request, Status: 400, Err: errors.New("START" + strings.Repeat("e", 5000) + "END"),
	})
	if !l.AccessOpen(AccessRecord{Client: "10.0.0.1:1", Request: request}) {
		t.Fatal("no open line")
	}
	got := lines(stderr)
	if len(got) != 2 {
		t.Fatalf("lines = %d", len(got))
	}
	fields := regexp.MustCompile(`^\S+ (\S+) (\S+) ("(?:[^"\\]|\\.)*") `).FindStringSubmatch(got[0])
	if fields == nil {
		t.Fatalf("line does not parse: %.300s", got[0])
	}
	for name, c := range map[string]struct {
		text      string
		max       int
		start, en string
	}{
		"client":  {fields[1], 256, "START", "END"},
		"user":    {fields[2], 256, "START", "END"},
		"request": {fields[3], 2048, `"GET http://example.com/`, `END HTTP/1.1"`},
	} {
		if len(c.text) > c.max || !strings.HasPrefix(c.text, c.start) || !strings.HasSuffix(c.text, c.en) || omitted(t, c.text) <= 0 {
			t.Errorf("%s = %q (%d bytes), want at most %d, from %q to %q, with a marker", name, c.text, len(c.text), c.max, c.start, c.en)
		}
	}
	// The marker counts the bytes of the original that were dropped.
	if n, kept := omitted(t, fields[3]), len(fields[3])-len(marker.FindString(fields[3])); n+kept-2 != len(request) {
		t.Errorf("request: %d omitted and %d kept, want %d in all", n, kept-2, len(request))
	}
	errField := regexp.MustCompile(` error=("(?:[^"\\]|\\.)*")$`).FindStringSubmatch(got[0])
	if errField == nil || len(errField[1]) > 1024 || !strings.HasPrefix(errField[1], `"START`) || !strings.HasSuffix(errField[1], `END"`) || omitted(t, errField[1]) <= 0 {
		t.Errorf("error field = %q", errField)
	}
	open := regexp.MustCompile(`^\S+ \S+ - ("(?:[^"\\]|\\.)*") - open route=\(undef\)$`).FindStringSubmatch(got[1])
	if open == nil || len(open[1]) > 2048 || omitted(t, open[1]) <= 0 {
		t.Errorf("open line = %.300q", got[1])
	}
	for _, line := range got {
		if len(line) > 256+256+2048+1024+200 {
			t.Errorf("line of %d bytes", len(line))
		}
	}
}

// The client and the user are columns without quotes, so whatever they hold, a
// line has them as single words.
func TestUnquotedFieldsNeverHaveASpace(t *testing.T) {
	l, stderr := open(t, Config{Level: slog.LevelInfo, Access: AccessConfig{Enabled: true}})
	for _, value := range []string{
		"a b c",
		"a b" + strings.Repeat(" ", 3000) + "end of it",
		"START " + strings.Repeat("x y ", 3000) + " END",
		"tab\there and\nnewline",
	} {
		l.Access(AccessRecord{Client: value, User: value, Request: "GET / HTTP/1.1", Status: 200})
		l.AccessOpen(AccessRecord{Client: value, User: value, Request: "GET / HTTP/1.1", Status: 200})
	}
	got := lines(stderr)
	if len(got) != 8 {
		t.Fatalf("lines = %d", len(got))
	}
	for _, line := range got {
		fields := regexp.MustCompile(`^\S+ (\S+) (\S+) "GET / HTTP/1\.1" 200 `).FindStringSubmatch(line)
		if fields == nil {
			t.Errorf("line does not parse into words: %.300q", line)
			continue
		}
		for _, f := range fields[1:] {
			if len(f) > maxIdentField {
				t.Errorf("field of %d bytes", len(f))
			}
		}
	}
	if !strings.Contains(got[0], ` a\x20b\x20c a\x20b\x20c "GET`) {
		t.Errorf("line = %q, want the spaces escaped", got[0])
	}
	if m := marker.FindString(got[2]); m == "" || strings.Contains(m, " ") {
		t.Errorf("marker %q in %.300q, want one without spaces", m, got[2])
	}
}

func TestCapKeepsStartAndEndAndNeverSplitsAnEscapeOrRune(t *testing.T) {
	// Every unit is escaped to several bytes: a control character to \x01 and
	// a multi-byte rune to é, 世, or \U0001f600.
	for _, unit := range []string{"\x01", "\xff", "é", "世", "\U0001f600", `"`, `\`, "a"} {
		for _, n := range []int{300, 1001, 5000} {
			s := "HEAD" + strings.Repeat(unit, n) + "TAIL"
			got := string(appendQuoted(nil, s, 600))
			if len(got) > 600 || !strings.HasPrefix(got, `"HEAD`) || !strings.HasSuffix(got, `TAIL"`) {
				t.Errorf("unit %q x %d: %d bytes, %.40q ... %.40q", unit, n, len(got), got, got[max(0, len(got)-40):])
				continue
			}
			// The quoted text must parse as a Go string, so no escape is cut.
			if m := marker.FindString(got); m != "" {
				rest := strings.Replace(got, m, "", 1)
				if unq, err := strconv.Unquote(rest); err != nil || !strings.HasPrefix(unq, "HEAD") {
					t.Errorf("unit %q x %d: %q does not unquote: %v", unit, n, rest, err)
				}
			} else if want := strconv.QuoteToASCII(s); got != want || len(want) > 600 {
				t.Errorf("unit %q x %d: no marker in %.60q", unit, n, got)
			}
		}
	}
	// A string that fits is unchanged.
	if got := string(appendQuoted(nil, "GET /\n", 600)); got != `"GET /\n"` {
		t.Errorf("short = %q", got)
	}
	// A text of valid runes stays valid UTF-8 where it is cut.
	for n := 1000; n < 1010; n++ {
		s := strings.Repeat("世", n)
		got := string(appendCapped(nil, s, 500, textUnit))
		if !utf8.ValidString(got) || len(got) > 500 || omitted(t, got) <= 0 {
			t.Errorf("n = %d: %d bytes, valid %v", n, len(got), utf8.ValidString(got))
		}
	}
}

func TestMarkerCountsOriginalBytes(t *testing.T) {
	s := strings.Repeat("x", 10000)
	got := string(appendCapped(nil, s, 100, textUnit))
	n := omitted(t, got)
	kept := len(got) - len(marker.FindString(got))
	if n <= 0 || n+kept != len(s) || len(got) > 100 {
		t.Errorf("%d omitted, %d kept, %d bytes: %q", n, kept, len(got), got)
	}
	// A control character is four bytes escaped and one in the original.
	s = strings.Repeat("\x01", 10000)
	got = string(appendCapped(nil, s, 200, textUnit))
	n = omitted(t, got)
	kept = strings.Count(got, `\x01`)
	if n+kept != len(s) || len(got) > 200 {
		t.Errorf("control: %d omitted, %d kept, %d bytes", n, kept, len(got))
	}
}

func TestMainLogMessageIsCapped(t *testing.T) {
	l, stderr := open(t, Config{Level: slog.LevelInfo})
	l.Warnf("connection to x failed: %s; retrying in 1s", strings.Repeat("e", 100000))
	l.Infof("%s", strings.Repeat("\n", 5000))
	got := lines(stderr)
	if len(got) != 2 {
		t.Fatalf("lines = %d", len(got))
	}
	for _, line := range got {
		if len(line) > maxMessage+100 {
			t.Errorf("line of %d bytes", len(line))
		}
	}
	if !strings.Contains(got[0], "] connection to x failed: eee") || !strings.HasSuffix(got[0], "eee; retrying in 1s") || omitted(t, got[0]) <= 0 {
		t.Errorf("warning = %.100q ... %q", got[0], got[0][len(got[0])-60:])
	}
}

func TestInvalidUTF8IsEscaped(t *testing.T) {
	l, stderr := open(t, Config{Level: slog.LevelInfo})
	l.Infof("bad \xff\xfe and \xe4\xb8 and good 世")
	got := stderr.String()
	if !strings.Contains(got, `bad \xff\xfe and \xe4\xb8 and good `+"世\n") || strings.ContainsRune(got, utf8.RuneError) {
		t.Errorf("output = %q", got)
	}
}

func TestMainLogEscapesUnicodeControls(t *testing.T) {
	for in, want := range map[string]string{
		// C1 controls, from the first to the last.
		"\u0080 \u0085 \u009b \u009f": `\u0080 \u0085 \u009b \u009f`,
		// Line and paragraph separators.
		"\u2028 \u2029": `\u2028 \u2029`,
		// Bidirectional controls.
		"\u061c \u200e \u200f":               `\u061c \u200e \u200f`,
		"\u202a \u202b \u202c \u202d \u202e": `\u202a \u202b \u202c \u202d \u202e`,
		"\u2066 \u2067 \u2068 \u2069":        `\u2066 \u2067 \u2068 \u2069`,
		// An invalid byte is not the control character of the same number.
		"\x85 \u0085": `\x85 \u0085`,
		// Other text is unchanged: letters of any script, a no-break space, an
		// emoji joined by U+200D, and the replacement character itself.
		"\u00a0 \u00e9 \u4e16 \u05d0 \u0627":       "\u00a0 \u00e9 \u4e16 \u05d0 \u0627",
		"\U0001f469\u200d\U0001f4bb \ufffd \u2027": "\U0001f469\u200d\U0001f4bb \ufffd \u2027",
	} {
		l, stderr := open(t, Config{Level: slog.LevelInfo})
		l.Infof("%s", "<"+in+">")
		if got := stderr.String(); !strings.HasSuffix(got, "] <"+want+">\n") {
			t.Errorf("%+q: output = %+q, want the message %+q", in, got, want)
		}
	}
	// No escape is split where a long message is cut.
	s := strings.Repeat("\u202e", 2000)
	got := string(appendCapped(nil, s, 500, textUnit))
	n := omitted(t, got)
	kept := strings.Count(got, `\u202e`)
	if n+kept*len("\u202e") != len(s) || len(got) > 500 || len(got) != kept*len(`\u202e`)+len(marker.FindString(got)) {
		t.Errorf("cut: %d omitted, %d kept, %d bytes: %q", n, kept, len(got), got)
	}
}

func TestOnlyThePrefixOfALineMakesItAPanicOrAcceptError(t *testing.T) {
	for msg, want := range map[string]string{
		"http: panic serving 1.2.3.4:5: boom":                                             "[error]",
		"http2: panic serving 1.2.3.4:5: boom":                                            "[error]",
		"http: Accept error: too many open files":                                         "[error]",
		"http: TLS handshake error from 1.2.3.4:5: x":                                     "[debug]",
		"x http: panic serving 1.2.3.4:5: boom":                                           "[debug]",
		"http: TLS handshake error: no ALPN panic serving":                                "[debug]",
		"tls: client requested unsupported application protocols (aaa panic serving bbb)": "[debug]",
	} {
		l, stderr := open(t, Config{Level: slog.LevelDebug})
		stdlibWrite(l, msg)
		if got := lines(stderr); len(got) != 1 || !strings.Contains(got[0], " "+want+" "+msg) {
			t.Errorf("stdlib line %q: lines = %q, want one at %s", msg, got, want)
		}
	}

	l, stderr := open(t, Config{Level: slog.LevelInfo, Access: AccessConfig{Enabled: true}})
	alpn := "http: TLS handshake error from 10.0.0.1:5000: tls: client requested unsupported application protocols (" + strings.Repeat("a panic serving b", 15000) + ")"
	l.ErrorLog().Print(alpn)
	got := lines(stderr)
	// The line goes to the access log, capped, and not to the main log at error.
	if len(got) != 1 || strings.Contains(got[0], "[error]") || len(got[0]) > 256+2048+1024+200 || !strings.Contains(got[0], ` 10.0.0.1:5000 - - - sent=0 received=0 duration=0s route=(undef) error="TLS handshake error: tls: client requested`) {
		t.Fatalf("lines = %.400q (%d)", got, len(got))
	}
	if omitted(t, got[0]) <= 0 {
		t.Errorf("the ALPN text is not capped: %d bytes", len(got[0]))
	}
}

func TestErrorLogParsesTheClientOfConnectionErrors(t *testing.T) {
	l, stderr := open(t, Config{Level: slog.LevelInfo, Access: AccessConfig{Enabled: true}})
	e := l.ErrorLogFor("(agent)")
	e.Print("http2: server connection error from 10.0.0.3:7000: connection error: PROTOCOL_ERROR")
	e.Print("timeout waiting for SETTINGS frames from [2001:db8::1]:7001")
	e.Print("http2: received GOAWAY [FrameHeader GOAWAY len=19], starting graceful shutdown")
	want := []string{
		` 10.0.0.3:7000 - - - sent=0 received=0 duration=0s route=(agent) error="http2: server connection error: connection error: PROTOCOL_ERROR"`,
		` [2001:db8::1]:7001 - - - sent=0 received=0 duration=0s route=(agent) error="timeout waiting for SETTINGS frames"`,
		` - - - - sent=0 received=0 duration=0s route=(agent) error="http2: received GOAWAY `,
	}
	got := lines(stderr)
	if len(got) != len(want) {
		t.Fatalf("lines = %q", got)
	}
	for i, w := range want {
		if !strings.Contains(got[i], w) {
			t.Errorf("line %d = %q, want it to contain %q", i, got[i], w)
		}
	}
}

// stdlibWrite writes a line as the standard log package does after
// RedirectStdlib.
func stdlibWrite(l *Logger, msg string) {
	stdlibWriter{l}.Write([]byte(msg + "\n"))
}

// aggregated opens a logger whose windows only end when the test advances the
// clock, which starts 3 seconds into a window.
func aggregated(t *testing.T, cfg Config) (*Logger, *safeBuffer, *logtest.Clock) {
	t.Helper()
	stderr := new(safeBuffer)
	clock := logtest.NewClock(time.Date(2026, 12, 2, 12, 16, 3, 0, time.UTC))
	l, err := OpenWithClock(cfg, stderr, clock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l, stderr, clock
}

var accessOn = Config{Level: slog.LevelDebug, Access: AccessConfig{Enabled: true}}

func noCredentials(client string) AccessRecord {
	return AccessRecord{
		Client: client, Request: "GET http://example.com/ HTTP/1.1", Status: 407, Sent: 30,
		Err: NewEvent(KindNoCredentials, "", "no credentials"),
	}
}

func TestAccessAggregatesByClient(t *testing.T) {
	l, stderr, clock := aggregated(t, accessOn)
	for i := 0; i < 5; i++ {
		l.Access(noCredentials("203.0.113.9:" + strconv.Itoa(51000+i)))
	}
	l.Access(noCredentials("203.0.113.10:1"))
	// IPv6 clients that share a /64 prefix are one client.
	l.Access(noCredentials("[2001:db8:1:2::1]:1"))
	l.Access(noCredentials("[2001:db8:1:2:ffff::7]:2"))
	l.Access(noCredentials("[2001:db8:1:2:ffff::7]:3"))
	l.Access(noCredentials("[2001:db8:1:3::1]:1"))
	// Only the first line of each client is written, in full.
	got := lines(stderr)
	if len(got) != 4 {
		t.Fatalf("lines before the window ends = %q", got)
	}
	if want := ` 203.0.113.9:51000 - "GET http://example.com/ HTTP/1.1" 407 sent=30 received=0 duration=0s route=(undef) error="no credentials"`; !strings.HasSuffix(got[0], want) {
		t.Errorf("first line = %q", got[0])
	}
	// The window ends at the next multiple of 10 seconds, whatever happened.
	clock.Advance(6 * time.Second)
	if n := len(lines(stderr)); n != 4 {
		t.Fatalf("a summary came before the window ended: %q", lines(stderr))
	}
	clock.Advance(time.Second)
	got = lines(stderr)[4:]
	want := []string{
		`^` + timestamp + ` 203\.0\.113\.9 - - 407 route=\(undef\) error="no credentials" \(4 more events happened\)$`,
		`^` + timestamp + ` 2001:db8:1:2::/64 - - 407 route=\(undef\) error="no credentials" \(2 more events happened\)$`,
	}
	if len(got) != len(want) {
		t.Fatalf("summaries = %q", got)
	}
	for i, w := range want {
		if !regexp.MustCompile(w).MatchString(got[i]) {
			t.Errorf("summary %d = %q, want match for %s", i, got[i], w)
		}
	}
	if !strings.HasPrefix(got[0], "2026-12-02T12:16:10.000") {
		t.Errorf("the summary is not timed at the end of the window: %q", got[0])
	}
	// A new window writes the first line of a client in full again, and a
	// window without repeats has no summary.
	l.Access(noCredentials("203.0.113.9:60000"))
	clock.Advance(10 * time.Second)
	clock.Advance(10 * time.Second)
	if got := lines(stderr); len(got) != 7 || !strings.Contains(got[6], ` 203.0.113.9:60000 - "GET `) {
		t.Errorf("lines = %q", got)
	}
}

func TestAccessAggregationKeys(t *testing.T) {
	l, stderr, clock := aggregated(t, accessOn)
	client := "203.0.113.9:1"
	events := []*Event{
		NewEvent(KindNoCredentials, "", "no credentials"),
		NewEvent(KindInvalidUsername, "", "authentication failed: invalid username"),
		NewEvent(KindAuthFailed, "alice", `authentication failed as "alice"`),
		NewEvent(KindAuthFailed, "bob", `authentication failed as "bob"`),
		NewEvent(KindAuthTimeout, "10s", "closed: no accepted request within 10s"),
		NewEvent(KindTLSHandshake, "", "TLS handshake error: EOF"),
	}
	for _, ev := range events {
		for i := 0; i < 2; i++ {
			l.Access(AccessRecord{Client: client, Status: 407, Err: ev})
		}
	}
	// A different status or route is a different event.
	l.Access(AccessRecord{Client: client, Status: 401, Route: "(agent)", Err: events[0]})
	l.Access(AccessRecord{Client: client, Status: 401, Route: "(agent)", Err: events[0]})
	if got := lines(stderr); len(got) != len(events)+1 {
		t.Fatalf("lines = %q", got)
	}
	clock.Advance(10 * time.Second)
	got := strings.Join(lines(stderr)[len(events)+1:], "\n")
	for _, want := range []string{
		`203.0.113.9 - - 407 route=(undef) error="no credentials" (1 more event happened)`,
		`203.0.113.9 - - 407 route=(undef) error="authentication failed: invalid username" (1 more event happened)`,
		`203.0.113.9 - - 407 route=(undef) error="authentication failed as \"alice\"" (1 more event happened)`,
		`203.0.113.9 - - 407 route=(undef) error="authentication failed as \"bob\"" (1 more event happened)`,
		`203.0.113.9 - - 407 route=(undef) error="closed: no accepted request within 10s" (1 more event happened)`,
		`203.0.113.9 - - 407 route=(undef) error="TLS handshake error" (1 more event happened)`,
		`203.0.113.9 - - 401 route=(agent) error="no credentials" (1 more event happened)`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no summary %q in\n%s", want, got)
		}
	}
}

func TestOtherAccessEventsAreNeverAggregated(t *testing.T) {
	l, stderr, clock := aggregated(t, accessOn)
	for i := 0; i < 3; i++ {
		l.Access(AccessRecord{Client: "203.0.113.9:1", User: "alice", Request: "GET / HTTP/1.1", Status: 200})
		l.Access(AccessRecord{Client: "203.0.113.9:1", Request: "GET / HTTP/1.1", Status: 400, Err: errors.New("invalid destination")})
		l.AccessAfterOpen(AccessRecord{Client: "203.0.113.9:1", User: "alice", Request: "CONNECT x:1 HTTP/1.1", Status: 200, Err: NewEvent(KindNoCredentials, "", "x")})
	}
	if got := lines(stderr); len(got) != 9 {
		t.Errorf("lines = %q", got)
	}
	clock.Advance(10 * time.Second)
	if got := lines(stderr); len(got) != 9 {
		t.Errorf("a summary was written for events that are not aggregated: %q", got[9:])
	}
}

func TestNothingIsCountedWhileTheAccessLogIsDisabled(t *testing.T) {
	l, stderr, clock := aggregated(t, Config{Level: slog.LevelDebug})
	for i := 0; i < 3; i++ {
		l.Access(noCredentials("203.0.113.9:1"))
	}
	if err := l.Reload(accessOn); err != nil {
		t.Fatal(err)
	}
	l.Access(noCredentials("203.0.113.9:1"))
	clock.Advance(10 * time.Second)
	if got := lines(stderr); len(got) != 1 {
		t.Errorf("lines = %q, want only the first event after the reload", got)
	}
}

func TestPendingSummariesAreWrittenAfterTheAccessLogIsDisabled(t *testing.T) {
	// A reload that disables the access log does not drop the counts.
	l, stderr, clock := aggregated(t, accessOn)
	for i := 0; i < 3; i++ {
		l.Access(noCredentials("203.0.113.9:1"))
	}
	if err := l.Reload(Config{Level: slog.LevelDebug}); err != nil {
		t.Fatal(err)
	}
	// New events are not counted, or written.
	l.Access(noCredentials("203.0.113.9:1"))
	l.Access(noCredentials("203.0.113.10:1"))
	clock.Advance(10 * time.Second)
	got := lines(stderr)
	if len(got) != 2 || !strings.HasSuffix(got[1], ` 203.0.113.9 - - 407 route=(undef) error="no credentials" (2 more events happened)`) {
		t.Errorf("lines = %q", got)
	}

	// Close writes them too.
	dir := t.TempDir()
	cfg := Config{Level: slog.LevelDebug, Access: AccessConfig{Enabled: true, File: dir + "/access.log"}}
	l, _, _ = aggregated(t, cfg)
	l.Access(noCredentials("203.0.113.9:1"))
	l.Access(noCredentials("203.0.113.9:2"))
	cfg.Access.Enabled = false
	if err := l.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	l.Close()
	if got := read(t, cfg.Access.File); !strings.HasSuffix(got, ` 203.0.113.9 - - 407 route=(undef) error="no credentials" (1 more event happened)`+"\n") {
		t.Errorf("access log = %q", got)
	}
}

func TestEventsBeyondTheKeyLimitAreCountedTogether(t *testing.T) {
	l, stderr, clock := aggregated(t, accessOn)
	l.accessAgg.maxKeys = 3
	for i := 1; i <= 6; i++ {
		l.Access(noCredentials("203.0.113." + strconv.Itoa(i) + ":1"))
		l.Access(noCredentials("203.0.113." + strconv.Itoa(i) + ":2"))
	}
	l.Access(AccessRecord{Client: "198.51.100.1:1", Status: 407, Err: NewEvent(KindAuthFailed, "alice", "x")})
	l.Access(AccessRecord{Client: "198.51.100.2:1", Status: 401, Route: "(agent)", Err: NewEvent(KindNoCredentials, "", "x")})
	// The first events of the clients that fit are written, the others are not.
	if got := lines(stderr); len(got) != 3 {
		t.Fatalf("lines = %q", got)
	}
	clock.Advance(10 * time.Second)
	got := lines(stderr)[3:]
	want := []string{
		`203.0.113.1 - - 407 route=(undef) error="no credentials" (1 more event happened)`,
		`203.0.113.2 - - 407 route=(undef) error="no credentials" (1 more event happened)`,
		`203.0.113.3 - - 407 route=(undef) error="no credentials" (1 more event happened)`,
		`(other_clients) - - 407 route=(undef) error="no credentials" (6 events happened)`,
		`(other_clients) - - 407 route=(undef) error="authentication failed" (1 event happened)`,
		`(other_clients) - - 401 route=(agent) error="no credentials" (1 event happened)`,
	}
	if len(got) != len(want) {
		t.Fatalf("summaries = %q", got)
	}
	for i, w := range want {
		if !strings.HasSuffix(got[i], w) {
			t.Errorf("summary %d = %q, want it to end with %q", i, got[i], w)
		}
	}
}

func TestCloseWritesPendingSummaries(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{Level: slog.LevelDebug, File: dir + "/main.log", Access: AccessConfig{Enabled: true, File: dir + "/access.log"}}
	l, _, _ := aggregated(t, cfg)
	l.Access(noCredentials("203.0.113.9:1"))
	l.Access(noCredentials("203.0.113.9:2"))
	l.Access(noCredentials("203.0.113.9:3"))
	l.ErrorLog().Print("http: Accept error: too many open files; retrying in 5ms")
	l.ErrorLog().Print("http: Accept error: too many open files; retrying in 10ms")
	l.WarnAggregated("connection to x failed: refused", "connection to x failed: refused", "; retrying in 5s")
	l.WarnAggregated("connection to x failed: refused", "connection to x failed: refused", "; retrying in 5s")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	access, main := read(t, cfg.Access.File), read(t, cfg.File)
	if !strings.HasSuffix(access, ` 203.0.113.9 - - 407 route=(undef) error="no credentials" (2 more events happened)`+"\n") {
		t.Errorf("access log = %q", access)
	}
	if !strings.Contains(main, "[error] http: Accept error: too many open files (1 more event happened)\n") ||
		!strings.Contains(main, "[warn] connection to x failed: refused (1 more event happened)\n") {
		t.Errorf("main log = %q", main)
	}
	// Closing again, or counting after it, writes nothing more.
	l.Access(noCredentials("203.0.113.9:4"))
	l.Close()
	if again := read(t, cfg.Access.File); again != access {
		t.Errorf("access log changed after Close: %q", again)
	}
}

func TestGoAwayFloodIsOneLineAndOneSummary(t *testing.T) {
	l, stderr, clock := aggregated(t, accessOn)
	e := l.ErrorLogFor("(agent)")
	const flood = 5000
	for i := 0; i < flood; i++ {
		e.Printf("http2: received GOAWAY [FrameHeader GOAWAY len=%d], starting graceful shutdown", 8+i)
	}
	if got := lines(stderr); len(got) != 1 || !strings.Contains(got[0], ` - - - - sent=0 received=0 duration=0s route=(agent) error="http2: received GOAWAY [FrameHeader`) {
		t.Fatalf("lines = %.300q", got)
	}
	clock.Advance(10 * time.Second)
	got := lines(stderr)
	want := ` - - - - route=(agent) error="http2: received GOAWAY" (` + strconv.Itoa(flood-1) + ` more events happened)`
	if len(got) != 2 || !strings.HasSuffix(got[1], want) {
		t.Errorf("lines = %.300q, want a summary that ends with %q", got, want)
	}
}

func TestAcceptErrorsAreAggregatedAndPanicsAreNot(t *testing.T) {
	l, stderr, clock := aggregated(t, Config{Level: slog.LevelInfo})
	e := l.ErrorLog()
	for _, delay := range []string{"5ms", "10ms", "20ms", "40ms", "80ms"} {
		e.Printf("http: Accept error: accept tcp 0.0.0.0:8080: accept: too many open files; retrying in %s", delay)
	}
	e.Print("http: Accept error: accept tcp 0.0.0.0:8081: accept: too many open files; retrying in 5ms")
	e.Print("http: panic serving 10.0.0.1:1: boom")
	e.Print("http: panic serving 10.0.0.1:1: boom")
	if got := lines(stderr); len(got) != 4 {
		t.Fatalf("lines = %q", got)
	}
	clock.Advance(10 * time.Second)
	got := lines(stderr)[4:]
	want := `] http: Accept error: accept tcp 0.0.0.0:8080: accept: too many open files (4 more events happened)`
	if len(got) != 1 || !regexp.MustCompile(`^`+timestamp+` \[error`).MatchString(got[0]) || !strings.HasSuffix(got[0], want) {
		t.Errorf("summaries = %q, want one that ends with %q", got, want)
	}
}

func TestStdlibLinesAreAggregated(t *testing.T) {
	l, stderr, clock := aggregated(t, Config{Level: slog.LevelDebug})
	long := "http2: Framer: unknown frame " + strings.Repeat("x", 1000)
	for i := 0; i < 3; i++ {
		stdlibWrite(l, "http2: Transport: unknown frame type 0x42")
		stdlibWrite(l, long+strconv.Itoa(i))
	}
	stdlibWrite(l, "http2: panic serving 10.0.0.1:1: boom")
	stdlibWrite(l, "http2: panic serving 10.0.0.1:1: boom")
	got := lines(stderr)
	if len(got) != 4 || !strings.Contains(got[0], "[debug] http2: Transport: unknown frame type 0x42") || !strings.Contains(got[1], "[debug] http2: Framer: unknown frame x") {
		t.Fatalf("lines = %.300q", got)
	}
	if !strings.Contains(got[2], "[error] http2: panic serving") || !strings.Contains(got[3], "[error] http2: panic serving") {
		t.Errorf("panic lines = %q", got[2:])
	}
	clock.Advance(10 * time.Second)
	got = lines(stderr)[4:]
	// The key is the first 256 bytes, so the long lines are one event.
	if len(got) != 2 || !strings.HasSuffix(got[0], "[debug] http2: Transport: unknown frame type 0x42 (2 more events happened)") ||
		!strings.HasSuffix(got[1], " (2 more events happened)") || len(got[1]) > 256+100 {
		t.Errorf("summaries = %.400q", got)
	}
	// A level that is not enabled is not counted.
	l.Reload(Config{Level: slog.LevelInfo})
	stdlibWrite(l, "http2: Transport: unknown frame type 0x43")
	stdlibWrite(l, "http2: Transport: unknown frame type 0x43")
	clock.Advance(10 * time.Second)
	if n := len(lines(stderr)); n != 6 {
		t.Errorf("lines = %q", lines(stderr)[6:])
	}
}

// What was counted while the level let it through is summarized, even if a
// reload has raised the level before the window ends.
func TestMainSummaryIsWrittenAfterTheLevelIsRaised(t *testing.T) {
	l, stderr, clock := aggregated(t, Config{Level: slog.LevelDebug})
	for i := 0; i < 4; i++ {
		stdlibWrite(l, "http2: Transport: unknown frame type 0x42")
	}
	if got := lines(stderr); len(got) != 1 {
		t.Fatalf("lines = %q", got)
	}
	if err := l.Reload(Config{Level: slog.LevelWarn}); err != nil {
		t.Fatal(err)
	}
	clock.Advance(10 * time.Second)
	got := lines(stderr)
	if len(got) != 2 || !strings.HasSuffix(got[1], "[debug] http2: Transport: unknown frame type 0x42 (3 more events happened)") {
		t.Errorf("lines = %q, want a summary of the 3 events", got)
	}
}

func TestMainEventsBeyondTheKeyLimitAreCountedTogether(t *testing.T) {
	l, stderr, clock := aggregated(t, Config{Level: slog.LevelDebug})
	l.noisyAgg.maxKeys = 2
	for i := 0; i < 5; i++ {
		stdlibWrite(l, "message "+strconv.Itoa(i))
	}
	if got := lines(stderr); len(got) != 2 {
		t.Fatalf("lines = %q", got)
	}
	clock.Advance(10 * time.Second)
	if got := lines(stderr); len(got) != 3 || !strings.HasSuffix(got[2], "[debug] (other messages) (3 events happened)") {
		t.Errorf("lines = %q", got)
	}
}

func TestWarnAggregatedUsesWindowsOfAMinute(t *testing.T) {
	l, stderr, clock := aggregated(t, Config{Level: slog.LevelInfo})
	retry := func(msg string, delay string) { l.WarnAggregated(msg, msg, "; retrying in "+delay) }
	failed := `connection to https://proxy.example.net:8443 failed: the reverse proxy rejected the credentials for "agent1" (401 Unauthorized)`
	retry(failed, "5s")
	for i := 0; i < 11; i++ {
		retry(failed, "5s")
	}
	// A different message is logged at once.
	retry("connection to https://proxy.example.net:8443 failed: connection refused", "5s")
	if got := lines(stderr); len(got) != 2 || !strings.HasSuffix(got[0], "[warn] "+failed+"; retrying in 5s") {
		t.Fatalf("lines = %q", got)
	}
	// Ten seconds are not a window of this kind.
	clock.Advance(10 * time.Second)
	if n := len(lines(stderr)); n != 2 {
		t.Fatalf("summary after 10 seconds: %q", lines(stderr))
	}
	clock.Advance(time.Minute)
	got := lines(stderr)[2:]
	if len(got) != 1 || !strings.HasSuffix(got[0], "[warn] "+failed+" (11 more events happened)") || !strings.HasPrefix(got[0], "2026-12-02T12:17:00.000") {
		t.Errorf("summaries = %q", got)
	}
	// Then the same failure is logged in full again.
	retry(failed, "5s")
	if got := lines(stderr); len(got) != 4 || !strings.HasSuffix(got[3], "; retrying in 5s") {
		t.Errorf("lines = %q", got)
	}
}

func TestAggregatorKeysDoNotPinTheTextTheyCameFrom(t *testing.T) {
	l, _, _ := aggregated(t, accessOn)
	// A username is a piece of the decoded credentials, which hold the password.
	credentials := "alice:" + strings.Repeat("p", 48<<10)
	detail := credentials[:5]
	l.Access(AccessRecord{Client: "203.0.113.9:1", Status: 407, Err: NewEvent(KindAuthFailed, detail, "x")})
	// Neither does the text of a line of the main log or of a retry warning.
	big := strings.Repeat("m", 100000)
	l.ErrorLog().Print("http: Accept error: " + big[:50] + "; retrying in 5ms")
	stdlibWrite(l, big)
	l.WarnAggregated(big[:60], big, "; retrying in 5s")
	pins := func(key string) bool {
		return unsafe.StringData(key) == unsafe.StringData(credentials) || unsafe.StringData(key) == unsafe.StringData(big)
	}
	if k := l.accessAgg.order[0]; k.detail != "alice" || pins(k.detail) {
		t.Error("the key of an access event points into the credentials")
	}
	for name, agg := range map[string]*aggregator[mainKey]{"accept": l.acceptAgg, "stdlib": l.noisyAgg, "retry": l.retryAgg} {
		if len(agg.order) != 1 || pins(agg.order[0].text) {
			t.Errorf("%s: the key points into the message", name)
		}
	}
}

func TestSeparateLimitsOfKeysForAcceptErrorsAndStdlibLines(t *testing.T) {
	l, stderr, clock := aggregated(t, Config{Level: slog.LevelDebug})
	l.noisyAgg.maxKeys = 1
	for i := 0; i < 5; i++ {
		stdlibWrite(l, "noise "+strconv.Itoa(i))
	}
	l.ErrorLog().Print("http: Accept error: too many open files; retrying in 5ms")
	if got := lines(stderr); len(got) != 2 || !strings.HasSuffix(got[1], "[error] http: Accept error: too many open files; retrying in 5ms") {
		t.Fatalf("lines = %q", got)
	}
	clock.Advance(10 * time.Second)
	if got := lines(stderr); len(got) != 3 || !strings.HasSuffix(got[2], "[debug] (other messages) (4 events happened)") {
		t.Errorf("lines = %q", got)
	}
}

func TestCloseWaitsForATickThatIsEmitting(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var emitted []string
	var a *aggregator[string]
	a = newAggregator[string](logtest.NewClock(time.Now()), time.Minute,
		func(k string) string { return k }, func(k string) string { return k },
		func(k string, n int, overflow bool) {
			if k == "slow" {
				close(started)
				<-release
			}
			emitted = append(emitted, k)
		})
	for _, k := range []string{"slow", "slow", "other", "other"} {
		a.event(k, func() {})
	}
	ticked := make(chan struct{})
	go func() { a.tick(); close(ticked) }()
	<-started
	closed := make(chan struct{})
	go func() { a.close(); close(closed) }()
	select {
	case <-closed:
		t.Fatal("close returned while a tick was still writing summaries")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	<-ticked
	<-closed
	if len(emitted) != 2 || emitted[0] != "slow" || emitted[1] != "other" {
		t.Errorf("emitted %q, want both summaries before close returned", emitted)
	}
}

func TestClientPrefix(t *testing.T) {
	for client, want := range map[string]string{
		"203.0.113.9:51234":          "203.0.113.9/32",
		"203.0.113.9":                "203.0.113.9/32",
		"[::ffff:203.0.113.9]:80":    "203.0.113.9/32",
		"::ffff:203.0.113.9":         "203.0.113.9/32",
		"[2001:db8:1:2:3:4:5:6]:80":  "2001:db8:1:2::/64",
		"2001:db8:1:2:3:4:5:6":       "2001:db8:1:2::/64",
		"[fe80::1%en0]:80":           "fe80::/64",
		"fe80::1%en0":                "fe80::/64",
		"[2001:db8:1:2::1%eth1]:443": "2001:db8:1:2::/64",
		"":                           "invalid Prefix",
		"unix-socket":                "invalid Prefix",
		"example.com:80":             "invalid Prefix",
	} {
		if got := ClientPrefix(client).String(); got != want {
			t.Errorf("ClientPrefix(%q) = %s, want %s", client, got, want)
		}
	}
}

func TestCapNeverExceedsTheLimit(t *testing.T) {
	s := strings.Repeat("x", 1000)
	for limit := 0; limit < 60; limit++ {
		if got := appendCapped(nil, s, limit, textUnit); len(got) > limit {
			t.Errorf("limit %d: %d bytes", limit, len(got))
		}
		if got := appendCapped(nil, strings.Repeat("\u4e16", 300), limit, quoteUnit); len(got) > limit {
			t.Errorf("limit %d: %d bytes of runes", limit, len(got))
		}
	}
}

func TestCutAtRune(t *testing.T) {
	if got := cutAtRune("ab\u4e16cd", 3); got != "ab" {
		t.Errorf("cut inside a rune = %q", got)
	}
	if got := cutAtRune("ab\u4e16cd", 5); got != "ab\u4e16" {
		t.Errorf("cut after a rune = %q", got)
	}
	// Bytes that are not part of a rune do not collapse the key.
	long := "start" + strings.Repeat("\x80", 200)
	if got := cutAtRune(long, 100); len(got) < 90 {
		t.Errorf("cut of continuation bytes = %d bytes", len(got))
	}
}

// The summary of a window is written before the first line of the same event
// in the next window, even if the event happens while the summary is written.
func TestSummaryComesBeforeTheFirstLineOfTheNextWindow(t *testing.T) {
	clock := logtest.NewClock(time.Date(2026, 12, 2, 12, 16, 3, 0, time.UTC))
	var mu sync.Mutex
	var written []string
	record := func(s string) {
		mu.Lock()
		defer mu.Unlock()
		written = append(written, s)
	}
	writing := make(chan struct{})
	release := make(chan struct{})
	agg := newAggregator(clock, accessWindow,
		func(k mainKey) mainKey { return k }, func(k mainKey) mainKey { return k },
		func(k mainKey, n int, overflow bool) {
			close(writing)
			<-release
			record("summary")
		})
	defer agg.close()
	key := mainKey{text: "x"}
	agg.event(key, func() { record("first") })
	agg.event(key, func() { t.Error("a second event was written") })

	go clock.Advance(10 * time.Second)
	<-writing
	// The window is over, and its summary is being written.
	next := make(chan struct{})
	go func() {
		agg.event(key, func() { record("first of the next window") })
		close(next)
	}()
	select {
	case <-next:
		t.Fatal("the event of the next window was written during the summary")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	select {
	case <-next:
	case <-time.After(5 * time.Second):
		t.Fatal("the event was not written after the summary")
	}
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"first", "summary", "first of the next window"}; !slices.Equal(written, want) {
		t.Errorf("written = %q, want %q", written, want)
	}
}

// The length of the frame in a message from HTTP/2 is not part of what tells
// events apart, so that the messages of one failure that differ in it are one
// event, in the main log of the agent's link and in the access log.
func TestGoAwayLinesThatDifferInTheFrameLengthAreOneEvent(t *testing.T) {
	l, stderr, clock := aggregated(t, accessOn)
	main := l.MainErrorLog()
	for _, n := range []int{19, 23, 40, 8} {
		main.Printf("http2: received GOAWAY [FrameHeader GOAWAY len=%d], starting graceful shutdown", n)
	}
	got := lines(stderr)
	if len(got) != 1 || !strings.Contains(got[0], "[debug] http2: received GOAWAY [FrameHeader GOAWAY len=19], starting graceful shutdown") || strings.Contains(got[0], "route=") {
		t.Fatalf("main log lines = %q, want the first, in the main log", got)
	}
	access := l.ErrorLogFor("(agent)")
	for _, n := range []int{19, 23, 40, 8} {
		access.Printf("http2: received GOAWAY [FrameHeader GOAWAY len=%d], starting graceful shutdown", n)
	}
	got = lines(stderr)[1:]
	if len(got) != 1 || !strings.Contains(got[0], "route=(agent) error=\"http2: received GOAWAY [FrameHeader GOAWAY len=19]") {
		t.Fatalf("access lines = %q, want the first, in the access log", got)
	}
	clock.Advance(10 * time.Second)
	got = lines(stderr)[2:]
	if len(got) != 2 || !strings.HasSuffix(got[0], "(3 more events happened)") || !strings.HasSuffix(got[1], "(3 more events happened)") {
		t.Errorf("summaries = %q", got)
	}
}
