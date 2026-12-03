package advanced

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"http-proxy/internal/logging"
)

func TestBufferDefaultsAndLimits(t *testing.T) {
	got := []int{DefaultPendingBuffer, DefaultStreamBuffer, DefaultConnectionBuffer, MinPendingBuffer, MinStreamBuffer, MinConnectionBuffer, MaxBuffer}
	want := []int{128, 1024, 1024, 96, 64, 64, 2097151}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("constants = %v, want %v", got, want)
		}
	}
}

func TestBufferParse(t *testing.T) {
	for _, tc := range []struct {
		name, listeners             string
		pending, stream, connection int
	}{
		{"defaults", `{}`, 128, 1024, 1024},
		{"null is absent", `{"pending_buffer": null, "stream_buffer": null, "connection_buffer": null}`, 128, 1024, 1024},
		{"all set", `{"pending_buffer": 200, "stream_buffer": 300, "connection_buffer": 400}`, 200, 300, 400},
		{"smallest", `{"pending_buffer": 96, "stream_buffer": 64, "connection_buffer": 64}`, 96, 64, 64},
		{"largest", `{"pending_buffer": 2097151, "stream_buffer": 2097151, "connection_buffer": 2097151}`, 2097151, 2097151, 2097151},
		{"widest apart", `{"stream_buffer": 64, "connection_buffer": 2097151}`, 128, 64, 2097151},
		{"stream equals connection", `{"stream_buffer": 4096, "connection_buffer": 4096}`, 128, 4096, 4096},
		{"smallest stream alone", `{"stream_buffer": 64}`, 128, 64, 1024},
		{"stream alone at the default connection", `{"stream_buffer": 1024}`, 128, 1024, 1024},
		{"connection alone at the default stream", `{"connection_buffer": 1024}`, 128, 1024, 1024},
		{"largest connection alone", `{"connection_buffer": 2097151}`, 128, 1024, 2097151},
		// pending_buffer is not related to the windows.
		{"pending below the windows", `{"pending_buffer": 96, "stream_buffer": 2097151, "connection_buffer": 2097151}`, 96, 2097151, 2097151},
		{"pending above the windows", `{"pending_buffer": 2097151, "stream_buffer": 64, "connection_buffer": 64}`, 2097151, 64, 64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := parse(t, `{"listeners": `+tc.listeners+`}`, Listeners)
			if err != nil {
				t.Fatal(err)
			}
			if l := cfg.Listeners; l.PendingBuffer != tc.pending || l.StreamBuffer != tc.stream || l.ConnectionBuffer != tc.connection {
				t.Errorf("buffers = %d, %d, %d; want %d, %d, %d", l.PendingBuffer, l.StreamBuffer, l.ConnectionBuffer, tc.pending, tc.stream, tc.connection)
			}
		})
	}
}

func TestBufferParseErrors(t *testing.T) {
	type testCase struct{ listeners, want string }
	var cases []testCase
	for _, b := range []struct{ key, below, minimum string }{
		{"pending_buffer", "95", "96"},
		{"stream_buffer", "63", "64"},
		{"connection_buffer", "63", "64"},
	} {
		set := func(value, problem string) {
			cases = append(cases, testCase{`{"` + b.key + `": ` + value + `}`, "advanced.listeners." + b.key + ": " + problem})
		}
		set("0", "must be a number greater than 0, not 0")
		set("-1", "must be a number greater than 0, not -1")
		set("1", "must be at least "+b.minimum+" KiB, not 1")
		set(b.below, "must be at least "+b.minimum+" KiB, not "+b.below)
		set("2097152", "must not be more than 2097151 KiB, not 2097152")
		set("9223372036854775807", "must not be more than 2097151 KiB, not 9223372036854775807")
		set("100.5", "must be a whole number, not 100.5")
		set(`"128"`, "must be a number, not a string")
		set("true", "must be a number, not a boolean")
	}
	const above = "advanced.listeners.stream_buffer: must not be more than connection_buffer, but is "
	cases = append(cases,
		testCase{`{"stream_buffer": 200, "connection_buffer": 100}`, above + "200 KiB and 100 KiB"},
		testCase{`{"stream_buffer": 65, "connection_buffer": 64}`, above + "65 KiB and 64 KiB"},
		testCase{`{"stream_buffer": 2097151, "connection_buffer": 2097150}`, above + "2097151 KiB and 2097150 KiB"},
		// Only one of the two is set, and the other has its default.
		testCase{`{"stream_buffer": 2048}`, above + "2048 KiB and 1024 KiB"},
		testCase{`{"stream_buffer": 1025}`, above + "1025 KiB and 1024 KiB"},
		testCase{`{"connection_buffer": 512}`, above + "1024 KiB and 512 KiB"},
		testCase{`{"connection_buffer": 1023}`, above + "1024 KiB and 1023 KiB"},
		testCase{`{"connection_buffer": 64}`, above + "1024 KiB and 64 KiB"},
		// A value out of its own range is reported before the two are compared.
		testCase{`{"stream_buffer": 2097152}`, "advanced.listeners.stream_buffer: must not be more than 2097151 KiB, not 2097152"},
		testCase{`{"connection_buffer": 1}`, "advanced.listeners.connection_buffer: must be at least 64 KiB, not 1"},
	)
	for _, tc := range cases {
		_, err := parse(t, `{"listeners": `+tc.listeners+`}`, Listeners)
		if err == nil || err.Error() != tc.want {
			t.Errorf("%s: error = %v, want %q", tc.listeners, err, tc.want)
		}
	}
}

// TestBufferKeysBelongToListeners checks that a program without the listeners
// group, and every other group, rejects the keys.
func TestBufferKeysBelongToListeners(t *testing.T) {
	const others = Targets | Upstreams | AgentLink | TCP
	for _, key := range []string{"pending_buffer", "stream_buffer", "connection_buffer"} {
		for raw, want := range map[string]string{
			`{"listeners": {"` + key + `": 128}}`:  `advanced: unknown field "listeners"`,
			`{"agent_link": {"` + key + `": 128}}`: `advanced.agent_link: unknown field "` + key + `"`,
			`{"upstreams": {"` + key + `": 128}}`:  `advanced.upstreams: unknown field "` + key + `"`,
			`{"tcp": {"` + key + `": 128}}`:        `advanced.tcp: unknown field "` + key + `"`,
			`{"` + key + `": 128}`:                 `advanced: unknown field "` + key + `"`,
		} {
			if _, err := parse(t, raw, others); err == nil || err.Error() != want {
				t.Errorf("%s: error = %v, want %q", raw, err, want)
			}
		}
	}
	cfg, err := parse(t, `{}`, others)
	if err != nil || cfg.Listeners != (ListenersConfig{}) {
		t.Errorf("a program without the group has listener settings: %+v, %v", cfg.Listeners, err)
	}
}

func TestBufferCheckReload(t *testing.T) {
	load := func(listeners string) Config {
		t.Helper()
		cfg, err := parse(t, `{"listeners": `+listeners+`}`, Listeners)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	const stream = "advanced.listeners.stream_buffer: changing the stream buffer requires a restart"
	const connection = "advanced.listeners.connection_buffer: changing the connection buffer requires a restart"
	for _, tc := range []struct{ old, new, want string }{
		{`{}`, `{"pending_buffer": 96}`, ""},
		{`{"pending_buffer": 2097151}`, `{}`, ""},
		// Writing out a default changes nothing.
		{`{}`, `{"pending_buffer": 128, "stream_buffer": 1024, "connection_buffer": 1024}`, ""},
		{`{"stream_buffer": 1024, "connection_buffer": 1024}`, `{}`, ""},
		{`{}`, `{"stream_buffer": 1023}`, stream},
		{`{}`, `{"connection_buffer": 1025}`, connection},
		{`{"stream_buffer": 64}`, `{}`, stream},
		{`{"connection_buffer": 2048}`, `{}`, connection},
		{`{}`, `{"stream_buffer": 2048, "connection_buffer": 4096}`, stream},
		{`{}`, `{"pending_buffer": 96, "connection_buffer": 4096}`, connection},
	} {
		err := CheckReload(load(tc.old), load(tc.new))
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || err.Error() != tc.want) {
			t.Errorf("%s -> %s: error = %v, want %q", tc.old, tc.new, err, tc.want)
		}
	}
}

func TestBufferWarnReload(t *testing.T) {
	file := filepath.Join(t.TempDir(), "main.log")
	log, err := logging.Open(logging.Config{Level: slog.LevelInfo, File: file}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	old, _ := parse(t, ``, Listeners)
	changed := old
	changed.Listeners.PendingBuffer = 96
	WarnReload(log, old, changed)
	data, _ := os.ReadFile(file)
	const want = " [warn] advanced.listeners.pending_buffer changed; the new value applies to connections accepted afterwards"
	if lines := strings.Split(strings.TrimSpace(string(data)), "\n"); len(lines) != 1 || !strings.HasSuffix(lines[0], want) {
		t.Errorf("log = %q", data)
	}
	before := len(data)
	WarnReload(log, changed, changed)
	if data, _ = os.ReadFile(file); len(data) != before {
		t.Errorf("an unchanged pending_buffer logged %q", data[before:])
	}
}
