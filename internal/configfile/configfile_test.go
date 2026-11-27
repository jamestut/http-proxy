package configfile

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestDecodeErrors(t *testing.T) {
	type inner struct {
		Port int `json:"port"`
	}
	type root struct {
		Name  string            `json:"name"`
		Inner inner             `json:"inner"`
		Items []inner           `json:"items"`
		Named map[string]*inner `json:"named"`
		Raw   json.RawMessage   `json:"raw"`
	}
	for _, tc := range []struct{ field, data, want string }{
		{"", ``, "must contain a JSON object"},
		{"proxy", ``, "proxy: is required"},
		{"proxy", `null`, "proxy: must be a JSON object"},
		{"proxy", `[]`, "proxy: must be a JSON object"},
		{"", `{"name":"a"} {}`, "must contain exactly one JSON object"},
		{"", "{\n\"name\": 1}", "name: must be a string, not a number"},
		{"proxy", `{"inner":{"port":"80"}}`, "proxy.inner.port: must be a number, not a string"},
		{"proxy", `{"other":1}`, `proxy: unknown field "other"`},
		{"", `{"other":1}`, `unknown field "other"`},
		{"proxy", `{"inner":{"other":1}}`, `proxy.inner: unknown field "other"`},
		{"", `{"inner":{"other":1}}`, `inner: unknown field "other"`},
		{"proxy", `{"items":[{"port":1},{"other":1}]}`, `proxy.items[1]: unknown field "other"`},
		{"proxy", `{"items":[{"port":1},{"port":"80"}]}`, "proxy.items[1].port: must be a number, not a string"},
		{"proxy", `{"named":{"a":{"other":1}}}`, `proxy.named.a: unknown field "other"`},
		{"proxy", `{"named":{"my office":{"port":true}}}`, `proxy.named["my office"].port: must be a number, not a boolean`},
		{"proxy", `{"named":{"a":null,"b":{"other":1}}}`, `proxy.named.b: unknown field "other"`},
		{"proxy", `{"raw":{"anything":1},"inner":{"other":1}}`, `proxy.inner: unknown field "other"`},
		{"proxy", `{"Name":"a","inner":{"Port":1,"other":1}}`, `proxy.inner: unknown field "other"`},
		{"proxy", `{"inner":{"other":1},"name":1}`, `proxy.inner: unknown field "other"`},
		{"proxy", `{"name":1,"inner":{"other":1}}`, "proxy.name: must be a string, not a number"},
		{"", "{\n  \"name\": }", "invalid JSON at line 2, column 11: "},
		{"", `{"name":`, "invalid JSON: unexpected end of file"},
		{"", "{\"name\":\"\xff\"}", "contains invalid UTF-8"},
		{"", `{"name":"\ud800"}`, "contains an unpaired Unicode surrogate escape"},
	} {
		var v root
		err := Decode([]byte(tc.data), tc.field, &v)
		if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
			t.Errorf("Decode(%q, %q) error = %v, want prefix %q", tc.field, tc.data, err, tc.want)
		}
	}
}

func TestKey(t *testing.T) {
	for _, tc := range []struct{ name, want string }{
		{"office", "proxy.upstreams.office"},
		{"my-office_2", "proxy.upstreams.my-office_2"},
		{"10.0.0.0/8", `proxy.upstreams["10.0.0.0/8"]`},
		{"my office", `proxy.upstreams["my office"]`},
	} {
		if got := Key("proxy.upstreams", tc.name); got != tc.want {
			t.Errorf("Key(%q) = %s, want %s", tc.name, got, tc.want)
		}
	}
}

func TestListenAddress(t *testing.T) {
	for _, tc := range []struct{ value, want string }{
		{"", "127.0.0.1:8080"},
		{":8080", ":8080"},
		{"0.0.0.0:80", "0.0.0.0:80"},
		{"[0:0:0:0:0:0:0:1]:80", "[::1]:80"},
		{"localhost:80", "localhost:80"},
	} {
		got, err := ListenAddress("listen", tc.value, "127.0.0.1:8080")
		if err != nil || got != tc.want {
			t.Errorf("ListenAddress(%q) = %q, %v, want %q", tc.value, got, err, tc.want)
		}
	}
	for _, value := range []string{"127.0.0.1", "::1:80", "host:0", "host:65536", "host:http"} {
		if _, err := ListenAddress("listen", value, ""); err == nil || !strings.HasPrefix(err.Error(), "listen: ") {
			t.Errorf("ListenAddress(%q) error = %v", value, err)
		}
	}
}

func TestDuration(t *testing.T) {
	if d, err := Duration("x", "", time.Second); err != nil || d != time.Second {
		t.Errorf("default = %v, %v", d, err)
	}
	if d, err := Duration("x", "1m", time.Second); err != nil || d != time.Minute {
		t.Errorf("1m = %v, %v", d, err)
	}
	for _, value := range []string{"0s", "-1s", "5"} {
		if _, err := Duration("agent.ping_idle", value, time.Second); err == nil || !strings.HasPrefix(err.Error(), `agent.ping_idle: must be a positive duration such as "5s"`) {
			t.Errorf("Duration(%q) error = %v", value, err)
		}
	}
}
