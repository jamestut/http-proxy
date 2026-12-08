package configfile

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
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

func TestSeconds(t *testing.T) {
	ptr := func(n int) *int { return &n }
	if d, err := Seconds("x", nil, time.Second); err != nil || d != time.Second {
		t.Errorf("default = %v, %v", d, err)
	}
	for _, tc := range []struct {
		value int
		want  time.Duration
	}{
		{1, time.Second},
		{90, 90 * time.Second},
		{int(math.MaxInt64 / time.Second), time.Duration(math.MaxInt64/time.Second) * time.Second},
	} {
		if d, err := Seconds("x", ptr(tc.value), time.Hour); err != nil || d != tc.want {
			t.Errorf("Seconds(%d) = %v, %v; want %v", tc.value, d, err, tc.want)
		}
	}
	for _, value := range []int{0, -1} {
		want := fmt.Sprintf("agent.ping_idle: must be a number of seconds greater than 0, not %d", value)
		if _, err := Seconds("agent.ping_idle", ptr(value), time.Second); err == nil || err.Error() != want {
			t.Errorf("Seconds(%d) error = %v, want %q", value, err, want)
		}
	}
	for _, value := range []int{int(math.MaxInt64/time.Second) + 1, math.MaxInt} {
		if _, err := Seconds("agent.ping_idle", ptr(value), time.Second); err == nil || err.Error() != "agent.ping_idle: is too large" {
			t.Errorf("Seconds(%d) error = %v, want too large", value, err)
		}
	}
}

func TestDecodeSecondsType(t *testing.T) {
	type section struct {
		Delay *int `json:"delay"`
	}
	for _, tc := range []struct{ data, want string }{
		{`{"delay":"30s"}`, "delay: must be a number, not a string"},
		{`{"delay":1.5}`, "delay: must be a whole number, not 1.5"},
		{`{"delay":99999999999999999999}`, "delay: is too large"},
		{`{"delay":true}`, "delay: must be a number, not a boolean"},
	} {
		var s section
		if err := Decode([]byte(tc.data), "", &s); err == nil || err.Error() != tc.want {
			t.Errorf("%s: error = %v, want %q", tc.data, err, tc.want)
		}
	}
}

// flag decodes itself: only "on" and "off" are valid.
type flag bool

func (f *flag) UnmarshalJSON(data []byte) error {
	switch string(data) {
	case `"on"`:
		*f = true
	case `"off"`, `null`:
		*f = false
	default:
		return errors.New("must be on or off")
	}
	return nil
}

func TestDecodeLocatesTheErrorOfATypeThatDecodesItself(t *testing.T) {
	type root struct {
		Mode  flag            `json:"mode"`
		Named map[string]flag `json:"named"`
		Items []*flag         `json:"items"`
	}
	for _, tc := range []struct{ data, want string }{
		{`{"mode":true}`, "proxy.mode: must be on or off"},
		{`{"mode":"on","named":{"a":"off","my office":1}}`, `proxy.named["my office"]: must be on or off`},
		{`{"items":["on",{}]}`, "proxy.items[1]: must be on or off"},
		{`{"mode":"on","named":{"a":null},"items":[null,"off"],"extra":1}`, `proxy: unknown field "extra"`},
	} {
		var r root
		if err := Decode([]byte(tc.data), "proxy", &r); err == nil || err.Error() != tc.want {
			t.Errorf("%s: error = %v, want %q", tc.data, err, tc.want)
		}
	}
	var r root
	if err := Decode([]byte(`{"mode":"on","named":{"a":"off","b":null},"items":["on"]}`), "proxy", &r); err != nil || !bool(r.Mode) || !bool(*r.Items[0]) {
		t.Fatalf("valid values: %+v, %v", r, err)
	}
}

func TestDecodeSkipsInterfaceTypesThatEmbedUnmarshaler(t *testing.T) {
	type root struct {
		Any  json.Unmarshaler `json:"any"`
		Mode flag             `json:"mode"`
	}
	var r root
	// The interface holds no value, so decoding into it fails, and the error
	// must be that of decoding, not a panic while locating it.
	err := Decode([]byte(`{"any":1,"mode":true}`), "proxy", &r)
	if err == nil {
		t.Fatal("decoded into a nil interface")
	}
}

type jsoncRoot struct {
	Name  string          `json:"name"`
	Host  string          `json:"host"`
	Port  int             `json:"port"`
	Items []string        `json:"items"`
	Named map[string]port `json:"named"`
	Proxy json.RawMessage `json:"proxy"`
}

type port struct {
	Port int `json:"port"`
}

func TestDecodeComments(t *testing.T) {
	for _, tc := range []struct {
		name, data string
		want       jsoncRoot
	}{
		{"line comments", "{\n// the name\n\"name\": \"a\" // trailing\n}\n", jsoncRoot{Name: "a"}},
		{"block comments", "{/* one */\"name\"/* two */:/* three */\"a\"/* four */}", jsoncRoot{Name: "a"}},
		{"multi-line block comment", "{\n/* first\nsecond\n*/\n\"name\": \"a\"}", jsoncRoot{Name: "a"}},
		{"comment at the start", "// settings\n{\"name\": \"a\"}", jsoncRoot{Name: "a"}},
		{"comment at the end", "{\"name\": \"a\"}\n// done", jsoncRoot{Name: "a"}},
		{"block comment at the start and end", "/* a */{\"name\": \"a\"}/* b */", jsoncRoot{Name: "a"}},
		{"trailing comma in object", `{"name": "a",}`, jsoncRoot{Name: "a"}},
		{"trailing comma in array", `{"items": ["a", "b",]}`, jsoncRoot{Items: []string{"a", "b"}}},
		{"trailing commas and comments", "{\n  \"items\": [\n    \"a\", // first\n    \"b\", // second\n  ],\n  \"named\": {\"x\": {\"port\": 1,},},\n}", jsoncRoot{Items: []string{"a", "b"}, Named: map[string]port{"x": {1}}}},
		{"commented out member", "{\n  // \"bogus\": 1,\n  \"name\": \"a\"\n}", jsoncRoot{Name: "a"}},
		{"URL in a string", `{"host": "http://proxy:3128"} // http://other`, jsoncRoot{Host: "http://proxy:3128"}},
		{"block comment marker in a string", `{"name": "a/*b*/c"}`, jsoncRoot{Name: "a/*b*/c"}},
		{"escaped quote before a comment marker", `{"name": "a\"//b"}`, jsoncRoot{Name: `a"//b`}},
	} {
		var got jsoncRoot
		if err := Decode([]byte(tc.data), "", &got); err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

func TestDecodeCommentsInNestedObject(t *testing.T) {
	var root jsoncRoot
	data := "{\n  // outer\n  \"proxy\": {\n    /* inner */\n    \"name\": \"nested\", // note\n    \"named\": {\"a\": {\"port\": 3,}},\n  },\n}"
	if err := Decode([]byte(data), "", &root); err != nil {
		t.Fatal(err)
	}
	var proxy jsoncRoot
	if err := Decode(root.Proxy, "proxy", &proxy); err != nil {
		t.Fatal(err)
	}
	if proxy.Name != "nested" || proxy.Named["a"].Port != 3 {
		t.Errorf("proxy = %+v", proxy)
	}
	// Decode also takes an object that still has comments, as a caller may
	// hold the text of a nested object.
	proxy = jsoncRoot{}
	if err := Decode([]byte("// inner\n{\"name\": \"x\", /* c */}"), "proxy", &proxy); err != nil || proxy.Name != "x" {
		t.Errorf("Decode = %+v, %v", proxy, err)
	}
}

func TestDecodeErrorsAfterComments(t *testing.T) {
	for _, tc := range []struct{ field, data, want string }{
		// Positions are those of the file as written.
		{"", "/* one\ntwo\nthree */ {\n\"name\": \"a\"\n\"host\": \"b\"}", "invalid JSON at line 5, column 1: invalid character '\"' after object value"},
		{"", "// c\n{ /* x */ \"name\" \"a\"}", "invalid JSON at line 2, column 18: invalid character '\"' after object name"},
		{"", "{\"name\": \"a\"} // c\n{}", "must contain exactly one JSON object"},
		{"", "{\"name\": \"a\"} {}", "must contain exactly one JSON object"},
		{"", "{\"name\": info}", "invalid JSON at line 1, column 10: invalid literal: info"},
		{"", "{\n  \"name\": }", "invalid JSON at line 2, column 11: invalid character '}' at start of value"},
		{"", "{\"name\": \"a\" \"host\": \"b\"}", "invalid JSON at line 1, column 14: invalid character '\"' after object value (expecting ',' or '}')"},
		{"", "{\"name\": \"a\"}\n/* open", "invalid JSON at line 2, column 1: comment is not closed"},
		{"", "{\"name\": \"a\"/* open", "invalid JSON at line 1, column 13: comment is not closed"},
		{"", "// c\n{\"name\":", "invalid JSON: unexpected end of file"},
		{"", "{\"name\": \"a\"", "invalid JSON: unexpected end of file"},
		{"", "{\"name\": \"a\"} //  ", "invalid JSON at line 1, column 18: invalid character '\\u2028' in line comment"},
		// Type and unknown field errors keep their full paths.
		{"proxy", "/* c\nc */ {\n\"named\": {\"office\": {\"port\": \"80\"}}}", "proxy.named.office.port: must be a number, not a string"},
		{"proxy", "// c\n{\"named\": {\"office\": {\"other\": 1}}, // c\n}", `proxy.named.office: unknown field "other"`},
		{"", "{/* c */ \"items\": [1] // c\n}", "items[0]: must be a string, not a number"},
		{"", "{\"name\": 1, // c\n}", "name: must be a string, not a number"},
		// Comments hold neither strings nor surrogates, but may not be invalid UTF-8.
		{"", "{\"name\": \"a\"} // \xff", "contains invalid UTF-8"},
		{"", "/* \xff */ {\"name\": \"a\"}", "contains invalid UTF-8"},
		{"", `{"name": "\ud800"} // ok`, "contains an unpaired Unicode surrogate escape"},
		// Files without an object.
		{"", "// nothing\n", "must contain a JSON object"},
		{"", "/* nothing */", "must contain a JSON object"},
		{"", "// a\n/* b */\n// c", "must contain a JSON object"},
		{"proxy", "// nothing", "proxy: is required"},
		{"proxy", "/* nothing */ \n", "proxy: is required"},
		{"", "// c\n[1,]", "must be a JSON object"},
		{"proxy", "// c\nnull", "proxy: must be a JSON object"},
	} {
		var v jsoncRoot
		err := Decode([]byte(tc.data), tc.field, &v)
		if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
			t.Errorf("Decode(%q, %q) error = %v, want prefix %q", tc.field, tc.data, err, tc.want)
		}
		if err != nil && strings.Contains(err.Error(), "hujson") {
			t.Errorf("Decode(%q, %q) error mentions hujson: %v", tc.field, tc.data, err)
		}
	}
}

func TestDecodeIgnoresCommentedSurrogate(t *testing.T) {
	for _, data := range []string{
		`{"name": "a"} // "\ud800`,
		`/* \ud800 */ {"name": "a"}`,
		`{"name": "a" /* " \udc00 */, "host": "b"}`,
	} {
		var v jsoncRoot
		if err := Decode([]byte(data), "", &v); err != nil || v.Name != "a" {
			t.Errorf("Decode(%q) = %+v, %v", data, v, err)
		}
	}
}

func TestLoadAcceptsCommentsInAnyFile(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"config.json", "config.jsonc", "config"} {
		path := filepath.Join(dir, name)
		data := "// settings\n{\n  \"name\": \"a\", /* x */\n  \"host\": \"http://proxy:3128\", // y\n}\n"
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		var v jsoncRoot
		if err := Load(path, &v); err != nil || v.Name != "a" || v.Host != "http://proxy:3128" {
			t.Errorf("Load(%s) = %+v, %v", name, v, err)
		}
	}
	path := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(path, []byte("{\n  \"name\": \"a\"\n  \"host\": \"b\"\n}"), 0o600); err != nil {
		t.Fatal(err)
	}
	var v jsoncRoot
	err := Load(path, &v)
	if err == nil || !strings.HasPrefix(err.Error(), "invalid JSON at line 3, column 3: ") || strings.Contains(err.Error(), "hujson") {
		t.Errorf("Load(bad) error = %v", err)
	}
}

func TestLoadMissingFileAndWrap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.jsonc")
	var v jsoncRoot
	err := Load(path, &v)
	if err == nil || strings.Contains(err.Error(), path) {
		t.Fatalf("Load error = %v, want one without the path", err)
	}
	if got, want := Wrap(path, err).Error(), "config "+path+": "+err.Error(); got != want {
		t.Errorf("Wrap = %q, want %q", got, want)
	}
}

func TestResolve(t *testing.T) {
	if got := Resolve("/etc/proxy/config.jsonc", "ca.crt"); got != "/etc/proxy/ca.crt" {
		t.Errorf("relative = %s", got)
	}
	if got := Resolve("/etc/proxy/config.jsonc", "/var/ca.crt"); got != "/var/ca.crt" {
		t.Errorf("absolute = %s", got)
	}
}

// TestDecodeNeverEchoesStrings checks that a malformed string is reported at
// the offending byte, in one line, without repeating the string, which may be
// a password.
func TestDecodeNeverEchoesStrings(t *testing.T) {
	for _, tc := range []struct{ name, data, want string }{
		{"escape error", `{"auth": {"password": "se\cret"}}`, "invalid JSON at line 1, column 27: invalid character 'c' in string escape code"},
		{"escape error after a comment", "// c\n{\"auth\": {\"password\": \"se\\cret\"}}", "invalid JSON at line 2, column 27: invalid character 'c' in string escape code"},
		{"short unicode escape", `{"password": "se\u12cret"}`, "invalid JSON at line 1, column 22: invalid character 'r' in \\u hexadecimal character escape"},
		{"raw tab", "{\"password\": \"se\tcret\"}", "invalid JSON at line 1, column 17: invalid character '\\t' in string literal"},
		{"raw newline spanning lines", "{\"auth\": {\"password\": \"se\ncret\", \"username\": \"u\"}}", "invalid JSON at line 1, column 26: invalid character '\\n' in string literal"},
		{"string ended by the next line", "{\"auth\": {\"password\": \"hunter2,\n \"username\": \"u\"}}", "invalid JSON at line 1, column 32: invalid character '\\n' in string literal"},
		{"malformed key", "{\"pass\\word\": 1}", "invalid JSON at line 1, column 8: invalid character 'w' in string escape code"},
		{"unterminated string", "{\"password\": \"hunter2", "invalid JSON: unexpected end of file"},
		{"unterminated string, more lines", "{\"password\": \"hunter2,\n\"username\": 1}\n", "invalid JSON at line 1, column 23: invalid character '\\n' in string literal"},
		{"bare word is named", "{\"password\": hunter2}", "invalid JSON at line 1, column 14: invalid literal: hunter2"},
	} {
		var v struct {
			Auth     map[string]string `json:"auth"`
			Password string            `json:"password"`
		}
		err := Decode([]byte(tc.data), "", &v)
		if err == nil || err.Error() != tc.want {
			t.Errorf("%s: error = %v, want %q", tc.name, err, tc.want)
			continue
		}
		if strings.Contains(err.Error(), "\n") {
			t.Errorf("%s: error has several lines: %q", tc.name, err)
		}
		if tc.name != "bare word is named" && (strings.Contains(err.Error(), "cret") || strings.Contains(err.Error(), "hunter2")) {
			t.Errorf("%s: error repeats the string: %q", tc.name, err)
		}
	}
}
