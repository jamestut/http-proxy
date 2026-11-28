package configtest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type entry struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

type common struct {
	Shared string `json:"shared"`
	Plain  string
}

type inner struct {
	Name    string           `json:"name"`
	Items   []entry          `json:"items"`
	Named   map[string]entry `json:"named"`
	Ignored string           `json:"-"`
	hidden  string
}

type root struct {
	Top   *inner          `json:"top"`
	Rest  json.RawMessage `json:"rest"`
	Extra string          `json:"extra,omitempty"`
	common
}

func TestKeys(t *testing.T) {
	keys, err := Keys(reflect.TypeFor[root](), map[string]reflect.Type{"rest": reflect.TypeFor[inner]()})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, key := range keys {
		got = append(got, key.String())
	}
	want := []string{
		"top", "top.name", "top.items", "top.items[].host", "top.items[].port", "top.named", "top.named.*.host", "top.named.*.port",
		"rest", "rest.name", "rest.items", "rest.items[].host", "rest.items[].port", "rest.named", "rest.named.*.host", "rest.named.*.port",
		"extra",
		// The fields of an embedded struct belong to the struct around it,
		// and a field without a tag is named like the field.
		"shared", "Plain",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("keys = %q, want %q", got, want)
	}
	if _, err := Keys(reflect.TypeFor[root](), nil); err == nil {
		t.Error("Keys without the type of a RawMessage field succeeded")
	}
	if _, err := Keys(reflect.TypeFor[root](), map[string]reflect.Type{"rest": reflect.TypeFor[inner](), "top": reflect.TypeFor[inner]()}); err == nil {
		t.Error("Keys with a type for a field that is not a RawMessage succeeded")
	}
}

const section = `{"name": "a", "items": [{"host": "h", "port": 1}], "named": {"x": {"host": "h", "port": 2}}}`

func checkExample(t *testing.T, content string, rejected map[string]string) ([]string, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "example.jsonc")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	_, missing, err := Check(path, reflect.TypeFor[root](), map[string]reflect.Type{"rest": reflect.TypeFor[inner]()}, rejected)
	return Sorted(missing), err
}

func TestCheck(t *testing.T) {
	// base has every key except extra, which each case supplies or not.
	base := func(extra string) string {
		return "{\n  \"top\": " + section + ",\n  \"rest\": " + section + ",\n  \"shared\": \"s\", \"Plain\": \"p\",\n" + extra + "\n  \"unrelated\": 1\n}"
	}
	for _, tc := range []struct {
		name, content string
		want          []string
	}{
		{"live", base(`"extra": "e",`), nil},
		{"absent", base(``), []string{"extra"}},
		{"commented out", base("// Optional. Default: none.\n  // \"extra\": \"e\","), nil},
		{"commented out with no space", base(`//"extra": "e",`), nil},
		{"commented out object over several lines", base("// \"extra\": {\n  //   \"a\": 1\n  // },"), nil},
		{"prose that names the key", base("// Set \"extra\": here\n// or \"extra\":"), []string{"extra"}},
		{"block comment", base(`/* "extra": "e", */`), []string{"extra"}},
		{"names in strings are no comments", base(`"s": "// \"extra\": 1",`), []string{"extra"}},
	} {
		got, err := checkExample(t, tc.content, nil)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: missing %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestCheckFullPaths checks that a commented-out key counts only where it is:
// the same name elsewhere does not stand in for it.
func TestCheckFullPaths(t *testing.T) {
	content := `{
  "top": {"name": "a", "items": [{"host": "h", "port": 1}], "named": {"x": {"port": 2}}},
  // "extra": {
  //   "host": "h"
  // },
  "rest": ` + section + `,
  "shared": "s", "Plain": "p"
}`
	got, err := checkExample(t, content, nil)
	if err != nil {
		t.Fatal(err)
	}
	// "host" is commented out under "extra", which is not where it belongs.
	if want := []string{"top.named.*.host"}; !reflect.DeepEqual(got, want) {
		t.Errorf("missing %q, want %q", got, want)
	}
}

func TestCheckRejectedAndInvalid(t *testing.T) {
	full := "{\"top\": " + section + ", \"rest\": " + section + ", \"shared\": \"s\", \"Plain\": \"p\"}"
	if missing, err := checkExample(t, full, map[string]string{"extra": "reason"}); err != nil || len(missing) != 0 {
		t.Errorf("rejected key: missing %q, error %v", missing, err)
	}
	if _, err := checkExample(t, full, map[string]string{"bogus": "reason"}); err == nil {
		t.Error("a rejected key that is not a key was accepted")
	}
	// A commented-out line that is not valid once uncommented is an error,
	// such as a member without the comma that separates it from the next.
	invalid := strings.Replace(full, `, "shared"`, ",\n// \"extra\": \"e\"\n\"shared\"", 1)
	if _, err := checkExample(t, invalid, nil); err == nil || !strings.Contains(err.Error(), "uncommented") {
		t.Errorf("error = %v, want one about the uncommented text", err)
	}
}

func TestUncomment(t *testing.T) {
	in := "{\n  // prose \"x\": 1\n  // \"a\": 1,\n  //\"b\": {\n  //   \"c\": [\n  //   ]\n  // },\n\t// \"d\": 2\n  /* \"e\": 3 */\n}\n"
	want := "{\n  // prose \"x\": 1\n     \"a\": 1,\n    \"b\": {\n       \"c\": [\n       ]\n     },\n\t   \"d\": 2\n  /* \"e\": 3 */\n}\n"
	if got := string(Uncomment([]byte(in))); got != want {
		t.Errorf("Uncomment = %q, want %q", got, want)
	}
}

func TestWriteUncommented(t *testing.T) {
	dir := t.TempDir()
	example := filepath.Join(dir, "example.jsonc")
	content := "{\n  // \"cert\": \"a.crt\",\n  \"list\": [\"b.pem\", \"c.txt\"],\n  // \"key\": \"sub.key\"\n}"
	if err := os.WriteFile(example, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	// The last member has no comma, which is fine when it is the last.
	path := WriteUncommented(t, example, out)
	if filepath.Dir(path) != out {
		t.Errorf("config written to %s", path)
	}
	for _, name := range []string{"a.crt", "b.pem"} {
		if data, err := os.ReadFile(filepath.Join(out, name)); err != nil || !strings.Contains(string(data), "BEGIN CERTIFICATE") {
			t.Errorf("%s = %q, %v", name, data, err)
		}
	}
	if _, err := os.Stat(filepath.Join(out, "c.txt")); err == nil {
		t.Error("c.txt was written")
	}
}
