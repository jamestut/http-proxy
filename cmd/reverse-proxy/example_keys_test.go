package main

import (
	"reflect"
	"testing"

	"http-proxy/internal/advanced"
	"http-proxy/internal/configfile/configtest"
	"http-proxy/internal/proxy"
)

// TestExampleHasEveryKey checks that the example shows every key the program
// accepts, live or commented out.
func TestExampleHasEveryKey(t *testing.T) {
	keys := configtest.CheckExample(t, "../../examples/reverse-proxy.example.jsonc",
		reflect.TypeFor[fileConfig](),
		map[string]reflect.Type{
			"proxy":    reflect.TypeFor[proxy.Settings](),
			"advanced": advanced.SettingsType(advancedGroups),
		},
		map[string]string{
			// Agents connect to the reverse proxy and are identified by
			// their upstream credentials, so an upstream has no address
			// to connect to and no CA to verify it with.
			"proxy.upstreams.*.host": "is not supported by the reverse proxy",
			"proxy.upstreams.*.ca":   "is not supported by the reverse proxy",
			"proxy.upstreams.*.h2c":  "is not supported by the reverse proxy",
		})
	t.Logf("keys: %q", configtest.Sorted(keys))
}

// TestExampleLoadsUncommented checks that the keys the example has commented
// out are valid where they stand: with every commented-out line uncommented,
// and the files it names generated, the program loads the example.
func TestExampleLoadsUncommented(t *testing.T) {
	path := configtest.WriteUncommented(t, "../../examples/reverse-proxy.example.jsonc", t.TempDir())
	if _, err := loadConfig(path); err != nil {
		t.Fatal(err)
	}
}
