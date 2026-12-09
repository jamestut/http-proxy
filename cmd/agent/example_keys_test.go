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
	keys := configtest.CheckExample(t, "../../examples/agent.example.jsonc",
		reflect.TypeFor[fileConfig](),
		map[string]reflect.Type{
			"proxy":    reflect.TypeFor[proxy.Settings](),
			"advanced": advanced.SettingsType(advancedGroups),
		},
		map[string]string{
			// The agent has no proxy clients to authenticate.
			"proxy.auth":                        "is not supported by the agent",
			"proxy.auth.type":                   "is not supported by the agent",
			"proxy.auth.credentials":            "is not supported by the agent",
			"proxy.auth.credentials[].username": "is not supported by the agent",
			"proxy.auth.credentials[].password": "is not supported by the agent",
			"proxy.auth.credentials[].routes":   "is not supported by the agent",
			// Route sets are chosen by the credentials of proxy clients.
			"proxy.route_sets":                               "is not supported by the agent",
			"proxy.route_sets.*.defaults":                    "is not supported by the agent",
			"proxy.route_sets.*.defaults.ip":                 "is not supported by the agent",
			"proxy.route_sets.*.defaults.domain":             "is not supported by the agent",
			"proxy.route_sets.*.defaults.unqualified_domain": "is not supported by the agent",
			"proxy.route_sets.*.ip":                          "is not supported by the agent",
			"proxy.route_sets.*.domain":                      "is not supported by the agent",
			// The agent has no proxy listener to serve TLS on. Only an
			// empty "tls" object passes validation, and it does nothing.
			"proxy.tls":      "is not supported by the agent",
			"proxy.tls.cert": "is not supported by the agent",
			"proxy.tls.key":  "is not supported by the agent",
			// Plain HTTP requests reach the agent only inside tunnels.
			"proxy.loop_detection": "is not supported by the agent",
		})
	t.Logf("keys: %q", configtest.Sorted(keys))
}

// TestExampleLoadsUncommented checks that the keys the example has commented
// out are valid where they stand: with every commented-out line uncommented,
// and the files it names generated, the program loads the example.
func TestExampleLoadsUncommented(t *testing.T) {
	path := configtest.WriteUncommented(t, "../../examples/agent.example.jsonc", t.TempDir())
	if _, err := loadConfig(path); err != nil {
		t.Fatal(err)
	}
}
