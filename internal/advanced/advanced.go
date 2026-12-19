// Package advanced parses and validates the optional "advanced" object, which
// holds the tuning keys that most configurations never set. The object is
// made of groups, such as "listeners". Every group and every key is optional,
// and each program accepts only the groups that apply to it: any other group
// is an unknown key. All programs share this package, so a key has the same
// name, default, and validation everywhere.
//
// To add a group, define its raw type and its parsed type, register it in
// groups with a Group bit, and add the bit to the programs that accept it.
package advanced

import (
	"encoding/json"
	"fmt"
	"reflect"

	"http-proxy/internal/configfile"
	"http-proxy/internal/logging"
)

// Field is the path of the object in the configuration file.
const Field = "advanced"

// Group is a set of the groups that a program accepts.
type Group uint

const (
	// Listeners are the timeouts of the HTTP servers that accept clients
	// and agents.
	Listeners Group = 1 << iota
	// Targets are the limits on reaching the destination of a request.
	Targets
	// Upstreams are the shared HTTP/2 connections to upstream proxies.
	Upstreams
	// AgentLink is the HTTP/2 connection between a reverse proxy and an agent,
	// for the agent.
	AgentLink
	// ReverseAgentLink is the same connection for the reverse proxy. The group
	// has the key and the settings of AgentLink, and those that only the
	// reverse proxy has. A program accepts one of the two.
	ReverseAgentLink
	// TCP is the tuning of every TCP connection.
	TCP
)

// Config is the validated "advanced" object. The settings of a group that the
// program does not accept stay zero.
type Config struct {
	Listeners ListenersConfig
	Targets   TargetsConfig
	Upstreams UpstreamsConfig
	AgentLink AgentLinkConfig
	TCP       TCPConfig
}

// groupDef describes one group: its key, the type its object decodes into,
// and how it is validated into a Config.
type groupDef struct {
	key   string
	bit   Group
	raw   reflect.Type
	parse func(cfg *Config, raw any) error
	// check returns the error for a setting that changed but needs a restart.
	// It is nil for a group whose settings all apply on reload.
	check func(old, cfg *Config) error
	// warn logs the settings that changed and apply only later. It is nil
	// for a group with no such settings.
	warn func(log *logging.Logger, old, cfg *Config)
}

// define builds the definition of a group whose object decodes into T. The
// parse function receives nil when the group is absent from the file, and then
// returns the defaults.
func define[T any](key string, bit Group, parse func(cfg *Config, raw *T) error, check func(old, cfg *Config) error, warn func(log *logging.Logger, old, cfg *Config)) groupDef {
	return groupDef{
		key: key, bit: bit, raw: reflect.TypeFor[T](),
		parse: func(cfg *Config, raw any) error {
			t, _ := raw.(*T)
			return parse(cfg, t)
		},
		check: check, warn: warn,
	}
}

// groups lists every group in the order they appear in the examples.
var groups = []groupDef{
	define("listeners", Listeners, parseListeners, checkListeners, warnListeners),
	define("targets", Targets, parseTargets, nil, nil),
	define("upstreams", Upstreams, parseUpstreams, nil, nil),
	define("agent_link", AgentLink, parseAgentLink, nil, nil),
	define("agent_link", ReverseAgentLink, parseReverseAgentLink, nil, nil),
	define("tcp", TCP, parseTCP, nil, warnTCP),
}

// SettingsType returns the type that the "advanced" object of a program that
// accepts the given groups decodes into. Tests use it to check the examples.
func SettingsType(accepted Group) reflect.Type {
	var fields []reflect.StructField
	for _, g := range groups {
		if accepted&g.bit == 0 {
			continue
		}
		fields = append(fields, reflect.StructField{
			Name: exported(g.key),
			Type: reflect.PointerTo(g.raw),
			Tag:  reflect.StructTag(fmt.Sprintf(`json:%q`, g.key)),
		})
	}
	return reflect.StructOf(fields)
}

// exported turns a key such as "agent_link" into a Go field name.
func exported(key string) string {
	return "G_" + key
}

// Parse validates the "advanced" object in data, which is nil when the file
// has none. Only the groups in accepted are allowed.
func Parse(data json.RawMessage, accepted Group) (Config, error) {
	var cfg Config
	target := reflect.New(SettingsType(accepted))
	if len(data) > 0 {
		if err := configfile.Decode(data, Field, target.Interface()); err != nil {
			return Config{}, err
		}
	}
	values := target.Elem()
	for _, g := range groups {
		if accepted&g.bit == 0 {
			continue
		}
		raw := values.FieldByName(exported(g.key)).Interface()
		if err := g.parse(&cfg, raw); err != nil {
			return Config{}, err
		}
	}
	return cfg, nil
}

// CheckReload returns an error if cfg changes a setting that cannot change
// while the program runs. The error is worded like those of the other keys
// that need a restart.
func CheckReload(old, cfg Config) error {
	for _, g := range groups {
		if g.check == nil {
			continue
		}
		if err := g.check(&old, &cfg); err != nil {
			return err
		}
	}
	return nil
}

// WarnReload logs a warning for each setting that cfg changes and that applies
// only to connections made after the reload.
func WarnReload(log *logging.Logger, old, cfg Config) {
	for _, g := range groups {
		if g.warn != nil {
			g.warn(log, &old, &cfg)
		}
	}
}

// changedRestart returns the error for a setting that needs a restart to
// change, or nil if it did not change. What is the setting in words, such as
// "the header timeout".
func changedRestart[T comparable](field, what string, old, cur T) error {
	if old == cur {
		return nil
	}
	return fmt.Errorf("%s: changing %s requires a restart", field, what)
}

// warnChanged logs a warning if a setting that applies to later connections
// changed. Later says whose connections, such as "connections accepted
// afterwards".
func warnChanged[T comparable](log *logging.Logger, field, later string, old, cur T) {
	if old != cur {
		log.Warnf("%s changed; the new value applies to %s", field, later)
	}
}
