package logging

import (
	"errors"
	"log/slog"

	"http-proxy/internal/configfile"
)

// Settings is the "log" object of the configuration file. Every field is
// optional.
type Settings struct {
	Level  *string         `json:"level"`
	File   *string         `json:"file"`
	Access *AccessSettings `json:"access"`
}

// AccessSettings is the "log.access" object.
type AccessSettings struct {
	Enabled *bool   `json:"enabled"`
	File    *string `json:"file"`
}

// Config is a validated "log" object.
type Config struct {
	// Level is the least severe level written to the main log.
	Level slog.Level
	// File is the main log, as a path resolved against the configuration
	// file. Empty means standard error.
	File string
	// Access configures the access log.
	Access AccessConfig
}

// AccessConfig is the validated "log.access" object.
type AccessConfig struct {
	// Enabled turns access log lines on. It can change on reload.
	Enabled bool
	// File is the access log. Empty means standard error.
	File string
}

// DefaultLevel is the level used when "log.level" is not set.
const DefaultLevel = slog.LevelInfo

// Parse validates the "log" object of the configuration file at configPath.
// A nil s selects the defaults. Errors name the offending field, starting
// with "log", and do not include the path of the configuration file.
func Parse(s *Settings, configPath string) (Config, error) {
	cfg := Config{Level: DefaultLevel}
	if s == nil {
		return cfg, nil
	}
	if s.Level != nil {
		level, ok := parseLevel(*s.Level)
		if !ok {
			return Config{}, errors.New(`log.level: must be one of "error", "warn", "info", or "debug"`)
		}
		cfg.Level = level
	}
	var err error
	if cfg.File, err = parseFile("log.file", s.File, configPath); err != nil {
		return Config{}, err
	}
	if a := s.Access; a != nil {
		cfg.Access.Enabled = a.Enabled != nil && *a.Enabled
		if cfg.Access.File, err = parseFile("log.access.file", a.File, configPath); err != nil {
			return Config{}, err
		}
	}
	return cfg, nil
}

func parseFile(field string, file *string, configPath string) (string, error) {
	if file == nil {
		return "", nil
	}
	if *file == "" {
		return "", errors.New(field + ": must not be empty")
	}
	return configfile.Resolve(configPath, *file), nil
}

func parseLevel(name string) (slog.Level, bool) {
	switch name {
	case "error":
		return slog.LevelError, true
	case "warn":
		return slog.LevelWarn, true
	case "info":
		return slog.LevelInfo, true
	case "debug":
		return slog.LevelDebug, true
	}
	return 0, false
}

func levelName(level slog.Level) string {
	switch {
	case level >= slog.LevelError:
		return "error"
	case level >= slog.LevelWarn:
		return "warn"
	case level >= slog.LevelInfo:
		return "info"
	default:
		return "debug"
	}
}

// LogWarnings logs warnings about the access log configuration.
func (c Config) LogWarnings(log *Logger) {
	if !c.Access.Enabled {
		log.Warnf("log.access.enabled is false, so access logs (including request and authentication failures) are not written")
		return
	}
	if c.Access.File == "" {
		log.Warnf("log.access.file is not set, so access logs are written to stderr")
	}
}
