// Package configfile implements the JSON configuration rules shared by all
// programs: strict decoding, error wording, durations, listen addresses, and
// paths relative to the configuration file.
package configfile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Wrap prefixes an error from loading the configuration file at path.
func Wrap(path string, err error) error {
	return fmt.Errorf("config %s: %w", path, err)
}

// Load reads the configuration file at path and strictly decodes its single
// JSON object into v. Errors do not include the path; see Wrap.
func Load(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		var pathErr *fs.PathError
		if errors.As(err, &pathErr) {
			return pathErr.Err
		}
		return err
	}
	return Decode(data, "", v)
}

// Decode strictly decodes the single JSON object in data into v. Field names
// the object's location in the configuration file, such as "proxy", and
// prefixes every error. An empty field means the root of the file.
func Decode(data []byte, field string, v any) error {
	if err := decode(data, field, v); err != nil {
		var member *memberError
		if errors.As(err, &member) {
			switch {
			case member.path == "":
			case field == "":
				field = member.path
			case strings.HasPrefix(member.path, "["):
				field += member.path
			default:
				field += "." + member.path
			}
			return At(field, member.err)
		}
		return At(field, err)
	}
	return nil
}

// memberError is an error about a member nested inside the decoded object.
type memberError struct {
	path string
	err  error
}

func (e *memberError) Error() string { return e.path + ": " + e.err.Error() }

func decode(data []byte, field string, v any) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		if field == "" {
			return errors.New("must contain a JSON object")
		}
		return errors.New("is required")
	}
	if !utf8.Valid(data) {
		return errors.New("contains invalid UTF-8")
	}
	if err := validateSurrogates(data); err != nil {
		return err
	}
	if trimmed[0] != '{' {
		if err := json.Unmarshal(trimmed, new(any)); err != nil {
			return describeJSONError(data, err)
		}
		return errors.New("must be a JSON object")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(v); err != nil {
		if member := locate(data, reflect.TypeOf(v)); member != nil {
			return member
		}
		return describeJSONError(data, err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("must contain exactly one JSON object")
	}
	return nil
}

// At prefixes err with a configuration field path such as "proxy.tls".
func At(field string, err error) error {
	if field == "" {
		return err
	}
	return fmt.Errorf("%s: %w", field, err)
}

var simpleKey = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// Key returns the field path of an object member, quoting names that would
// be ambiguous in dotted form: Key("proxy.ip", "10.0.0.0/8") is
// `proxy.ip["10.0.0.0/8"]`.
func Key(parent, name string) string {
	if simpleKey.MatchString(name) {
		return parent + "." + name
	}
	return parent + "[" + strconv.Quote(name) + "]"
}

func describeJSONError(data []byte, err error) error {
	var syntax *json.SyntaxError
	if errors.As(err, &syntax) {
		line, column := position(data, syntax.Offset)
		return fmt.Errorf("invalid JSON at line %d, column %d: %s", line, column, syntax.Error())
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return errors.New("invalid JSON: unexpected end of file")
	}
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) {
		message := fmt.Errorf("must be %s, not %s", jsonType(typeErr.Type), article(typeErr.Value))
		if typeErr.Field == "" {
			return message
		}
		return &memberError{path: typeErr.Field, err: message}
	}
	if message, ok := bytes.CutPrefix([]byte(err.Error()), []byte("json: ")); ok {
		return errors.New(string(message))
	}
	return err
}

// position returns the 1-based line and column of the byte that caused a
// syntax error. The decoder's offset counts the bytes read, including it.
func position(data []byte, offset int64) (int, int) {
	index := int(min(max(offset-1, 0), int64(len(data))))
	before := data[:index]
	line := bytes.Count(before, []byte("\n")) + 1
	column := index - bytes.LastIndexByte(before, '\n')
	return line, column
}

func jsonType(t reflect.Type) string {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.String:
		return "a string"
	case reflect.Bool:
		return "a boolean"
	case reflect.Struct, reflect.Map:
		return "an object"
	case reflect.Slice, reflect.Array:
		return "an array"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
		reflect.Float32, reflect.Float64:
		return "a number"
	default:
		return t.String()
	}
}

func article(value string) string {
	switch value {
	case "object", "array":
		return "an " + value
	case "bool":
		return "a boolean"
	case "string", "number":
		return "a " + value
	default:
		return value
	}
}

// Duration parses an optional positive duration such as "5s". An empty value
// selects fallback.
func Duration(field, value string, fallback time.Duration) (time.Duration, error) {
	if value == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(value)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%s: must be a positive duration such as \"5s\", not %q", field, value)
	}
	return d, nil
}

// ListenAddress validates an optional "host:port" listen address and returns
// its canonical form. An empty host listens on all interfaces. An empty value
// selects fallback.
func ListenAddress(field, value, fallback string) (string, error) {
	if value == "" {
		value = fallback
	}
	host, port, err := net.SplitHostPort(value)
	if err != nil {
		return "", fmt.Errorf("%s: must be \"host:port\", such as \"127.0.0.1:8080\" or \":8080\" for all interfaces, not %q", field, value)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("%s: port must be a number from 1 to 65535, not %q", field, port)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		host = addr.String()
	}
	return net.JoinHostPort(host, strconv.Itoa(n)), nil
}

// Resolve returns path relative to the directory of the configuration file at
// config, unless path is absolute.
func Resolve(config, path string) string {
	if filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(filepath.Dir(config), path)
}

// encoding/json replaces unpaired UTF-16 escapes with U+FFFD. Reject them so
// configured credentials are never silently changed while decoding JSON.
func validateSurrogates(data []byte) error {
	const message = "contains an unpaired Unicode surrogate escape"
	inString := false
	for i := 0; i < len(data); i++ {
		if !inString {
			if data[i] == '"' {
				inString = true
			}
			continue
		}
		if data[i] == '"' {
			inString = false
			continue
		}
		if data[i] != '\\' {
			continue
		}
		i++
		if i >= len(data) {
			break
		}
		if data[i] != 'u' {
			continue
		}
		if i+4 >= len(data) {
			break
		}
		v, err := strconv.ParseUint(string(data[i+1:i+5]), 16, 16)
		if err != nil {
			continue
		}
		i += 4
		if v >= 0xdc00 && v <= 0xdfff {
			return errors.New(message)
		}
		if v < 0xd800 || v > 0xdbff {
			continue
		}
		if i+6 >= len(data) || data[i+1] != '\\' || data[i+2] != 'u' {
			return errors.New(message)
		}
		low, err := strconv.ParseUint(string(data[i+3:i+7]), 16, 16)
		if err != nil || low < 0xdc00 || low > 0xdfff {
			return errors.New(message)
		}
		i += 6
	}
	return nil
}
