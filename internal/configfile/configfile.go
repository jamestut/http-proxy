// Package configfile implements the JSON configuration rules shared by all
// programs: strict decoding, error wording, time values, listen settings, and
// paths relative to the configuration file.
//
// Configuration files are JSON with comments (JSONC): // line comments,
// /* block comments */, and trailing commas are accepted in every file,
// whatever its extension. Comments are replaced by spaces before decoding, so
// the line and column in an error are those of the file as written.
package configfile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tailscale/hujson"
)

// Wrap prefixes an error from loading the configuration file at path.
func Wrap(path string, err error) error {
	return fmt.Errorf("config %s: %w", path, err)
}

// Load reads the configuration file at path and strictly decodes its single
// JSON object into v. The file may contain comments and trailing commas, see
// the package documentation. Errors do not include the path; see Wrap.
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

// Decode strictly decodes the single JSON object in data into v. Like a
// configuration file, data may contain comments and trailing commas. Field
// names the object's location in the configuration file, such as "proxy", and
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
	if len(bytes.TrimSpace(data)) == 0 {
		return missingObject(field)
	}
	if !utf8.Valid(data) {
		return errors.New("contains invalid UTF-8")
	}
	// Standardizing replaces comments and trailing commas with spaces, which
	// keeps every byte offset. The surrogate check follows it so that
	// comments are not mistaken for strings.
	data, err := standardize(data, field)
	if err != nil {
		return err
	}
	if err := validateSurrogates(data); err != nil {
		return err
	}
	if data[firstNonSpace(data)] != '{' {
		if err := json.Unmarshal(data, new(any)); err != nil {
			return describeJSONError(err)
		}
		return errors.New("must be a JSON object")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(v); err != nil {
		if member := locate(data, reflect.TypeOf(v)); member != nil {
			return member
		}
		return describeJSONError(err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("must contain exactly one JSON object")
	}
	return nil
}

func firstNonSpace(data []byte) int {
	return len(data) - len(bytes.TrimLeft(data, " \t\r\n"))
}

func missingObject(field string) error {
	if field == "" {
		return errors.New("must contain a JSON object")
	}
	return errors.New("is required")
}

// standardize turns JSON with comments and trailing commas into standard
// JSON of the same length. A file that holds nothing but whitespace and
// comments is missing its object, as an empty file is.
func standardize(data []byte, field string) ([]byte, error) {
	// A line comment ends at a line break, which the last line may lack.
	terminated := append(bytes.Clone(data), '\n')
	standard, err := hujson.Standardize(terminated)
	if err == nil {
		return standard[:len(data)], nil
	}
	if errors.Is(err, io.ErrUnexpectedEOF) && onlyExtra(terminated) {
		return nil, missingObject(field)
	}
	return nil, describeHujsonError(data, err)
}

// onlyExtra reports whether data holds nothing but whitespace and comments.
func onlyExtra(data []byte) bool {
	value, err := hujson.Parse(append(bytes.Clone(data), '0'))
	return err == nil && value.StartOffset == len(data)
}

// hujsonError is the position and message of a hujson syntax error, which
// reads "hujson: line 3, column 3: invalid character ...". The message of a
// malformed string spans lines when the string does.
var hujsonError = regexp.MustCompile(`(?s)^hujson: line (\d+), column (\d+): (.*)$`)

// describeHujsonError words a syntax error in data like those of
// encoding/json, so that users never see the name of the library: "invalid
// JSON at line 3, column 3: invalid character ...". A document that ends too
// soon is "invalid JSON: unexpected end of file", except inside a comment,
// which names the line and column where the comment starts.
//
// The message never repeats a string from the file, which may be a password.
// hujson reports a malformed string as `invalid literal: "..."` with the
// whole string, so describeString words those errors instead.
func describeHujsonError(data []byte, err error) error {
	match := hujsonError.FindStringSubmatch(err.Error())
	if match == nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return errors.New("invalid JSON: unexpected end of file")
		}
		return errors.New("invalid JSON")
	}
	line, column, message := match[1], match[2], match[3]
	switch {
	case strings.HasPrefix(message, "parsing comment:") && errors.Is(err, io.ErrUnexpectedEOF):
		message = "comment is not closed"
	case errors.Is(err, io.ErrUnexpectedEOF):
		return errors.New("invalid JSON: unexpected end of file")
	case strings.Contains(message, "after top-level value"):
		return errors.New("must contain exactly one JSON object")
	case strings.HasPrefix(message, "invalid literal: \""):
		line, column, message = describeString(data, line, column)
	case strings.HasPrefix(message, "invalid literal: "):
		// A bare word or number, which has only letters, digits, and signs.
	case strings.ContainsAny(message, "\r\n"):
		message = "invalid syntax"
	}
	return fmt.Errorf("invalid JSON at line %s, column %s: %s", line, column, message)
}

// describeString words an error in the string literal that starts at the given
// line and column of data, as encoding/json does: "invalid character 'c' in
// string escape code", at the position of that character. It returns the
// position of the string and "invalid string" if the string cannot be found or
// has no error of its own.
func describeString(data []byte, line, column string) (string, string, string) {
	start := offset(data, line, column)
	if start < 0 || start >= len(data) || data[start] != '"' {
		return line, column, "invalid string"
	}
	end := start + 1
	for escaped := false; end < len(data) && (escaped || data[end] != '"'); end++ {
		escaped = !escaped && data[end] == '\\'
	}
	var syntax *json.SyntaxError
	if end >= len(data) || !errors.As(json.Unmarshal(data[start:end+1], new(string)), &syntax) {
		return line, column, "invalid string"
	}
	at := start + int(max(syntax.Offset-1, 0))
	before := data[:at]
	return strconv.Itoa(bytes.Count(before, []byte("\n")) + 1), strconv.Itoa(at - bytes.LastIndexByte(before, '\n')), syntax.Error()
}

// offset returns the index in data of the byte at the 1-based line and column
// that hujson reports, or -1.
func offset(data []byte, line, column string) int {
	l, err1 := strconv.Atoi(line)
	c, err2 := strconv.Atoi(column)
	if err1 != nil || err2 != nil || l < 1 || c < 1 {
		return -1
	}
	index := 0
	for ; l > 1; l-- {
		i := bytes.IndexByte(data[index:], '\n')
		if i < 0 {
			return -1
		}
		index += i + 1
	}
	return index + c - 1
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

// describeJSONError words an error from decoding standard JSON that has been
// checked to be well formed, so it is never a syntax error.
func describeJSONError(err error) error {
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

// Seconds converts an optional whole number of seconds, such as 30, to a
// duration. A nil value selects fallback. The value must be greater than 0 and
// small enough to be a duration.
func Seconds(field string, value *int, fallback time.Duration) (time.Duration, error) {
	if value == nil {
		return fallback, nil
	}
	if *value <= 0 {
		return 0, fmt.Errorf("%s: must be a number of seconds greater than 0, not %d", field, *value)
	}
	if int64(*value) > int64(math.MaxInt64/time.Second) {
		return 0, fmt.Errorf("%s: is too large", field)
	}
	return time.Duration(*value) * time.Second, nil
}

// Count validates an optional whole number, such as 9, that counts something.
// A nil value selects fallback. The value must be greater than 0.
func Count(field string, value *int, fallback int) (int, error) {
	if value == nil {
		return fallback, nil
	}
	if *value <= 0 {
		return 0, fmt.Errorf("%s: must be a number greater than 0, not %d", field, *value)
	}
	return *value, nil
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
