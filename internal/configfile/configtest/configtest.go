// Package configtest checks example configuration files against the settings
// a program accepts. Only tests import it.
//
// An example documents a key that cannot be set in the file as shipped, such
// as a certificate that does not exist, by a commented-out line. Such a line
// is a // comment whose text, after the slashes and spaces, starts with a
// quote, a brace, or a bracket: `// "ca": "ca.crt",` or `// },`. Any other
// comment is prose. Uncomment turns the commented-out lines into live ones,
// and the rest of this package works on that text, so a commented-out key is
// checked at its full path and must be valid where it stands.
package configtest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/tailscale/hujson"
)

// Key is the path of a key in a configuration file. Each element is a key
// name, "[]" for an element of an array, or "*" for a member of an object
// whose names the user chooses, such as "proxy.upstreams".
type Key []string

// String writes the path in dotted form, as in "listen[].host" or
// "proxy.upstreams.*.host".
func (k Key) String() string {
	var b strings.Builder
	for i, part := range k {
		if i > 0 && part != "[]" {
			b.WriteByte('.')
		}
		b.WriteString(part)
	}
	return b.String()
}

// Keys returns every named key that root accepts, in field order, parents
// before their children. Maps and arrays contribute the keys of their elements
// but no key for the elements themselves. Fields are named as encoding/json
// names them: by their json tag, else by their Go name, and the fields of an
// embedded struct without a tag belong to the struct around it. A
// json.RawMessage field has no keys of its own, so nested must give the type
// its content decodes into, by the path of the field.
func Keys(root reflect.Type, nested map[string]reflect.Type) ([]Key, error) {
	var keys []Key
	used := map[string]bool{}
	var walk func(t reflect.Type, path Key) error
	walk = func(t reflect.Type, path Key) error {
		for t != rawMessage && (t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice || t.Kind() == reflect.Map) {
			switch t.Kind() {
			case reflect.Slice:
				path = append(path[:len(path):len(path)], "[]")
			case reflect.Map:
				path = append(path[:len(path):len(path)], "*")
			}
			t = t.Elem()
		}
		if t == rawMessage {
			content, ok := nested[path.String()]
			if !ok {
				return &missingNestedError{path.String()}
			}
			used[path.String()] = true
			t = content
		}
		if t.Kind() != reflect.Struct {
			return nil
		}
		for i := range t.NumField() {
			field := t.Field(i)
			tag := field.Tag.Get("json")
			name, _, _ := strings.Cut(tag, ",")
			switch {
			case name == "-" && !strings.Contains(tag, ","):
				continue
			case name == "" && field.Anonymous:
				embedded := field.Type
				if embedded.Kind() == reflect.Pointer {
					embedded = embedded.Elem()
				}
				if embedded.Kind() == reflect.Struct {
					if err := walk(embedded, path); err != nil {
						return err
					}
					continue
				}
			case !field.IsExported():
				continue
			}
			if !field.IsExported() {
				continue
			}
			if name == "" {
				name = field.Name
			}
			child := append(path[:len(path):len(path)], name)
			keys = append(keys, child)
			if err := walk(field.Type, child); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(root, nil); err != nil {
		return nil, err
	}
	for path := range nested {
		if !used[path] {
			return nil, &missingNestedError{path + " (not a json.RawMessage field)"}
		}
	}
	return keys, nil
}

var rawMessage = reflect.TypeFor[json.RawMessage]()

type missingNestedError struct{ path string }

func (e *missingNestedError) Error() string {
	return "no type for the content of " + e.path
}

// CheckExample reports a test error for every key that a program accepts,
// per root and nested as in Keys, that the example file at path lacks.
// rejected maps the keys that the type has but validation refuses to the
// reason; they are not required, and each must be a key of the type.
//
// The example is read with its commented-out lines uncommented, see the
// package documentation, so a key may be live or commented out. Either way it
// is found by its full path, in any element of an array or any member of an
// object whose names the user chooses. The uncommented text must be valid.
//
// It returns the keys that were required, for logging.
func CheckExample(t *testing.T, path string, root reflect.Type, nested map[string]reflect.Type, rejected map[string]string) []Key {
	t.Helper()
	required, missing, err := Check(path, root, nested, rejected)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range missing {
		t.Errorf("%s lacks the key %s, neither set nor commented out", path, key)
	}
	return required
}

// Check is CheckExample without a test: it returns the keys required of the
// example and those the example lacks.
func Check(path string, root reflect.Type, nested map[string]reflect.Type, rejected map[string]string) (required, missing []Key, err error) {
	keys, err := Keys(root, nested)
	if err != nil {
		return nil, nil, err
	}
	known := map[string]bool{}
	for _, key := range keys {
		known[key.String()] = true
	}
	for key, reason := range rejected {
		if !known[key] {
			return nil, nil, fmt.Errorf("rejected key %q (%s) is not a key of the settings", key, reason)
		}
	}
	document, _, err := parseUncommented(path)
	if err != nil {
		return nil, nil, err
	}
	for _, key := range keys {
		if _, ok := rejected[key.String()]; ok {
			continue
		}
		required = append(required, key)
		if !live(document, key) {
			missing = append(missing, key)
		}
	}
	return required, missing, nil
}

var commentedOut = regexp.MustCompile(`(?m)^([ \t]*)//( ?)([ \t]*["{}\[\]])`)

// Uncomment returns data with the commented-out lines made live, in place:
// the // and the space after it become spaces, so no byte moves.
func Uncomment(data []byte) []byte {
	return commentedOut.ReplaceAll(data, []byte("${1}  ${2}${3}"))
}

// parseUncommented reads the example at path with its commented-out lines
// live, and returns it as a generic value and as text.
func parseUncommented(path string) (any, []byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	standard, err := hujson.Standardize(Uncomment(data))
	if err != nil {
		return nil, nil, fmt.Errorf("%s does not parse with its commented-out lines uncommented: %w", path, err)
	}
	var document any
	if err := json.Unmarshal(standard, &document); err != nil {
		return nil, nil, fmt.Errorf("%s does not parse with its commented-out lines uncommented: %w", path, err)
	}
	return document, standard, nil
}

// WriteUncommented writes the example at path to dir with its commented-out
// lines live, and next to it a certificate, a CA, and a key at every file name
// that the result gives ending in .crt, .pem, or .key. The files are one
// self-signed certificate and its key, so any program can load them. It
// returns the path of the configuration file.
func WriteUncommented(t *testing.T, path, dir string) string {
	t.Helper()
	document, _, err := parseUncommented(path)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM := certificate(t)
	var write func(value any)
	write = func(value any) {
		switch value := value.(type) {
		case string:
			content := certPEM
			switch {
			case strings.HasSuffix(value, ".key"):
				content = keyPEM
			case !strings.HasSuffix(value, ".crt") && !strings.HasSuffix(value, ".pem"):
				return
			}
			if filepath.IsAbs(value) {
				return
			}
			if err := os.WriteFile(filepath.Join(dir, value), content, 0o600); err != nil {
				t.Fatal(err)
			}
		case []any:
			for _, element := range value {
				write(element)
			}
		case map[string]any:
			for _, member := range value {
				write(member)
			}
		}
	}
	write(document)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, filepath.Base(path))
	if err := os.WriteFile(config, Uncomment(data), 0o600); err != nil {
		t.Fatal(err)
	}
	return config
}

func certificate(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

// live reports whether document has a value at key.
func live(document any, key Key) bool {
	if len(key) == 0 {
		return true
	}
	switch part := key[0]; part {
	case "[]":
		list, _ := document.([]any)
		for _, element := range list {
			if live(element, key[1:]) {
				return true
			}
		}
	case "*":
		members, _ := document.(map[string]any)
		for _, member := range members {
			if live(member, key[1:]) {
				return true
			}
		}
	default:
		members, _ := document.(map[string]any)
		if member, ok := members[part]; ok {
			return live(member, key[1:])
		}
	}
	return false
}

// Sorted returns the dotted form of keys, in order.
func Sorted(keys []Key) []string {
	var names []string
	for _, key := range keys {
		names = append(names, key.String())
	}
	sort.Strings(names)
	return names
}
