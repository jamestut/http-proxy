package configfile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
)

// encoding/json reports unknown fields without a path, and type errors
// without map keys or array indexes. locate walks data alongside the type
// it decodes into and returns the first unknown field or type mismatch, in
// document order, with its full path. An empty path is the decoded object
// itself. A value whose type decodes itself, with an UnmarshalJSON method, is
// located by the error of that method. It returns nil if it finds none of
// these.
func locate(data []byte, t reflect.Type) *memberError {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	member, _ := locateValue(decoder, t, "")
	return member
}

var unmarshalerType = reflect.TypeFor[json.Unmarshaler]()

// locateValue consumes one JSON value. The error is set when the value
// cannot be read, which ends the walk without a result.
func locateValue(decoder *json.Decoder, t reflect.Type, path string) (*memberError, error) {
	for t.Kind() == reflect.Pointer && !t.Implements(unmarshalerType) {
		t = t.Elem()
	}
	// An interface type that embeds json.Unmarshaler has no value to call it
	// on, and is skipped like any other interface below.
	if t.Kind() != reflect.Interface && (t.Implements(unmarshalerType) || reflect.PointerTo(t).Implements(unmarshalerType)) {
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return nil, err
		}
		value := reflect.New(t)
		if t.Kind() == reflect.Pointer {
			value = reflect.New(t.Elem())
		}
		if err := value.Interface().(json.Unmarshaler).UnmarshalJSON(raw); err != nil {
			return &memberError{path: path, err: err}, nil
		}
		return nil, nil
	}
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	if token == nil {
		return nil, nil
	}
	if t.Kind() == reflect.Interface {
		return nil, skipValue(decoder, token)
	}
	mismatch := func() (*memberError, error) {
		if path == "" {
			return nil, errors.New("type mismatch at the root")
		}
		return &memberError{path: path, err: fmt.Errorf("must be %s, not %s", jsonType(t), article(tokenKind(token)))}, nil
	}
	switch t.Kind() {
	case reflect.Struct:
		if token != json.Delim('{') {
			return mismatch()
		}
		fields := jsonFields(t)
		for decoder.More() {
			key, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			name := key.(string)
			field, ok := findField(fields, name)
			if !ok {
				return &memberError{path: path, err: fmt.Errorf("unknown field %q", name)}, nil
			}
			if member, err := locateValue(decoder, field.Type, join(path, field.name)); member != nil || err != nil {
				return member, err
			}
		}
	case reflect.Map:
		if token != json.Delim('{') {
			return mismatch()
		}
		for decoder.More() {
			key, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			if member, err := locateValue(decoder, t.Elem(), join(path, key.(string))); member != nil || err != nil {
				return member, err
			}
		}
	case reflect.Slice, reflect.Array:
		if token != json.Delim('[') {
			return mismatch()
		}
		for i := 0; decoder.More(); i++ {
			if member, err := locateValue(decoder, t.Elem(), path+"["+strconv.Itoa(i)+"]"); member != nil || err != nil {
				return member, err
			}
		}
	case reflect.String:
		if _, ok := token.(string); !ok {
			return mismatch()
		}
		return nil, nil
	case reflect.Bool:
		if _, ok := token.(bool); !ok {
			return mismatch()
		}
		return nil, nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		number, ok := token.(json.Number)
		if !ok {
			return mismatch()
		}
		// encoding/json rejects a fraction, an exponent, or a value that
		// overflows, and reports it only as a number such as "number 1.5".
		if _, err := strconv.ParseInt(number.String(), 10, t.Bits()); errors.Is(err, strconv.ErrRange) {
			return &memberError{path: path, err: errors.New("is too large")}, nil
		} else if err != nil {
			return &memberError{path: path, err: fmt.Errorf("must be a whole number, not %s", number)}, nil
		}
		return nil, nil
	default:
		if _, ok := token.(json.Number); !ok {
			return mismatch()
		}
		return nil, nil
	}
	_, err = decoder.Token()
	return nil, err
}

// join returns the path of member name inside path, where an empty path is
// the decoded object itself.
func join(path, name string) string {
	if path == "" {
		if simpleKey.MatchString(name) {
			return name
		}
		return "[" + strconv.Quote(name) + "]"
	}
	return Key(path, name)
}

type jsonField struct {
	reflect.StructField
	name string
}

func jsonFields(t reflect.Type) []jsonField {
	var fields []jsonField
	for _, f := range reflect.VisibleFields(t) {
		tag, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if !f.IsExported() || tag == "-" || (f.Anonymous && tag == "") {
			continue
		}
		name := f.Name
		if tag != "" {
			name = tag
		}
		fields = append(fields, jsonField{f, name})
	}
	return fields
}

// findField matches a key the way encoding/json does: exactly, or else
// ignoring case.
func findField(fields []jsonField, key string) (jsonField, bool) {
	for _, f := range fields {
		if f.name == key {
			return f, true
		}
	}
	for _, f := range fields {
		if strings.EqualFold(f.name, key) {
			return f, true
		}
	}
	return jsonField{}, false
}

func skipValue(decoder *json.Decoder, token json.Token) error {
	depth := 0
	for {
		if delim, ok := token.(json.Delim); ok {
			if delim == '{' || delim == '[' {
				depth++
			} else {
				depth--
			}
		}
		if depth == 0 {
			return nil
		}
		var err error
		if token, err = decoder.Token(); err != nil {
			return err
		}
	}
}

func tokenKind(token json.Token) string {
	switch token.(type) {
	case json.Delim:
		if token == json.Delim('[') {
			return "array"
		}
		return "object"
	case bool:
		return "bool"
	case json.Number:
		return "number"
	default:
		return "string"
	}
}
