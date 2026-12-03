// Package quoted replaces what a Go library quoted in a message.
package quoted

import "strings"

// placeholder replaces each string that Redact finds.
const placeholder = `"..."`

// Redact replaces every double-quoted string in s, in the form that Go's %q
// verb writes, with `"..."`. Go libraries quote what a peer sent in their
// messages, such as the bytes of a connection preface, the debug data of an
// HTTP/2 GOAWAY frame, or a header name that is not valid, and a log must not
// have them. A quote that is not closed ends the string at the end of s, and
// the placeholder is closed. A backslash escapes the next byte, so `\"` does
// not close a string.
func Redact(s string) string {
	start := strings.IndexByte(s, '"')
	if start < 0 {
		return s
	}
	var b strings.Builder
	for start >= 0 {
		b.WriteString(s[:start])
		b.WriteString(placeholder)
		end := closing(s, start+1)
		if end < 0 {
			return b.String()
		}
		s = s[end+1:]
		start = strings.IndexByte(s, '"')
	}
	b.WriteString(s)
	return b.String()
}

// closing returns the index of the quote that closes the string that
// starts before s[from], or -1 if it is not closed.
func closing(s string, from int) int {
	for i := from; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return i
		}
	}
	return -1
}
