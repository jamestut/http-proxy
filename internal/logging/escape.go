package logging

import (
	"strconv"
	"unicode"
	"unicode/utf8"
)

// Caps on the escaped size of what a log line may carry from outside. Text
// that does not fit loses its middle, see appendCapped.
const (
	// maxRequestField caps the quoted request line of an access log line,
	// including its quotes.
	maxRequestField = 2048
	// maxErrorField caps the quoted value of error= in an access log line,
	// including its quotes.
	maxErrorField = 1024
	// maxIdentField caps the client and user fields of an access log line.
	maxIdentField = 256
	// maxMessage caps the escaped message of a main log line.
	maxMessage = 4096
)

// escapeFunc appends the escaped form of one unit to dst. A unit is one UTF-8
// encoded rune, or one byte that is not part of a valid encoding.
type escapeFunc func(dst []byte, unit string) []byte

// unitWidth returns the length of the unit at the start of s, which is not empty.
func unitWidth(s string) int {
	if s[0] < utf8.RuneSelf {
		return 1
	}
	_, w := utf8.DecodeRuneInString(s)
	return w
}

// lastUnitWidth returns the length of the unit at the end of s, which is not empty.
func lastUnitWidth(s string) int {
	if s[len(s)-1] < utf8.RuneSelf {
		return 1
	}
	_, w := utf8.DecodeLastRuneInString(s)
	return w
}

// appendCapped appends s escaped by esc. If the escaped text is longer than
// limit bytes, it keeps the start and the end of s and replaces the middle
// with a marker such as "[...5000 bytes omitted...]", where the number counts
// the bytes of s, not of its escaped form. The result is never longer than
// limit, and a unit is never split, so neither is an escape sequence or a
// UTF-8 rune.
//
// If limit is too small for the marker, there is none, and the result is the
// start of s, cut to fit.
//
// The work is proportional to limit, not to the length of s.
func appendCapped(b []byte, s string, limit int, esc escapeFunc) []byte {
	return appendCappedMarked(b, s, limit, esc, false)
}

// appendCappedMarked is appendCapped. If noSpaces is set, the marker has
// underscores where it has spaces, "[...5000_bytes_omitted...]", for a field
// that is not quoted, which may not have a space in it.
func appendCappedMarked(b []byte, s string, limit int, esc escapeFunc, noSpaces bool) []byte {
	start := len(b)
	for i := 0; i < len(s); {
		w := unitWidth(s[i:])
		b = esc(b, s[i:i+w])
		i += w
		if len(b)-start > limit {
			return appendCut(b[:start], s, limit, esc, noSpaces)
		}
	}
	return b
}

// appendCut appends the start and the end of s, with a marker between them,
// in at most limit bytes.
func appendCut(b []byte, s string, limit int, esc escapeFunc, noSpaces bool) []byte {
	// The longest marker has as many digits as s has bytes.
	const markerText = len("[...") + len(" bytes omitted...]")
	room := limit - markerText - len(strconv.Itoa(len(s)))
	headRoom := (room + 1) / 2
	tailRoom := room - headRoom
	if room < 0 {
		// No room for the marker: keep what fits of the start.
		headRoom, tailRoom = max(limit, 0), 0
	}

	start := len(b)
	head := 0
	for head < len(s) {
		w := unitWidth(s[head:])
		before := len(b)
		b = esc(b, s[head:head+w])
		if len(b)-start > headRoom {
			b = b[:before]
			break
		}
		head += w
	}

	// The tail is escaped from its end, so keep its units in reverse order.
	var tail, unit []byte
	var ends []int
	tailStart := len(s)
	for tailStart > head {
		w := lastUnitWidth(s[head:tailStart])
		unit = esc(unit[:0], s[tailStart-w:tailStart])
		if len(tail)+len(unit) > tailRoom {
			break
		}
		tail = append(tail, unit...)
		ends = append(ends, len(tail))
		tailStart -= w
	}

	if tailStart > head && room >= 0 {
		b = append(b, "[..."...)
		b = strconv.AppendInt(b, int64(tailStart-head), 10)
		if noSpaces {
			b = append(b, "_bytes_omitted...]"...)
		} else {
			b = append(b, " bytes omitted...]"...)
		}
	}
	for i := len(ends) - 1; i >= 0; i-- {
		from := 0
		if i > 0 {
			from = ends[i-1]
		}
		b = append(b, tail[from:ends[i]]...)
	}
	return b
}

// fieldUnit escapes a unit of a field that is not quoted, which is separated
// from the next by a space. It is quoteUnit, with the space escaped too.
func fieldUnit(dst []byte, unit string) []byte {
	if unit == " " {
		return append(dst, `\x20`...)
	}
	return quoteUnit(dst, unit)
}

// quoteUnit escapes a unit as strconv.QuoteToASCII does inside the quotes.
func quoteUnit(dst []byte, unit string) []byte {
	if len(unit) == 1 {
		if c := unit[0]; c >= ' ' && c < 0x7f && c != '"' && c != '\\' {
			return append(dst, c)
		}
	}
	var buf [32]byte
	q := strconv.AppendQuoteToASCII(buf[:0], unit)
	return append(dst, q[1:len(q)-1]...)
}

// textUnit escapes a unit of a main log message. Control characters and the
// line and paragraph separators, which could otherwise forge log lines,
// bidirectional controls, which could show a line in a misleading order, and
// bytes that are not valid UTF-8 are escaped.
func textUnit(dst []byte, unit string) []byte {
	if len(unit) > 1 {
		r, _ := utf8.DecodeRuneInString(unit)
		if unicode.IsControl(r) || unicode.In(r, unicode.Zl, unicode.Zp, unicode.Bidi_Control) {
			// As \uNNNN, so that it differs from an invalid byte.
			return quoteUnit(dst, unit)
		}
		return append(dst, unit...)
	}
	switch c := unit[0]; {
	case c == '\n':
		return append(dst, `\n`...)
	case c == '\r':
		return append(dst, `\r`...)
	case c == '\t':
		return append(dst, `\t`...)
	case c < ' ' || c >= 0x7f:
		const hex = "0123456789abcdef"
		return append(dst, '\\', 'x', hex[c>>4], hex[c&15])
	default:
		return append(dst, c)
	}
}

// appendText appends a message of the main log on a single line, at most
// maxMessage bytes long.
func appendText(b []byte, s string) []byte {
	return appendCapped(b, s, maxMessage, textUnit)
}

// appendQuoted appends s as a quoted string of at most limit bytes, quotes
// included.
func appendQuoted(b []byte, s string, limit int) []byte {
	b = append(b, '"')
	b = appendCapped(b, s, limit-2, quoteUnit)
	return append(b, '"')
}

// appendField appends a client or user field of an access log line. It is not
// quoted, so it has no space, not even in its marker.
func appendField(b []byte, s string) []byte {
	return appendCappedMarked(b, s, maxIdentField, fieldUnit, true)
}
