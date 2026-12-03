package logging

import (
	"regexp"

	"http-proxy/internal/quoted"
)

// stackHeader is the line that starts the stack that runtime.Stack writes, such
// as "goroutine 7 [running]:", after the line break before it.
var stackHeader = regexp.MustCompile(`\ngoroutine \d+ \[[^\]\n]*\]:(\n|$)`)

// redactBeforeStack replaces what s quotes, see quoted.Redact, except in the
// stack of a panic, which is returned as it is. The report of a panic is the
// value, which may be what a peer sent and have several lines, even one that
// looks like the start of a stack, and then the stack. net/http and HTTP/2
// write only the stack of the current goroutine, so the stack starts at the
// last line that has the form of its header. A message without one is redacted
// whole.
func redactBeforeStack(s string) string {
	matches := stackHeader.FindAllStringIndex(s, -1)
	if len(matches) == 0 {
		return quoted.Redact(s)
	}
	i := matches[len(matches)-1][0]
	return quoted.Redact(s[:i]) + s[i:]
}
