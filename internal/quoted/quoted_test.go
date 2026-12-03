package quoted

import "testing"

func TestRedact(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{``, ``},
		{`no quotes`, `no quotes`},
		{`bogus greeting "SECRET"`, `bogus greeting "..."`},
		{`a "x" b "y" c`, `a "..." b "..." c`},
		{`escaped "a\"b\\" after`, `escaped "..." after`},
		{`unterminated "SECRET`, `unterminated "..."`},
		{`debug="SECRET\r\n" ok`, `debug="..." ok`},
		{`""`, `"..."`},
		{`ends with a backslash "x\`, `ends with a backslash "..."`},
	} {
		if got := Redact(tc.in); got != tc.want {
			t.Errorf("Redact(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
