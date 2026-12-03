package proxy

import (
	"crypto/rand"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// viaPeriod is how long a Via token is the current one. It is recognized for
// one more period after that.
const viaPeriod = 2 * time.Minute

// viaTokens holds the random names by which a proxy marks the plain HTTP
// requests that it forwards, to refuse one that comes back to it. The names
// change so that destinations cannot recognize the proxy by them for long. The
// zero value is ready to use.
type viaTokens struct {
	mu                sync.Mutex
	current, previous string
	// since is when the period of current began.
	since time.Time
}

// at returns the tokens that are recognized at now. They are rotated here, when
// they are needed, so that no timer has to run. previous is empty if there is
// none.
func (v *viaTokens) at(now time.Time) (current, previous string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	switch age := now.Sub(v.since); {
	case v.current == "" || age >= 2*viaPeriod:
		v.current, v.previous = rand.Text(), ""
		v.since = now
	case age >= viaPeriod:
		v.current, v.previous = rand.Text(), v.current
		v.since = v.since.Add(viaPeriod)
	}
	return v.current, v.previous
}

func (p *proxyHandler) viaTokens() (current, previous string) {
	if p.now != nil {
		return p.via.at(p.now())
	}
	return p.via.at(time.Now())
}

// viaEntry is the Via entry of a proxy that received r, under the name token.
func viaEntry(r *http.Request, token string) string {
	if r.ProtoMajor >= 2 {
		return fmt.Sprintf("%d %s", r.ProtoMajor, token)
	}
	return fmt.Sprintf("%d.%d %s", r.ProtoMajor, r.ProtoMinor, token)
}

// viaContains reports whether the Via headers in h name one of the tokens,
// which are random, so that they are looked for as whole words anywhere in the
// headers.
func viaContains(h http.Header, current, previous string) bool {
	separator := func(c rune) bool { return c == ',' || c == ' ' || c == '\t' }
	for _, value := range h.Values("Via") {
		words := strings.FieldsFunc(value, separator)
		if slices.Contains(words, current) || previous != "" && slices.Contains(words, previous) {
			return true
		}
	}
	return false
}
