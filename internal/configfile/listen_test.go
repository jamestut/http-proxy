package configfile

import (
	"strconv"
	"strings"
	"testing"
)

func parseListenJSON(t *testing.T, data string, defaultPort int) (Listen, error) {
	t.Helper()
	var raw struct {
		Listen []ListenEntry `json:"listen"`
	}
	if err := Decode([]byte(data), "", &raw); err != nil {
		return Listen{}, err
	}
	return ParseListen("listen", raw.Listen, defaultPort)
}

func TestParseListen(t *testing.T) {
	for _, tc := range []struct {
		data, want string
		defaults   bool
		port       int
	}{
		{`{}`, "127.0.0.1:8080 [::1]:8080", true, 8080},
		{`{"listen":null}`, "127.0.0.1:8080 [::1]:8080", true, 8080},
		{`{}`, "127.0.0.1:8443 [::1]:8443", true, 8443},
		{`{"listen":[{"host":"10.0.0.1","port":9000}]}`, "10.0.0.1:9000", false, 0},
		{`{"listen":[{"host":"192.168.0.1","port":8080},{"host":"172.16.0.1","port":8081}]}`, "192.168.0.1:8080 172.16.0.1:8081", false, 0},
		{`{"listen":[{"host":"::1","port":1},{"host":"127.0.0.1","port":65535}]}`, "[::1]:1 127.0.0.1:65535", false, 0},
		{`{"listen":[{"host":"0.0.0.0","port":8443},{"host":"::","port":8443}]}`, "0.0.0.0:8443 [::]:8443", false, 0},
		{`{"listen":[{"host":"0:0:0:0:0:0:0:1","port":80},{"host":"::ffff:10.0.0.1","port":80}]}`, "[::1]:80 10.0.0.1:80", false, 0},
		// Different ports never overlap, and neither do the two families.
		{`{"listen":[{"host":"0.0.0.0","port":8080},{"host":"127.0.0.1","port":8081}]}`, "0.0.0.0:8080 127.0.0.1:8081", false, 0},
		{`{"listen":[{"host":"0.0.0.0","port":8080},{"host":"::1","port":8080}]}`, "0.0.0.0:8080 [::1]:8080", false, 0},
		{`{"listen":[{"host":"127.0.0.1","port":8080},{"host":"127.0.0.1","port":8081}]}`, "127.0.0.1:8080 127.0.0.1:8081", false, 0},
	} {
		l, err := parseListenJSON(t, tc.data, tc.port)
		if err != nil {
			t.Errorf("%s: %v", tc.data, err)
			continue
		}
		if got := strings.Join(l.Strings(), " "); got != tc.want || l.Default != tc.defaults {
			t.Errorf("%s: addresses %q, default %v; want %q, %v", tc.data, got, l.Default, tc.want, tc.defaults)
		}
	}
}

func TestParseListenErrors(t *testing.T) {
	for _, tc := range []struct{ data, want string }{
		{`{"listen":"127.0.0.1:8080"}`, "listen: must be an array, not a string"},
		{`{"listen":{"host":"::1","port":1}}`, "listen: must be an array, not an object"},
		{`{"listen":[]}`, "listen: must not be empty"},
		{`{"listen":["127.0.0.1"]}`, "listen[0]: must be an object, not a string"},
		{`{"listen":[{"host":"::1","port":1,"hosts":[]}]}`, `listen[0]: unknown field "hosts"`},
		{`{"listen":[{"host":"::1","port":1},{"host":"::1","port":1,"x":1}]}`, `listen[1]: unknown field "x"`},
		{`{"listen":[{"port":8080}]}`, "listen[0].host: is required"},
		{`{"listen":[{"host":"::1"}]}`, "listen[0].port: is required"},
		{`{"listen":[{}]}`, "listen[0].host: is required"},
		{`{"listen":[{"host":"::1","port":1},{"host":"::1"}]}`, "listen[1].port: is required"},
		{`{"listen":[{"host":1,"port":1}]}`, "listen[0].host: must be a string, not a number"},
		{`{"listen":[{"host":"::1","port":"8080"}]}`, "listen[0].port: must be a number, not a string"},
		{`{"listen":[{"host":"::1","port":0}]}`, "listen[0].port: must be from 1 to 65535, not 0"},
		{`{"listen":[{"host":"::1","port":65536}]}`, "listen[0].port: must be from 1 to 65535, not 65536"},
		{`{"listen":[{"host":"::1","port":-1}]}`, "listen[0].port: must be from 1 to 65535, not -1"},
		{`{"listen":[{"host":"::1","port":8080.0}]}`, "listen[0].port: must be a whole number, not 8080.0"},
		{`{"listen":[{"host":"::1","port":99999999999999999999}]}`, "listen[0].port: is too large"},
		{`{"listen":[{"host":"::1","port":80.5}]}`, "listen[0].port: must be a whole number, not 80.5"},
		{`{"listen":[{"host":"127.0.0.1","port":1},{"host":"localhost","port":1}]}`, `listen[1].host: must be an IP address such as "127.0.0.1" or "::1", not "localhost"`},
		{`{"listen":[{"host":"","port":1}]}`, `listen[0].host: must be an IP address such as "127.0.0.1" or "::1", not ""`},
		{`{"listen":[{"host":"127.0.0.1:8080","port":1}]}`, `listen[0].host: must be an IP address such as "127.0.0.1" or "::1", not "127.0.0.1:8080"`},
		{`{"listen":[{"host":"[::1]","port":1}]}`, `listen[0].host: must be an IP address such as "127.0.0.1" or "::1", not "[::1]"`},
		{`{"listen":[{"host":"127.0.0.1","port":8080},{"host":"::1","port":8080},{"host":"127.0.0.1","port":8080}]}`, `listen[2]: "127.0.0.1:8080" is listed twice`},
		{`{"listen":[{"host":"::1","port":8080},{"host":"0:0:0:0:0:0:0:1","port":8080}]}`, `listen[1]: "[0:0:0:0:0:0:0:1]:8080" is already listed as "[::1]:8080"`},
		{`{"listen":[{"host":"0.0.0.0","port":8080},{"host":"127.0.0.1","port":8080}]}`, `listen[1]: "127.0.0.1:8080" is already covered by "0.0.0.0:8080"`},
		{`{"listen":[{"host":"127.0.0.1","port":8080},{"host":"0.0.0.0","port":8080}]}`, `listen[1]: "0.0.0.0:8080" covers "127.0.0.1:8080", which is already listed`},
		{`{"listen":[{"host":"::1","port":8080},{"host":"::","port":8080}]}`, `listen[1]: "[::]:8080" covers "[::1]:8080", which is already listed`},
		{`{"listen":[{"host":"::","port":9},{"host":"0.0.0.0","port":8080},{"host":"::1","port":9}]}`, `listen[2]: "[::1]:9" is already covered by "[::]:9"`},
	} {
		_, err := parseListenJSON(t, tc.data, 8080)
		if err == nil || err.Error() != tc.want {
			t.Errorf("%s: error = %v, want %q", tc.data, err, tc.want)
		}
	}
}

func TestCheckListenOverlap(t *testing.T) {
	parse := func(field string, addrs ...string) Listen {
		t.Helper()
		var entries []ListenEntry
		for _, addr := range addrs {
			host, port, _ := strings.Cut(addr, "|")
			p, _ := strconv.Atoi(port)
			entries = append(entries, ListenEntry{Host: &host, Port: &p})
		}
		l, err := ParseListen(field, entries, 1)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	first := parse("listen", "127.0.0.1|8080", "::|9000", "0.0.0.0|7000")
	for _, tc := range []struct {
		second []string
		want   string
	}{
		{[]string{"127.0.0.1|8443", "::1|8080", "0.0.0.0|8081", "127.0.0.1|9000"}, ""},
		{[]string{"10.0.0.1|7001", "127.0.0.1|8080"}, `agent_listener.listen[1]: "127.0.0.1:8080" is already listed in listen`},
		{[]string{"127.0.0.1|7000"}, `agent_listener.listen[0]: "127.0.0.1:7000" is already covered by "0.0.0.0:7000" in listen`},
		{[]string{"::1|9000"}, `agent_listener.listen[0]: "[::1]:9000" is already covered by "[::]:9000" in listen`},
		{[]string{"0.0.0.0|8080"}, `agent_listener.listen[0]: "0.0.0.0:8080" covers "127.0.0.1:8080", which is already listed in listen`},
	} {
		err := CheckListenOverlap("listen", first, "agent_listener.listen", parse("agent_listener.listen", tc.second...))
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || err.Error() != tc.want) {
			t.Errorf("%v: error = %v, want %q", tc.second, err, tc.want)
		}
	}

	// A list left out is the default. Errors name an entry that was written,
	// and call the other side the default list.
	defaults := func(field string, port int) Listen {
		t.Helper()
		l, err := ParseListen(field, nil, port)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	for _, tc := range []struct {
		name          string
		first, second Listen
		want          string
	}{
		{"second default, same", parse("listen", "127.0.0.1|8443"), defaults("agent_listener.listen", 8443),
			`listen[0]: "127.0.0.1:8443" is already listed in the default agent_listener.listen`},
		{"second default, covers", parse("listen", "10.0.0.1|7000", "::|8443"), defaults("agent_listener.listen", 8443),
			`listen[1]: "[::]:8443" covers "[::1]:8443", which is already listed in the default agent_listener.listen`},
		{"first default, same", defaults("listen", 8080), parse("agent_listener.listen", "::1|8080"),
			`agent_listener.listen[0]: "[::1]:8080" is already listed in the default listen`},
		{"first default, covers", defaults("listen", 8080), parse("agent_listener.listen", "0.0.0.0|8080"),
			`agent_listener.listen[0]: "0.0.0.0:8080" covers "127.0.0.1:8080", which is already listed in the default listen`},
		{"both default, same port", defaults("listen", 8080), defaults("agent_listener.listen", 8080),
			`agent_listener.listen: "127.0.0.1:8080" is already listed in the default listen`},
		{"both default", defaults("listen", 8080), defaults("agent_listener.listen", 8443), ""},
	} {
		err := CheckListenOverlap("listen", tc.first, "agent_listener.listen", tc.second)
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || err.Error() != tc.want) {
			t.Errorf("%s: error = %v, want %q", tc.name, err, tc.want)
		}
	}
}
