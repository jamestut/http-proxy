# Configuration

The three programs read one configuration file each, and the rules in this page are the same for all of them. Every key that a program accepts is in its example file, with a comment that says what it does, whether it is required, its default, and what a reload does with it:

- [`examples/http-proxy.example.jsonc`](../examples/http-proxy.example.jsonc)
- [`examples/reverse-proxy.example.jsonc`](../examples/reverse-proxy.example.jsonc)
- [`examples/agent.example.jsonc`](../examples/agent.example.jsonc)

## The file

The file is JSON with comments (JSONC). `//` line comments, `/* */` block comments, and trailing commas are accepted in every file, whatever its extension.

The file must hold exactly one JSON object. Unknown keys are rejected, so a misspelled key is an error and is never ignored. The `proxy` object is required, even if it is empty.

Relative certificate, key, CA, and log file paths start from the directory of the configuration file, not from the directory where you run the program.

## Reading an error message

A program checks the whole file before it uses any of it. Errors have this shape, and a program leaves out the parts that do not apply:

```text
<program>: <command>: config <path>: <field>: <problem>
```

- `<program>` and `<command>` are the program and the command that failed, such as `http-proxy: run`.
- `<path>` is the absolute path of the configuration file.
- `<field>` is the place in the file, such as `proxy.auth.alice.password`. A name that is not a plain word is quoted, as in `proxy.ip["10.0.0.0/8"]`.
- `<problem>` says what is wrong and, where it helps, what is expected.

For example:

```text
http-proxy: run: config /etc/http-proxy/config.json: proxy.auth.Alice: must contain only lowercase ASCII letters and digits
http-proxy: run: config /etc/http-proxy/config.json: proxy.defaults.domain: unknown upstream "office"
http-proxy: run: config /etc/http-proxy/config.json: proxy: unknown field "tlz"
http-proxy: run: config /etc/http-proxy/config.json: invalid JSON at line 4, column 40: invalid character '"' after object value (expecting ',' or '}')
```

A syntax error names the line and column of the file as you wrote it, with comments in place.

The same errors appear when you [reload](reload.md). Then the command is `reload`, and the running program also logs the error at the `error` level.

## Listen addresses

`listen` is the list of addresses that clients connect to. In `reverse-proxy`, `agent_listener.listen` is the list that agents connect to. If `agent_listener` is left out, agents connect to the addresses in `listen` too, see [One port for clients and agents](reverse-proxy.md#one-port-for-clients-and-agents). Both lists work the same way. Each entry has a `host` and a `port`, and both are required:

```json
"listen": [
  {"host": "127.0.0.1", "port": 8080},
  {"host": "::1", "port": 8080}
]
```

`host` is an IP address, not a host name such as `localhost`. `port` is a whole number from 1 to 65535. Each address can have its own port. An empty list, a repeated address, and a specific address next to the catch-all address of its family on the same port are rejected.

In `reverse-proxy`, `listen` and `agent_listener.listen` must not share an address, or overlap in the same way. The default addresses of a list that you leave out count too, so an address in `listen` that is one of the default agent addresses is rejected when `agent_listener` is there without a `listen`. Without `agent_listener`, there are no agent addresses to overlap. The program checks this at startup and on reload.

If you leave the key out, the program listens only on the loopback addresses, so that only the same machine can connect. The example files show the default addresses and ports.

### IPv4 and IPv6

**Each address listens for its own IP family only.** An IPv4 address accepts no IPv6 connections, and an IPv6 address accepts no IPv4 connections. One entry never covers both. To accept connections on both, list an IPv4 entry and an IPv6 entry.

To listen on every address of both families, list the two catch-all addresses:

```json
"listen": [
  {"host": "0.0.0.0", "port": 8080},
  {"host": "::", "port": 8080}
]
```

### Startup

The program logs one `info` line for each address it opens, such as `listening on 127.0.0.1:8080 (HTTP)`. In `reverse-proxy`, the lines say `listening for clients` and `listening for agents`, or `listening for clients and agents` if they share the addresses.

If you leave the key out and the machine cannot use one of the default addresses, for example because it has no IPv6, the program skips that address and logs a `warn`, such as `listen: skipping default address [::1]:8080: bind: cannot assign requested address`. If none of the defaults is usable, the program does not start.

An address that you list is never skipped. If one cannot be opened, for example because another program uses its port, the program does not start and the error names the entry:

```text
http-proxy: run: listen[1]: listen tcp4 0.0.0.0:8080: bind: address already in use
```

Find the program that uses the port, or choose another port. A running program can add and remove addresses without a restart. See [Listen addresses](reload.md#listen-addresses) in the reload page.

## Credentials

Usernames are 1 to 63 characters and may contain only lowercase ASCII letters and digits. Passwords must not be empty or contain control characters. Some clients and proxies do not support non-ASCII passwords. All credentials use HTTP Basic authentication.

The credentials that a program accepts are keyed by username:

- `proxy.auth`, in `http-proxy` and `reverse-proxy`, has one entry for each client user. The key is the username, and the entry has its `password` and an optional `routes`. An empty `proxy.auth` is rejected.
- In `reverse-proxy`, the name of each entry in `proxy.upstreams` is the username of its agent, and the entry has the agent's `password`. See [Reverse proxy and agent](reverse-proxy.md).

```json
"auth": {
  "alice": {"password": "example-password"},
  "bob": {"password": "example-password-bob", "routes": "guest"}
}
```

The credentials that a program sends, in `agent.auth`, `connect_proxy.auth`, and the `auth` of an `http-proxy` or `agent` upstream, are an object with `"type": "basic"`, a `username`, and a `password`. Credentials never go in a URL. A URL with a user name or password is rejected.

The programs never log passwords.

## Time values

Every time value in the configuration is a whole number of seconds greater than 0, written as a JSON number, such as `30`. Anything else is rejected with an error such as `agent.retry_delay: must be a number of seconds greater than 0, not -1`.

## Advanced settings

The optional `advanced` object, the last in each file, holds the tuning keys that most configurations never set: time limits, connection limits, buffer sizes, and TCP settings. Every group and every key in it is optional. See [Advanced settings](advanced.md).
