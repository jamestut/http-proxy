# Logging

All three programs write the same two logs. The main log records application and lifecycle events, and the optional access log records all access events (successful requests, request failures, authentication failures, and connection-level errors). Both go to standard error unless the `log` object in the configuration file says otherwise.

## The log object

The optional `log` object has the same keys in all three programs. Every key is optional:

```json
"log": {
  "level": "info",
  "file": "/var/log/http-proxy/error.log",
  "access": {
    "enabled": true,
    "file": "/var/log/http-proxy/access.log"
  }
}
```

The example files explain each key, with its default and what a reload does with it. A relative file path starts from the directory of the configuration file. Both files are opened for appending, and a missing file is created.

The access log file is created at startup whenever it is set, even while the access log is disabled, so you can enable it with a [reload](reload.md). What a reload does with the log settings is in [Log files](reload.md#log-files).

## Levels

`log.level` is the least severe level that the main log writes.

| Level | What it covers |
| --- | --- |
| `error` | A failed reload, a listen address that cannot be opened during a reload, a program that stops unexpectedly, a panic while serving a request, and a failure to accept connections. |
| `warn` | Insecure settings, disabled or stderr access log warnings, default listen addresses that are skipped, reload changes that apply only to later connections, `advanced.tcp` settings refused for accepted connections (logged once per `advanced.tcp` configuration), a lost or failed agent connection, and requests that were still running at shutdown (see [Shutdown](#shutdown)). |
| `info` | Each listening address, addresses that stop listening, agent connections, reloads, and shutdown. |
| `debug` | Detail for diagnosing problems, such as opening new shared HTTP/2 connections to upstream proxies, and messages that Go libraries write to the standard logger. |

## Main log

Main log lines have a timestamp, a level, and a message:

```text
2026-11-28T10:15:02.123+07:00 [info] listening on 127.0.0.1:8080 (HTTP)
2026-11-28T10:15:02.123+07:00 [info] listening on [::1]:8080 (HTTP)
2026-11-28T10:15:02.124+07:00 [warn] proxy.auth is enabled on a plain HTTP listener, so client credentials are not encrypted
2026-11-28T10:15:02.124+07:00 [warn] log.access.enabled is false, so access logs (including request and authentication failures) are not written
2026-11-28T10:15:12.002+07:00 [error] configuration reload failed (reload command): config /etc/http-proxy.json: proxy.tls: switching the client listener between HTTP and HTTPS requires a restart
```

The main log records application and lifecycle events only. Per-request failures, authentication failures, and connection-level errors go strictly to the access log. The `http.Server` of each program also receives the messages of Go's HTTP libraries. Panics (`http: panic serving ...`, `http2: panic serving ...`) and accept errors (`http: Accept error ...`) go to the main log at `error`. Only these errors of a client's connection go to the access log: `http: TLS handshake error from ...`, `http2: server: error reading preface from client ...`, `http2: server connection error from ...`, `timeout waiting for SETTINGS frames from ...`, and `http2: received GOAWAY ...`. Any other library message, such as `http: superfluous response.WriteHeader call ...`, goes to the main log at `debug`, where [repeated](#repeated-events) messages are aggregated. The errors on the link of the agent to the reverse proxy go only to the main log, never as access lines: the preface and connection errors at `debug`, and panics at `error`. The link has no listener, so it has no accept errors. Go libraries quote what a peer sent in their messages, so every line that comes from a library, whichever log it goes to, has each quoted string replaced with `"..."`. So does the error of a request that fails while its body from the client is read or while it is written to the destination, such as `malformed MIME header: missing colon: "..."` or `net/http: invalid trailer field name "..."`. An HTTP/2 stream error of such a request has no cause. A message without quotes, such as `invalid byte in chunk length`, and a dial error with the name of its upstream are not changed. Library messages look like `HTTP/2 preface error: bogus greeting \"...\"` in the `error=` field of the access log, or `Unsolicited response received on idle HTTP channel starting with "..."; err=<nil>` in the main log. For a panic, the panic value before the goroutine stack is changed, and the stack is kept. When `log.access.enabled` is `false`, the program logs `log.access.enabled is false, so access logs (including request and authentication failures) are not written` at startup and on reload. When `log.access.enabled` is `true` without `log.access.file`, it logs `log.access.file is not set, so access logs are written to stderr`.

The insecure-setting warnings are `proxy.auth is enabled on a plain HTTP listener, so client credentials are not encrypted`, `agent_listener.tls is not set, so agent credentials and traffic are not encrypted` (or `proxy.tls`, if agents [share the addresses of clients](reverse-proxy.md#one-port-for-clients-and-agents)), and `agent.address uses plain HTTP, so agent credentials and traffic are not encrypted`.

If the program stops with an error while the main log is a file, the error is also written to that file, as an `error` line that starts with `stopped:`. Otherwise it would appear only on standard error, which nobody may be reading.

## Access log

The access log has a line for each request or connection event that ends, without a level. This includes successful requests, failed requests (`502`, `500`, `400`), requests refused by a [routing rule](routing.md#blocked-destinations) (`403`), client authentication failures (`407`), rejected registrations of agents (`401`, `426`, `503`), logins refused after too many [failed logins](advanced.md#failed-logins) (`429`), connections closed for not authenticating within `auth_timeout`, connections closed for being over a [connection limit](advanced.md#connection-limits), and client TLS handshake or HTTP protocol errors. The failures of peers that have not authenticated are summarized when they repeat (see [Repeated events](#repeated-events)). A long request also has an earlier open line (see [Open lines](#open-lines)):

```text
2026-11-28T10:15:09.551+07:00 127.0.0.1:53422 alice "CONNECT example.com:443 HTTP/1.1" 200 sent=5123 received=812 duration=1.234s route=office
2026-11-28T10:15:11.020+07:00 127.0.0.1:53430 alice "GET http://x.test/ HTTP/1.1" 502 sent=24 received=0 duration=30.001s route=(direct) error="dial tcp 10.0.0.5:80: i/o timeout"
2026-11-28T10:15:12.400+07:00 127.0.0.1:53435 - "GET http://x.test/ HTTP/1.1" 407 sent=30 received=0 duration=0s route=(undef) error="authentication failed as \"alice\""
2026-11-28T10:15:12.900+07:00 127.0.0.1:53436 alice "GET http://a..example/ HTTP/1.1" 400 sent=20 received=0 duration=0s route=(undef) error="invalid destination: host name has an empty label"
2026-11-28T10:15:13.000+07:00 203.0.113.9:51234 - "POST /_reverse/register HTTP/1.1" 401 sent=13 received=0 duration=0s route=(agent) error="authentication failed as \"remote\""
2026-11-28T10:15:40.000+07:00 127.0.0.1:53440 - - - sent=0 received=0 duration=10s route=(undef) error="closed: no accepted request within 10s"
```

The fields are:

- The client address.
- The authenticated proxy user.
- The request line, in quotes (or `-` for connection-level errors before a request, such as TLS handshake errors, `auth_timeout`, or a connection limit).
- The response status.
- `sent=` and `received=`, the bytes sent to and received from the client.
- `duration=`.
- `route=`, which is `(direct)`, `(blocked)` (a routing rule blocks the destination), `(agent)` (the registration of an agent, and every connection to the addresses in `agent_listener.listen` of a `reverse-proxy`), `(undef)` (when no route was selected), or the name of the upstream.
- `error=`, only if the request or connection failed. It names the reason. The reasons of a rejected login are:
  - `no credentials`, when the request has no header with the `Basic` scheme.
  - `invalid credentials`, when that header is not valid Basic credentials.
  - `authentication failed as "<user>"`, when the user name has the [format of a username](configuration.md#credentials) but no credential matches.
  - `authentication failed: invalid username`, when the user name does not have that format. The log does not contain such a name, which a client can make as long or as odd as it likes. Passwords are never logged.
  - `too many failed logins`, the `429` of a login that is refused whatever its credentials are. See [Failed logins](advanced.md#failed-logins).

  The header is `Proxy-Authorization` for clients and `Authorization` for agents, and both are read in the same way.

  An agent whose connection fails after the reverse proxy has accepted its registration has a line with the status `101`. Its reason is `agent link: <error>`, `server closed`, or `the credentials changed while the agent connected`. An agent that connects has no line here, because the main log has one.

  A destination that the program refuses before it looks anything up is a `400` with `invalid destination: <reason>`. See [Destination rules](routing.md#destination-rules).

A field without a value is `-` (or `(undef)` for `route=`), such as the client address of a request that came through the reverse proxy to an agent. Passwords and credentials are never logged. The request line is the request target as the client sent it, with only a password replaced by `xxxxx`: a CONNECT to `alice:s3cret@example.com:443` shows `alice:xxxxx@example.com:443`, and a request for `http://alice:s3cret@example.com/` shows `http://alice:xxxxx@example.com/`. This holds for every method and for every form of target, such as `//alice:s3cret@example.com/`. When it is not clear where the user name ends and the password starts, more is replaced: `http:alice:pw@h/` shows `http:xxxxx@h/`. A path such as `/users/a@b` is not changed.

### Line length

A client decides what its request line, its user name, and its errors say, so each field has a limit, counted in bytes of the text as it is written, after escaping. The client and the user are not quoted, so they never contain a space, and the access log writes a space in them as `\x20`:

| Text | Limit |
| --- | --- |
| The request line, with its quotes | 2048 |
| The value of `error=`, with its quotes | 1024 |
| The client and the user | 256 |
| A message in the main log | 4096 |

A value that does not fit loses its middle. The start and the end stay, with a marker between them that counts the bytes of the original text that were left out. The marker of a quoted field, the request line or `error=`, is `[...N bytes omitted...]`. The marker of the client or the user is `[...N_bytes_omitted...]`, with underscores, so that it has no space either:

```text
2026-11-28T10:15:14.100+07:00 127.0.0.1:53440 - "GET http://example.com/aaaa[...100000 bytes omitted...]aaaa HTTP/1.1" 407 sent=30 received=0 duration=0s route=(undef) error="no credentials"
```

The access log writes a quoted value with the escapes of the Go language (`\"`, `\n`, `\xNN`, `\uNNNN`), so that it has only printable ASCII. The main log writes a message on one line, with `\n`, `\r`, and `\t` for line breaks and tabs, `\xNN` for any other ASCII control character and for any byte that is not valid UTF-8, and `\uNNNN` for any other control character, for the line and paragraph separators (U+2028 and U+2029), and for the bidirectional controls, such as U+202E. Other text is written as it is.

### Repeated events

A client without credentials can make a program log a line for each request. For the failures of peers that have not authenticated, and for the errors of a connection, the access log writes the first one in full, and counts the others. When the window of 10 seconds ends, a summary line says how many were counted:

```text
2026-11-28T10:15:10.000+07:00 203.0.113.9 - - 407 route=(undef) error="no credentials" (4211 more events happened)
```

These failures are aggregated. A request that passed authentication is never aggregated.

- `no credentials`, `invalid credentials`, `authentication failed: invalid username`, and `authentication failed as "<user>"`, for the `407` of a client and the `401` of an agent.
- `too many failed logins`, the `429` of a [refused login](advanced.md#failed-logins).
- `closed: no accepted request within <time>`, for a connection that did not make an accepted request within `auth_timeout`.
- `closed: over the limit of <number> open connections (advanced.listeners.max_connections)` and `closed: over the limit of <number> pending connections from one address (advanced.listeners.max_pending_per_address)`, for a connection over a [connection limit](advanced.md#connection-limits).
- The errors of a connection, with the text that the access log has for each: `TLS handshake error`, `HTTP/2 preface error`, `http2: server connection error`, `http2: received GOAWAY`, and `timeout waiting for SETTINGS frames`.
- `agent upgrade required`, the `426` for a request to the addresses in `agent_listener.listen` that is not the registration of an agent. Without `agent_listener`, it is the `426` for a registration at the addresses in `listen` that cannot become an agent connection, such as one without `Connection: Upgrade` or one over HTTP/1.0.

Events are the same when their client, route, kind of failure, status, and detail are the same. The client is its IPv4 address without the port, or the /64 prefix of an IPv6 address, which a summary shows as `2001:db8:1:2::/64`. The detail is the user name of `authentication failed as "<user>"`, the time of `closed: no accepted request within <time>`, and the number of a connection limit. Other kinds have none, so the summary of a TLS handshake error does not give the reason, and only the first line has it. A client that sends `no credentials` and `authentication failed as "alice"` has two events, each with its own first line and summary.

The windows start at multiples of 10 seconds on the clock, such as `10:15:10`, whatever time the first event comes. An event that does not repeat in its window has no summary. A summary has no request, `sent=`, `received=`, or `duration=`, and has `-` for a client that the event did not have, or for a status that it did not have.

A window tells apart at most 10,000 different events. After that, the events are not written in full. They are counted by route, kind, and status for all clients, and the summary of the window says `(other_clients)` and counts all of them: `(N events happened)`. The detail is left out of these summaries, so a name does not appear.

A summary is written when its window ends, even when a [reload](reload.md#log-files) has disabled the access log in between, and when the program stops. While the access log is disabled, events are neither written nor counted.

The main log aggregates in the same way, in windows of 10 seconds, the lines that Go libraries repeat: the `http: Accept error` lines, which Go repeats for as long as a program cannot accept connections, and the library messages at the `debug` level. The first is written, and the summary is the message and `(N more events happened)`. Messages that differ only in the time of the next try are the same. After 10,000 different messages in a window, the rest is counted as `(other messages)`. The summary of a window is written even if a [reload](reload.md#log-files) has raised `log.level` since the events were counted, and it comes before the first line of the same event in the next window.

The agent does the same for the warning that it cannot connect to the reverse proxy, which it would write at every retry, in windows of one minute. The warnings are the same when their text is the same without the delay that they end with and without the local address and port of a network error, so a new reason is written in full. See [Agent connection failures](reverse-proxy.md#agent-connection-failures).

### Open lines

A request that runs for a long time would not appear until it ends, so it is logged twice. The first line, the open line, is written while the request is still running. It has the client, the user, the request line, and the status, then `open` and the route. It has no byte counts, duration, or error. The line that is written when the request ends is the complete one above:

```text
2026-11-28T10:15:09.551+07:00 127.0.0.1:53422 alice "CONNECT example.com:443 HTTP/1.1" 200 open route=office
2026-11-28T10:16:43.785+07:00 127.0.0.1:53422 alice "CONNECT example.com:443 HTTP/1.1" 200 sent=5123 received=812 duration=1m34.234s route=office
```

A tunnel gets its open line as soon as it is established, when the proxy sends the `200`. Any other request gets one when its response is still running 5 seconds after the status and headers were sent to the client, which the proxy sends as soon as they arrive from the destination. A request that ends sooner has only the single complete line.

An open line is written only while the access log is enabled. Once an open line is written, the line that ends the request is always written, even if a [reload](reload.md#log-files) has disabled the access log in between. If a request has an open line and no complete line, the request was lost: the program was killed or crashed, or it stopped while the request was still running (see [Shutdown](#shutdown)).

### Shutdown

When the program stops after `SIGINT` or `SIGTERM`, it closes every open client connection, including tunnels. It then waits for the running requests to end, so that their access log lines are written. The wait is at most 5 seconds in total, counted from the start of the shutdown. A request that is still running then has no complete line, and the program logs a `warn`:

```text
2026-11-28T10:20:01.002+07:00 [warn] 2 requests were still running at shutdown; their access log lines are lost
```

For one request, the message is `1 request was still running at shutdown; its access log line is lost`.

A `reverse-proxy` also waits for the connections of its agents to end, so that it writes the line about each one before the log closes (`agent "<name>" from <address> disconnected`). If requests of agents are still running when the wait ends, it logs `2 requests of agents were still running at shutdown; their log lines are lost`, or for one request `1 request of an agent was still running at shutdown; its log line is lost`.

An `agent` also waits for its tunnels, for at most 5 seconds, whenever its connection to the reverse proxy ends, and when it exits. The message depends on what follows, and only the first case loses access log lines:

- `at shutdown`, when the agent stops, either because it received `SIGINT` or `SIGTERM` or because the reverse proxy asked it to exit. See [Agent connections](reverse-proxy.md#agent-connections).
- `when the connection to <address> ended`, when the agent connects again afterwards, such as after it lost the connection or after a [reload](reload.md#agent-connection-settings) that makes it reconnect. The agent keeps running, so the requests write their access log lines when they end. If the agent stops while it waits, the message is the one for `at shutdown`, with the lines lost. For example: `2 requests were still running when the connection to https://proxy.example.net:8443 ended; their access log lines are written when they end`. For one request, the message ends with `its access log line is written when it ends`.

## Rotate log files

Rename the log files, then run `reload` with the same configuration file:

```sh
mv /var/log/http-proxy/error.log /var/log/http-proxy/error.log.1
./http-proxy reload -c config.json
```

A reload reopens the log files, so the program writes to new files from then on. A rotation tool such as [logrotate](https://github.com/logrotate/logrotate) can run the `reload` command after it renames the files. If a file cannot be opened, the reload fails and the program keeps the files that it has.
