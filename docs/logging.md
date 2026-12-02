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
| `debug` | Detail for diagnosing problems, such as opening new shared HTTP/2 connections to upstream proxies. |

## Main log

Main log lines have a timestamp, a level, and a message:

```text
2026-11-28T10:15:02.123+07:00 [info] listening on 127.0.0.1:8080 (HTTP)
2026-11-28T10:15:02.123+07:00 [info] listening on [::1]:8080 (HTTP)
2026-11-28T10:15:02.124+07:00 [warn] proxy.auth is enabled on a plain HTTP listener, so client credentials are not encrypted
2026-11-28T10:15:02.124+07:00 [warn] log.access.enabled is false, so access logs (including request and authentication failures) are not written
2026-11-28T10:15:12.002+07:00 [error] configuration reload failed (SIGHUP): config /etc/http-proxy.json: proxy.tls: switching the client listener between HTTP and HTTPS requires a restart
```

The main log records application and lifecycle events only. Per-request failures, authentication failures, and connection-level errors go strictly to the access log. When `log.access.enabled` is `false`, the program logs `log.access.enabled is false, so access logs (including request and authentication failures) are not written` at startup and on reload. When `log.access.enabled` is `true` without `log.access.file`, it logs `log.access.file is not set, so access logs are written to stderr`.

The insecure-setting warnings are `proxy.auth is enabled on a plain HTTP listener, so client credentials are not encrypted`, `agent_listener.tls is not set, so agent credentials and traffic are not encrypted`, and `agent.address uses plain HTTP, so agent credentials and traffic are not encrypted`.

If the program stops with an error while the main log is a file, the error is also written to that file, as an `error` line that starts with `stopped:`. Otherwise it would appear only on standard error, which nobody may be reading.

## Access log

The access log has a line for each request or connection event that ends, without a level. This includes successful requests, failed requests (`502`, `500`), client authentication failures (`407`), agent listener authentication and protocol rejections (`401`, `505`, `503`), connections closed for not authenticating within `auth_timeout`, and client TLS handshake or HTTP protocol errors. A long request also has an earlier open line (see [Open lines](#open-lines)):

```text
2026-11-28T10:15:09.551+07:00 127.0.0.1:53422 alice "CONNECT example.com:443 HTTP/1.1" 200 sent=5123 received=812 duration=1.234s route=office
2026-11-28T10:15:11.020+07:00 127.0.0.1:53430 alice "GET http://x.test/ HTTP/1.1" 502 sent=24 received=0 duration=30.001s route=(direct) error="dial tcp 10.0.0.5:80: i/o timeout"
2026-11-28T10:15:12.400+07:00 127.0.0.1:53435 - "GET http://x.test/ HTTP/1.1" 407 sent=30 received=0 duration=0s route=(undef) error="authentication failed as \"alice\""
2026-11-28T10:15:13.000+07:00 203.0.113.9:51234 - "POST / HTTP/2.0" 401 sent=13 received=0 duration=0s route=(agent) error="authentication failed as \"remote\""
2026-11-28T10:15:40.000+07:00 127.0.0.1:53440 - - - sent=0 received=0 duration=10s route=(undef) error="closed: no accepted request within 10s"
```

The fields are:

- The client address.
- The authenticated proxy user.
- The request line, in quotes (or `-` for connection-level errors before a request, such as TLS handshake errors or `auth_timeout`).
- The response status.
- `sent=` and `received=`, the bytes sent to and received from the client.
- `duration=`.
- `route=`, which is `(direct)`, `(agent)` (on the `reverse-proxy` agent listener), `(undef)` (when no route was selected), or the name of the upstream.
- `error=`, only if the request or connection failed. On `407` and `401` rejections, it names the failure reason (such as `"no credentials"` or `"authentication failed as \"<user>\""`).

A field without a value is `-` (or `(undef)` for `route=`), such as the client address of a request that came through the reverse proxy to an agent. Passwords and credentials are never logged.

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

An `agent` also waits for its tunnels, for at most 5 seconds, whenever its connection to the reverse proxy ends. The message depends on what follows:

- `at shutdown`, when the agent stops, either because it received `SIGINT` or `SIGTERM` or because the reverse proxy asked it to exit. See [Agent connections](reverse-proxy.md#agent-connections).
- `when the connection to <address> ended`, when the agent connects again afterwards, such as after it lost the connection or after a [reload](reload.md#agent-connection-settings) that makes it reconnect. For example: `2 requests were still running when the connection to https://proxy.example.net:8443 ended; their access log lines are lost`.

## Rotate log files

Rename the log files, then run `reload` with the same configuration file:

```sh
mv /var/log/http-proxy/error.log /var/log/http-proxy/error.log.1
./http-proxy reload -c config.json
```

A reload reopens the log files, so the program writes to new files from then on. A rotation tool such as [logrotate](https://github.com/logrotate/logrotate) can run the `reload` command after it renames the files. If a file cannot be opened, the reload fails and the program keeps the files that it has.
