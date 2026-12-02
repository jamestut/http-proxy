# Logging

All three programs write the same two logs. The main log records what the program does, and the optional access log records each proxied request. Both go to standard error unless the `log` object in the configuration file says otherwise.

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
| `warn` | Insecure settings, default listen addresses that are skipped, reload changes that apply only to later connections, failed agent logins (see [Failed agent logins](#failed-agent-logins)), a lost or failed agent connection, and failed proxy requests. |
| `info` | Each listening address, addresses that stop listening, agent connections, reloads, and shutdown. |
| `debug` | Detail for diagnosing problems, such as TLS handshake errors from clients, connections that are closed for not authenticating in time, and tunnels through an agent. |

## Main log

Main log lines have a timestamp, a level, and a message:

```text
2026-11-28T10:15:02.123+07:00 [info] listening on 127.0.0.1:8080 (HTTP)
2026-11-28T10:15:02.123+07:00 [info] listening on [::1]:8080 (HTTP)
2026-11-28T10:15:02.124+07:00 [warn] proxy.auth is enabled on a plain HTTP listener, so client credentials are not encrypted
2026-11-28T10:15:11.020+07:00 [warn] request failed: 127.0.0.1:53430 alice "GET http://x.test/ HTTP/1.1" 502 route=direct error="dial tcp 10.0.0.5:80: i/o timeout"
2026-11-28T10:15:12.002+07:00 [error] configuration reload failed (SIGHUP): config /etc/http-proxy.json: proxy.tls: switching the client listener between HTTP and HTTPS requires a restart
```

A failed proxy request is always logged as a warning with its error, even when the access log is off. A request that the client abandoned is not a failure, so it appears only in the access log.

The insecure-setting warnings are `proxy.auth is enabled on a plain HTTP listener, so client credentials are not encrypted`, `agent_listener.tls is not set, so agent credentials and traffic are not encrypted`, and `agent.address uses plain HTTP, so agent credentials and traffic are not encrypted`.

If the program stops with an error while the main log is a file, the error is also written to that file, as an `error` line that starts with `stopped:`. Otherwise it would appear only on standard error, which nobody may be reading.

### Failed agent logins

`reverse-proxy` logs a failed login of an agent as a `warn`, such as `agent from 203.0.113.9:51234 failed authentication as "remote"`, or `agent from 203.0.113.9:51234 sent no credentials`. A client that tries again and again must not flood the log, so the program logs at most one of these lines every 10 seconds. The next line that it logs says how many it left out since the previous one:

```text
2026-11-28T10:15:20.001+07:00 [warn] agent from 203.0.113.9:51234 failed authentication as "remote" (37 similar messages suppressed)
```

A connection that does not authenticate in time is closed, and that is logged at the `debug` level. See [Clients that do not authenticate](advanced.md#clients-that-do-not-authenticate).

## Access log

The access log has one line per request, without a level. A tunnel is logged when it closes:

```text
2026-11-28T10:15:09.551+07:00 127.0.0.1:53422 alice "CONNECT example.com:443 HTTP/1.1" 200 sent=5123 received=812 duration=1.234s route=office
2026-11-28T10:15:11.020+07:00 127.0.0.1:53430 alice "GET http://x.test/ HTTP/1.1" 502 sent=24 received=0 duration=30.001s route=direct error="dial tcp 10.0.0.5:80: i/o timeout"
```

The fields are:

- The client address.
- The proxy user.
- The request line, in quotes.
- The response status.
- `sent=` and `received=`, the bytes sent to and received from the client.
- `duration=`.
- `route=`, which is `direct` or the name of the upstream.
- `error=`, only if the request failed.

A field without a value is `-`, such as the client address of a request that came through the reverse proxy to an agent. Passwords and credentials are never logged.

## Rotate log files

Rename the log files, then run `reload` with the same configuration file:

```sh
mv /var/log/http-proxy/error.log /var/log/http-proxy/error.log.1
./http-proxy reload -c config.json
```

A reload reopens the log files, so the program writes to new files from then on. A rotation tool such as [logrotate](https://github.com/logrotate/logrotate) can run the `reload` command after it renames the files. If a file cannot be opened, the reload fails and the program keeps the files that it has.
