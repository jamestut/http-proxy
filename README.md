# HTTP proxy

An HTTP proxy that forwards HTTP requests and CONNECT tunnels, either directly or through other HTTP proxies. Rules based on the destination select the route.

The repository contains three programs:

| Program | Purpose |
| --- | --- |
| `http-proxy` | A standalone proxy for your clients. |
| `reverse-proxy` | A proxy for your clients that sends traffic through connected agents. |
| `agent` | Connects out to a `reverse-proxy` and forwards its traffic. |

Use `http-proxy` if the proxy can reach the destinations itself. Use [`reverse-proxy` with `agent`](#reverse-proxy-and-agent) if the network that reaches them can only make outgoing connections.

## Get started

You need Go 1.26 or later on macOS or Linux.

### 1. Build

```sh
go build -o http-proxy ./src
```

### 2. Configure

Copy the example configuration:

```sh
cp examples/config.example.json config.json
```

Edit `config.json`:

- `listen` is the `host:port` that clients connect to. Use `:8080` to accept connections on all interfaces.
- `proxy.auth` lists the users allowed to use the proxy. Replace the example password, or remove the section to allow anyone who can connect.
- `proxy.upstreams` names the proxies that traffic can go through. Replace the example address and credentials.

To connect to every destination directly, remove `upstreams`, `defaults`, and `domain`. See [Routing](#routing) to choose a route per destination.

### 3. Run

```sh
./http-proxy run -c config.json
```

The proxy logs the address it listens on. It runs in the foreground until you press Ctrl+C or send `SIGTERM`.

### 4. Verify

Send a request through the proxy, using your own username and password:

```sh
curl --proxy http://127.0.0.1:8080 --proxy-user alice:example-password -I https://example.com/
```

Point other clients at the same address and credentials. A `407` response means the client credentials are wrong or missing. A `502` response means the proxy could not connect to the destination or the upstream.

Client credentials are not encrypted on a plain HTTP listener. [Enable HTTPS](#https) if clients connect over an untrusted network.

## Reverse proxy and agent

Clients send requests to `reverse-proxy`, which applies its routing rules. For traffic routed to an upstream, the agent registered for that upstream makes the connection. The agent then applies its own routing rules.

### 1. Build

Build each program on, or for, the machine that runs it:

```sh
go build -o reverse-proxy ./cmd/reverse-proxy
go build -o agent ./cmd/agent
```

### 2. Create a certificate

Agents connect to the reverse proxy over HTTPS, so it needs a certificate that matches the address they use. If you don't have one, create a self-signed certificate. Replace `proxy.example.net` with your host name:

```sh
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout agent-server.key -out agent-server.crt \
  -subj /CN=proxy.example.net \
  -addext subjectAltName=DNS:proxy.example.net
```

For an IP address, use `subjectAltName=IP:<address>`. Keep the key on the reverse proxy machine, and copy only the certificate to the agent machine.

### 3. Configure the reverse proxy

```sh
cp examples/reverse-proxy.example.json reverse-proxy.json
```

- `listen` is the address for proxy clients.
- `agent_listener` sets the address that agents connect to, and the certificate and key.
- `proxy.auth` lists the client users.
- Each entry in `proxy.upstreams` describes one agent. Its `auth` credentials must be unique, and it has no `host`.
- `proxy.defaults` and the routing rules decide which destinations go to which agent.

Replace the example passwords.

### 4. Configure the agent

```sh
cp examples/agent.example.json agent.json
```

- `agent.address` is the HTTPS URL of the agent listener.
- `agent.auth` must be identical to the `auth` object of one upstream on the reverse proxy.
- `agent.ca` is needed if the certificate is self-signed or from a private CA. See [Trusted certificates](#trusted-certificates). Add it inside `agent`:

```json
"ca": "agent-server.crt"
```

The example agent connects to destinations directly. To route through other proxies, add upstreams and rules to its `proxy` object, in the same format as for `http-proxy`. The agent has no clients of its own, so `proxy.auth` and a server certificate are not allowed there.

If the agent can reach the reverse proxy only through an HTTP proxy, add this inside `agent`. Omit `auth` if that proxy needs none:

```json
"connect_proxy": {
  "host": "http://proxy.example.net:3128",
  "auth": {"type": "basic", "username": "proxyuser", "password": "proxy-password"}
}
```

### 5. Run and verify

Run each program on its machine:

```sh
./reverse-proxy run -c reverse-proxy.json
./agent run -c agent.json
```

The agent logs `connected to ...`, and the reverse proxy logs `agent "remote" connected from ...`. If the agent cannot connect, it logs the reason and retries.

On the reverse proxy machine, send a test request:

```sh
curl --proxy http://127.0.0.1:8080 --proxy-user alice:example-client-password -I https://example.com/
```

### Agent connections

- Each upstream has one active agent. A new agent with the same credentials replaces the old one, which exits. The old agent's tunnels are closed.
- Removing an upstream and reloading the reverse proxy also makes its agent exit. Renaming an upstream counts as removing the old name and adding a new one, so the old agent exits and does not come back under the recommended service manager setup. Start the agent again after you rename an upstream.
- Changing an upstream's credentials and reloading the reverse proxy disconnects its agent, which keeps retrying. It reconnects once its own `agent.auth` matches. Update the agent right after the reverse proxy.
- A request routed to an upstream with no connected agent fails. It never falls back to a direct connection.

Run the agent under a service manager that restarts it after a failure, but not after a successful exit. Otherwise, a replaced agent restarts and takes the connection back.

## Command line

All three programs use the same commands:

```text
<program> run -c <path>     Start the program with a configuration file
<program> reload -c <path>  Reload the configuration of the instance started with <path>
<program> version           Show the version and build date
<program> help              Show the help
```

`--config` is the long form of `-c`. The exit status is `0` on success, `1` if a command fails, and `2` for invalid usage.

Each program can run one instance per configuration file.

### Logs and errors

All three programs write the same two logs. The main log records what the program does, and the optional access log records each proxied request. Both go to standard error unless the `log` object in the configuration file says otherwise. See [Logging](#logging).

Main log lines have a timestamp, a level, and a message:

```text
2026-11-28T10:15:02.123+07:00 [info] listening on 127.0.0.1:8080 (HTTP)
2026-11-28T10:15:02.124+07:00 [warn] proxy.auth is enabled on a plain HTTP listener, so client credentials are not encrypted
2026-11-28T10:15:11.020+07:00 [warn] request failed: 127.0.0.1:53430 alice "GET http://x.test/ HTTP/1.1" 502 route=direct error="dial tcp 10.0.0.5:80: i/o timeout"
2026-11-28T10:15:12.002+07:00 [error] configuration reload failed (SIGHUP): config /etc/http-proxy.json: listen: changing the listen address requires a restart
```

| Level | What it covers |
| --- | --- |
| `error` | A failed reload, a program that stops unexpectedly, a panic while serving a request, and a failure to accept connections. |
| `warn` | Insecure settings, failed agent logins, a lost or failed agent connection, and failed proxy requests. |
| `info` | Listening addresses, agent connections, reloads, and shutdown. |
| `debug` | Detail for diagnosing problems, such as TLS handshake errors from clients and tunnels through an agent. |

A failed proxy request is always logged as a warning with its error, even when the access log is off. A request that the client abandoned is not a failure, so it appears only in the access log.

Access log lines have one line per request, without a level. A tunnel is logged when it closes:

```text
2026-11-28T10:15:09.551+07:00 127.0.0.1:53422 alice "CONNECT example.com:443 HTTP/1.1" 200 sent=5123 received=812 duration=1.234s route=office
2026-11-28T10:15:11.020+07:00 127.0.0.1:53430 alice "GET http://x.test/ HTTP/1.1" 502 sent=24 received=0 duration=30.001s route=direct error="dial tcp 10.0.0.5:80: i/o timeout"
```

The fields are the client address, the proxy user, the request, the response status, the bytes sent to and received from the client, the duration, the route, and `error=` if the request failed. The route is `direct` or the name of the upstream. A field without a value is `-`, such as the client address of a request that came through the reverse proxy to an agent. Passwords and credentials are never logged.

If the program stops with an error while the main log is a file, the error is also written to that file.

Configuration errors name the file and, where possible, the field:

```text
http-proxy: run: config /etc/http-proxy/config.json: proxy.defaults.domain: unknown upstream "office"
```

## Reload configuration

Edit the configuration file, then run `reload` with the same file:

```sh
./http-proxy reload -c config.json
```

Sending `SIGHUP` does the same. `reverse-proxy` and `agent` reload the same way.

An invalid configuration is rejected and the current one stays active, and so is a change to a setting marked Restart below. Nothing from a rejected file is applied. Open tunnels and connections keep the settings they started with, except where the tables say otherwise.

The tables show what happens to each setting when you reload:

- **Applies**: used from the reload on. Requests that are already in progress finish with the old settings.
- **Restart**: restart the program to make the change.
- **Next connection**: used by connections made after the reload. Connections that are already open keep the old value.

Listen addresses are compared as text, so changing `:8080` to `0.0.0.0:8080` is rejected even though both listen on all interfaces.

The `log` keys behave the same in all three programs:

| Key | On reload |
| --- | --- |
| `log.level`, `log.access.enabled` | Applies. |
| `log.file`, `log.access.file` | Restart. |

### http-proxy

| Key | On reload |
| --- | --- |
| `listen` | Restart. |
| `proxy.tls` added or removed | Restart. |
| `proxy.tls.cert`, `proxy.tls.key` | Next connection. New TLS handshakes use the new certificate. |
| `proxy.auth`, `proxy.upstreams`, `proxy.defaults`, `proxy.ip`, `proxy.domain` | Applies to new requests. |

### reverse-proxy

| Key | On reload |
| --- | --- |
| `listen`, `agent_listener.listen` | Restart. |
| `proxy.tls` added or removed | Restart. |
| `proxy.tls.cert`, `proxy.tls.key` | Next connection. New client TLS handshakes use the new certificate. |
| `agent_listener.cert`, `agent_listener.key` | Next connection. Agents that connect after the reload see the new certificate. |
| `agent_listener.ping_idle`, `agent_listener.ping_timeout` | Next connection. Agents that are already connected keep the old values, and the reload logs a warning. |
| `agent_listener.shutdown_timeout` | Applies to agents that are asked to exit after the reload. |
| `proxy.auth`, `proxy.defaults`, `proxy.ip`, `proxy.domain` | Applies to new requests. |
| `proxy.upstreams` | Applies to new requests. Removing an upstream, renaming it, or changing its `auth` also affects its agent. See [Agent connections](#agent-connections). |

### agent

| Key | On reload |
| --- | --- |
| `agent.address`, `agent.auth`, `agent.connect_proxy`, `agent.ca` | Applies by reconnecting at once. The open tunnels through the agent are closed, and requests routed to its upstream fail until it has reconnected. |
| `agent.connect_timeout`, `agent.retry_delay`, `agent.ping_idle`, `agent.ping_timeout` | Next connection. The reload logs a warning, and the agent does not reconnect for these. |
| `proxy.upstreams`, `proxy.defaults`, `proxy.ip`, `proxy.domain` | Applies to new requests. |

The agent has no listen address, so none of its keys need a restart.

`reload` finds the running instance through a private socket in `$XDG_RUNTIME_DIR/http-proxy/`, or in `http-proxy-<UID>/` under the temporary directory if that variable is unset. Run `reload` as the same user and with the same environment as the running program, which matters when a service manager starts it.

## Configuration

Each program reads one JSON object. Unknown keys are rejected. The `proxy` object is required, even if empty. Relative certificate, key, CA, and log file paths start from the configuration file's directory.

### Listen addresses

Write addresses as `host:port`, with brackets around IPv6 addresses, such as `[::1]:8080`. An empty host listens on all interfaces. So do `0.0.0.0` and `[::]`, which normally accept both IPv4 and IPv6.

| Key | Program | Default |
| --- | --- | --- |
| `listen` | `http-proxy`, `reverse-proxy` | `127.0.0.1:8080` |
| `agent_listener.listen` | `reverse-proxy` | `127.0.0.1:8443` |

### Credentials

Every `auth` object uses `"type": "basic"`. Usernames may contain only lowercase ASCII letters and digits. Passwords must not be empty or contain control characters. Some clients and proxies do not support non-ASCII passwords.

### Routing

Routing keys belong in the `proxy` object:

| Key | Applies to |
| --- | --- |
| `ip` | IPv4 and IPv6 CIDR prefixes. The longest matching prefix wins. |
| `domain` | Domain names. The most specific match wins. |
| `defaults.ip` | IP addresses with no matching rule. |
| `defaults.domain` | Domain names with no matching rule. |
| `defaults.unqualified_domain` | Names without a dot, such as `localhost`, with no matching rule. |

Each value is an upstream name or `null`. Omitted defaults are `null`.

- For an IP address, `null` means connect directly.
- For a domain name, `null` means resolve the name locally, then route the resulting addresses by the IP rules.
- A domain routed to an upstream is passed to it without local resolution.

`example.com` matches only that name. `*.example.com` matches its subdomains but not `example.com`. Matching ignores case and a trailing dot.

In `http-proxy` and `agent`, each upstream has a `host`, which is an `http://` or `https://` proxy URL, and an optional `auth`. The upstream must support CONNECT. If it fails, the request fails without falling back to a direct connection.

Scoped IPv6 destinations, such as `fe80::1%eth0`, are not supported.

### HTTPS

To serve clients over HTTPS, with HTTP/2 support, add a certificate to the `proxy` object of `http-proxy` or `reverse-proxy`. Set both keys:

```json
"tls": {
  "cert": "server.crt",
  "key": "server.key"
}
```

Clients must trust the certificate and use an `https://` proxy URL.

Over HTTP/2, a tunnel closes when the destination stops sending. Use HTTP/1.1 for protocols that keep sending to the destination after that.

### Trusted certificates

The programs check the certificate of each HTTPS server they connect to: the reverse proxy, and `https://` upstreams. The certificate must match the host name in the URL and come from a trusted CA. Otherwise the connection fails before any credentials are sent. TLS inside a client's tunnel is between the client and the destination, so the client checks that certificate.

By default, only the system's trusted CAs are used. For a self-signed certificate or a private CA, set `ca` to the path of its PEM file, next to the URL it applies to:

- `agent.ca` for the reverse proxy at `agent.address`.
- `ca` in an upstream, for its `https://` host. Each upstream has its own `ca`:

```json
"upstreams": {
  "office": {"host": "https://proxy.example.net:8443", "ca": "office-ca.crt"}
}
```

The file adds to the system's trusted CAs and does not replace them. A certificate from a public CA for the same host name is also accepted.

### Logging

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

| Key | Default | Meaning |
| --- | --- | --- |
| `log.level` | `info` | The least severe level written to the main log: `error`, `warn`, `info`, or `debug`. |
| `log.file` | standard error | File for the main log. Lines are appended. |
| `log.access.enabled` | `false` | Write one access log line per request. |
| `log.access.file` | standard error | File for the access log. Lines are appended. |

The access log file is created at startup whenever it is set, even while the access log is disabled, so you can enable it with a [reload](#reload-configuration). Changing either file needs a restart.

A reload reopens the log files. After a log rotation tool renames them, run `reload` to start writing to new files.

### Timeouts

Values are durations such as `500ms`, `5s`, or `1m`.

| Key | Default | Meaning |
| --- | --- | --- |
| `agent.connect_timeout` | `30s` | Time limit for connecting to the reverse proxy. |
| `agent.retry_delay` | `5s` | Wait before reconnecting. |
| `agent.ping_idle` | `30s` | Idle time before the agent checks the connection. |
| `agent.ping_timeout` | `15s` | Time the agent waits for a reply to that check. |
| `agent_listener.ping_idle` | `30s` | Idle time before the reverse proxy checks the connection. |
| `agent_listener.ping_timeout` | `15s` | Time the reverse proxy waits for a reply to that check. |
| `agent_listener.shutdown_timeout` | `5s` | Time a replaced or removed agent has to disconnect. |

## Development

Run the tests:

```sh
go test ./...
```

Build all programs for macOS ARM64, Linux ARM64, and Linux x64 into `dist/`:

```sh
./build.sh
```

Add `--archive` to compress the binaries with `xz`.

The script embeds the build time in UTC and a version: the current commit's tag, or its short hash if it has none. A `-dev` suffix means the working tree had uncommitted changes. Binaries from a plain `go build` report `dev` and an unknown build date.

The Linux binaries from `build.sh` use Go's DNS resolver, which can behave differently from the system resolver on some networks.
