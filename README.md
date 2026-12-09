# HTTP proxy

An HTTP proxy that forwards HTTP requests and CONNECT tunnels, either directly or through other HTTP proxies. Rules based on the destination select the route.

The repository contains three programs:

| Program | Purpose |
| --- | --- |
| `http-proxy` | A standalone proxy for your clients. |
| `reverse-proxy` | A proxy for your clients that sends traffic through connected agents. |
| `agent` | Connects out to a `reverse-proxy` and forwards its traffic. |

Use `http-proxy` if the proxy can reach the destinations itself. Use `reverse-proxy` with `agent` if the network that reaches them can only make outgoing connections. See [Reverse proxy and agent](docs/reverse-proxy.md).

## Get started

These steps set up `http-proxy` on macOS or Linux. The other two programs work the same way, with the extra steps in [Reverse proxy and agent](docs/reverse-proxy.md).

### 1. Download

Download `http-proxy-<os>-<arch>.tar.xz` from the [releases page](https://github.com/jamestut/http-proxy/releases). The `<os>-<arch>` part is one of:

| Platform | Name |
| --- | --- |
| macOS on Apple silicon | `darwin-arm64` |
| Linux on ARM64 | `linux-arm64` |
| Linux on x64 | `linux-x64` |

Unpack the file, make it executable, and optionally give it a shorter name:

```sh
tar -xf http-proxy-linux-x64.tar.xz
chmod +x http-proxy-linux-x64
mv http-proxy-linux-x64 http-proxy
```

On macOS, a file that you download with a browser is quarantined, and Gatekeeper refuses to run it. Clear the flag with `xattr -d com.apple.quarantine <file>`.

### 2. Configure

Copy [`examples/http-proxy.example.jsonc`](examples/http-proxy.example.jsonc) from the repository to `config.json`. The file can have comments, and a comment above each key explains it. See [Configuration](docs/configuration.md) for how the file is read.

Edit these keys:

- `listen` is the list of addresses that clients connect to. By default the proxy accepts connections only from the same machine. To accept connections from other machines, see [Listen addresses](docs/configuration.md#listen-addresses).
- `proxy.auth` lists the users allowed to use the proxy. Replace the example password, or remove the section to allow anyone who can connect.
- `proxy.upstreams` names the proxies that traffic can go through. Replace the example address and credentials.

To connect to every destination directly, remove `upstreams`, `defaults`, `ip`, and `domain` from the `proxy` object. See [Routing](docs/routing.md) to choose a route per destination, and [Route sets](docs/routing.md#route-sets) to choose it per user.

### 3. Run

```sh
./http-proxy run -c config.json
```

The proxy logs each address it listens on. It runs in the foreground until you press Ctrl+C or send `SIGTERM`.

### 4. Verify

Send a request through the proxy, using your own username and password:

```sh
curl --proxy http://127.0.0.1:8080 --proxy-user alice:example-password -I https://example.com/
```

Point other clients at the same address and credentials. A `407` response means the client credentials are wrong or missing. A `403` response means a [routing rule](docs/routing.md#blocked-destinations) blocks the destination. A `502` response means the proxy could not connect to the destination or the upstream. The reason is in the `error=` field of the request's line in the [access log](docs/logging.md#access-log), which is off by default. Set `log.access.enabled` to `true` to write it. See [Logging](docs/logging.md).

Client credentials are not encrypted on a plain HTTP listener. [Serve clients over HTTPS](docs/tls.md#serving-clients-over-https) if they connect over an untrusted network.

## Documentation

- [Reverse proxy and agent](docs/reverse-proxy.md): set up `reverse-proxy` and `agent`, how agents connect, and how to run them under a service manager.
- [Configuration](docs/configuration.md): how the configuration file is read, how to read an error, listen addresses, credentials, and time values.
- [Routing](docs/routing.md): choose a route per destination or per user, and set up upstreams.
- [TLS and certificates](docs/tls.md): serve clients over HTTPS, and trust a private CA.
- [Advanced settings](docs/advanced.md): time limits, connection limits, buffer sizes, and TCP settings, and what they protect against.
- [Logging](docs/logging.md): log levels, the access log, and log rotation.
- [Reload](docs/reload.md): change the configuration of a running program.
- [Command line](docs/command-line.md): commands, exit codes, and the control socket.
- [Contributing](CONTRIBUTING.md): build from source, run the checks, and make a release.

The three files in [`examples/`](examples) list every key that each program accepts.
