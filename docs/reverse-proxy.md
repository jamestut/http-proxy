# Reverse proxy and agent

Use `reverse-proxy` with `agent` when the network that reaches your destinations can only make outgoing connections. Run the `agent` in that network. It connects out to the `reverse-proxy`, which your clients can reach.

Clients send requests to the reverse proxy, which applies its routing rules. For traffic routed to an upstream, the agent registered for that upstream makes the connection. The agent then applies its own routing rules. See [Routing](routing.md).

## Set up

### 1. Download

Download both programs from the [releases page](https://github.com/jamestut/http-proxy/releases), each for the platform that runs it. The asset names are `reverse-proxy-<os>-<arch>.tar.xz` and `agent-<os>-<arch>.tar.xz`, with the same `<os>-<arch>` names as in [Get started](../README.md#1-download). Unpack and prepare them in the same way:

```sh
tar -xf reverse-proxy-linux-x64.tar.xz
chmod +x reverse-proxy-linux-x64
mv reverse-proxy-linux-x64 reverse-proxy
```

### 2. Create a certificate

Agents can connect to the reverse proxy over HTTPS or over plain HTTP. On plain HTTP, agent credentials and traffic are not encrypted, and both programs log a warning. On an untrusted network, use HTTPS by setting `agent_listener.tls`, or `proxy.tls` if clients and agents [share the port](#one-port-for-clients-and-agents), and an `https://` URL in `agent.address`. If you don't have a certificate, create a self-signed certificate that matches the address agents use. Replace `proxy.example.net` with your host name:

```sh
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout agent-server.key -out agent-server.crt \
  -subj /CN=proxy.example.net \
  -addext subjectAltName=DNS:proxy.example.net
```

For an IP address, use `subjectAltName=IP:<address>`. Keep the key on the reverse proxy machine, and copy only the certificate to the agent machine.

If agents reach the reverse proxy by several host names, one certificate can have all the names, or each name can have its own certificate. See [Several certificates](tls.md#several-certificates).

### 3. Configure the reverse proxy

Copy [`examples/reverse-proxy.example.jsonc`](../examples/reverse-proxy.example.jsonc) to `reverse-proxy.json`, and edit these keys:

- `listen` is the list of addresses for proxy clients.
- `agent_listener` is optional, and gives agents addresses of their own. Remove it to let agents connect to the addresses in `listen`, see [One port for clients and agents](#one-port-for-clients-and-agents). It sets the addresses that agents connect to (`agent_listener.listen`), and optionally `agent_listener.tls` to serve agents over HTTPS. Uncomment `agent_listener.tls` if agents connect with an `https://` address, and keep one entry for each certificate that you have. See [Listen addresses](configuration.md#listen-addresses). Agents must be able to reach these addresses, so check your firewall.
- `proxy.auth` lists the client users.
- Each entry in `proxy.upstreams` describes one agent. Its name is the username of the agent, so it follows the [username rules](configuration.md#credentials), and its `password` is the password of the agent. It has no `host`.
- `proxy.defaults` and the routing rules decide which destinations go to which agent.

Replace the example passwords.

### 4. Configure the agent

Copy [`examples/agent.example.jsonc`](../examples/agent.example.jsonc) to `agent.json`, and edit these keys:

- `agent.address` is the URL of an address in `agent_listener.listen`, or in `listen` if the reverse proxy has no `agent_listener`. Use `https://` if the certificates of those addresses are set, in `agent_listener.tls` or `proxy.tls`, and `http://` otherwise.
- `agent.auth.username` must be the name of one upstream on the reverse proxy, and `agent.auth.password` its `password`.
- `agent.ca` is needed for an `https://` address if the certificate is self-signed or from a private CA. Uncomment it and set it to the certificate file. See [Trusted certificates](tls.md#trusted-certificates).
- `agent.connect_proxy` is needed only if the agent can reach the reverse proxy through an HTTP proxy only. Uncomment it and set the proxy. Remove its `auth` if that proxy needs none.

The agent applies its own routing rules to the traffic it receives, in the same format as for `http-proxy`. The example has an upstream and a domain rule that you must edit. To connect to every destination directly, remove `upstreams`, `defaults`, `ip`, and `domain` from its `proxy` object. The agent has no clients of its own, so `proxy.auth` and `proxy.tls` are not allowed there.

### 5. Run and verify

Run each program on its machine:

```sh
./reverse-proxy run -c reverse-proxy.json
./agent run -c agent.json
```

The agent logs `connected to ...`, and the reverse proxy logs `agent "remote" connected from ...`. If the agent cannot connect, it logs the reason and retries. See [Agent connection failures](#agent-connection-failures).

On the reverse proxy machine, send a test request:

```sh
curl --proxy http://127.0.0.1:8080 --proxy-user alice:example-client-password -I https://example.com/
```

A `407` response means the client credentials are wrong or missing. A `403` response means a routing rule blocks the destination, in the reverse proxy or in the agent. See [Blocked destinations](routing.md#blocked-destinations). A `502` response means the request failed after routing. If the `error=` field of the request's line in the [access log](logging.md#access-log) says `reverse agent "remote" is not connected`, the agent for that upstream is not connected. If it says `reverse agent "remote" already has <number> open tunnels` or `reverse agent "remote" refused the tunnel`, the reverse proxy or the agent has reached its tunnel limit. See [Tunnel limit](advanced.md#tunnel-limit).

## One port for clients and agents

Without `agent_listener` in its configuration, the reverse proxy serves clients and agents on the same addresses, the ones in `listen`. One open port is then enough:

```json
{
  "listen": [{"host": "0.0.0.0", "port": 8443}],
  "proxy": {
    "tls": [{"cert": "server.crt", "key": "server.key"}],
    "auth": {"alice": {"password": "example-client-password"}},
    "upstreams": {"remote": {"password": "example-agent-password"}},
    "defaults": {"ip": "remote", "domain": "remote", "unqualified_domain": "remote"}
  }
}
```

- `proxy.tls` applies to both. With it, agents use an `https://` address. Without it, the credentials and the traffic of agents are not encrypted, and the program logs a warning. To serve only one of the two over HTTPS, give agents their own `agent_listener`.
- Clients can use every protocol that they can use without agents on the port. An agent is recognized by its registration request, see [How an agent registers](#how-an-agent-registers). Every other request is a request of a client.
- Client users and agents stay separate. The credentials of an upstream do not let a client in, and those of a client do not register an agent.
- The [connection limits](advanced.md#connection-limits) count clients and agents together, because they share the addresses. Failed logins are still counted separately.

With `agent_listener`, even if it is empty, agents connect only to its addresses, and clients only to those in `listen`. Use it if a firewall should treat the two differently. Adding or removing it needs a restart, see [Adding or removing the agent listener](reload.md#adding-or-removing-the-agent-listener).

## How an agent registers

An agent opens a connection and sends an HTTP/1.1 request, `POST /_reverse/register`, with its credentials and the header `Upgrade: reverse-agent-h2`. If the reverse proxy accepts them, it answers `101 Switching Protocols`, and the connection becomes the link that carries the tunnels. See [The agent link](advanced.md#the-agent-link). Anything between the two that handles HTTP itself, such as a load balancer, must pass such an upgrade on. One that forwards TCP works without settings.

On the addresses of `agent_listener`, any other request is answered with `426 Upgrade Required`.

## Agent connections

- Each upstream has one active agent. A new agent with the same username and password replaces the old one, which exits. The old agent's tunnels are closed.
- Removing an upstream and reloading the reverse proxy also makes its agent exit. Renaming an upstream counts as removing the old name and adding a new one, so the old agent exits and does not come back under the recommended [service manager setup](#run-under-a-service-manager). Set the new name as `agent.auth.username` of the agent, and start it again.
- Changing an upstream's `password` and reloading the reverse proxy disconnects its agent, which keeps retrying. It reconnects once its own `agent.auth.password` matches. Update the agent right after the reverse proxy, and [reload](reload.md#agent-connection-settings) it.
- A request routed to an upstream with no connected agent fails. It never falls back to a direct connection.
- The agent and the reverse proxy share one HTTP/2 connection, the link, which carries every tunnel of the agent. The number of tunnels, the data that each tunnel may hold unread, and the checks that find a dead link are set in `advanced.agent_link`. See [The agent link](advanced.md#the-agent-link).

An agent that exits because it was replaced or removed exits with status `0`, after it logs `the reverse proxy asked this agent to exit`.

## Agent connection failures

When the agent cannot connect, it logs a warning and tries again after `agent.retry_delay`, until it connects or you stop it:

```text
connection to https://proxy.example.net:8443 failed: <reason>; retrying in 5s
```

If a connection that worked is lost, the warning says `lost` instead of `failed`, and `reconnecting` instead of `retrying`.

The agent writes the first warning of a failure at once. The same warning within a minute is counted instead, and the end of the minute has a summary such as `connection to https://proxy.example.net:8443 failed: <reason> (11 more events happened)`. A different reason is written in full. The local address and port of a network error, which differ for every attempt, are not part of the summary: `read tcp 10.0.0.2:51234->10.0.0.9:8443: i/o timeout` in the first warning is `read tcp 10.0.0.9:8443: i/o timeout` in the summary. See [Repeated events](logging.md#repeated-events).

The reason after `failed:` tells you what to fix. A status in a reason is the code and its standard text, such as `407 Proxy Authentication Required`, whatever text the other side sent.

| Reason | Cause | What to do |
| --- | --- | --- |
| `dial tcp <address>: connect: connection refused` or `i/o timeout` | Nothing answers at the address. The reverse proxy is not running, the address or port is wrong, or a firewall blocks it. | Check `agent.address`. Check that the reverse proxy logged `listening for agents on` or `listening for clients and agents on` that port, and that a firewall allows it. |
| `tls: failed to verify certificate: x509: ...` | The agent does not trust the certificate, the host in `agent.address` is not in it, or it has expired. The text after `x509:` says which, such as `certificate signed by unknown authority`, `certificate is valid for proxy.example.net, not proxy.other.net` for a host name, or `cannot validate certificate for 10.0.0.5 because it doesn't contain any IP SANs` for an IP address that a certificate for names lacks. On macOS it can be a system status code, such as `OSStatus -26276`. | For a self-signed certificate or a private CA, set `agent.ca` to its file. Use a host in `agent.address` that is in the certificate. Make a new certificate if it has expired. |
| `the reverse proxy rejected the credentials for "<user>" (401 Unauthorized)` | `agent.auth` does not match the name and `password` of any upstream. The reverse proxy records the failed `401` attempt in its [access log](logging.md#access-log) with `route=(agent)`. | Set `agent.auth.username` to the name of the upstream and `agent.auth.password` to its `password`, including after you rename the upstream or change its password on the reverse proxy. |
| `registration failed: 429 Too Many Requests` | Logins from the agent's address failed too often, so the reverse proxy refuses them for a short time. See [Failed logins](advanced.md#failed-logins). | If the agent also logged that its credentials were rejected, fix `agent.auth`. Otherwise another agent or client behind the same address has wrong credentials. The agent gets in again by itself. |
| `proxy CONNECT: 407 Proxy Authentication Required` | The proxy in `agent.connect_proxy` refused the agent. Another status means that the proxy refused for another reason. | Check `host` and `auth` of `agent.connect_proxy`. |
| `proxy CONNECT: response headers larger than 64 KiB` | The proxy in `agent.connect_proxy` answered the CONNECT request with a status line and headers that are larger than 64 KiB. The agent accepts no more. | Check that `agent.connect_proxy` is an HTTP proxy. |
| `proxy CONNECT: malformed HTTP response` | The proxy in `agent.connect_proxy` answered the CONNECT request with something that is not HTTP. | Check that `agent.connect_proxy` is an HTTP proxy. |
| `registration failed: <status>`, with another status | Something answers at the address, but it does not accept agents. It can be the address for clients of a reverse proxy that has an `agent_listener`, or another web server or proxy. `400 Bad Request` can also mean that the address serves HTTPS and `agent.address` starts with `http://`. | Check that `agent.address` is an address from `agent_listener.listen`, or from `listen` if the reverse proxy has no `agent_listener`, and that it starts with `https://` if the address has certificates. |
| `registration failed: malformed HTTP response`, `registration failed: response headers larger than 64 KiB`, or `registration failed: the server switched to another protocol` | Something answers at the address, but it is not a reverse proxy. | Check `agent.address`, as in the row above. |
| `tls: first record does not look like a TLS handshake` | `agent.address` starts with `https://`, but the address serves plain HTTP. | Set `agent_listener.tls`, or `proxy.tls` if clients and agents share the port, or use `http://`. |

A connection that was lost after it worked, with a reason such as `connection closed`, can also be a reload on the reverse proxy that removed the listen address, or changed the credentials. The agent reconnects by itself.

## Run under a service manager

Run both programs under a service manager that starts them at boot and restarts them after a failure. Three settings matter:

- `Restart=on-failure`. Do not use `always`. An agent that another agent replaced, or whose upstream was removed, exits successfully on purpose. With `always`, it would start again, take the connection back, and make the other agent exit.
- `ExecReload=` runs the `reload` command with the same configuration path as `ExecStart=`. A program is identified by the program name and the absolute path of its file, so write the path in full, in both lines.
- `reload` must run as the same user and with the same environment as the program. The control socket is in `$XDG_RUNTIME_DIR/http-proxy/` or, when that is not set, in `http-proxy-<UID>/` under the temporary directory. A system service normally has no `XDG_RUNTIME_DIR`, but your login shell does, so a `reload` that you type in a shell can look in another directory than the one the service uses. `systemctl reload` runs `ExecReload=` with the user and environment of the unit, and so finds the socket. See [Control socket](command-line.md#control-socket).

An example unit for the reverse proxy, in `/etc/systemd/system/reverse-proxy.service`:

```ini
[Unit]
Description=Reverse proxy
After=network-online.target
Wants=network-online.target

[Service]
User=http-proxy
ExecStart=/usr/local/bin/reverse-proxy run -c /etc/http-proxy/reverse-proxy.json
ExecReload=/usr/local/bin/reverse-proxy reload -c /etc/http-proxy/reverse-proxy.json
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

An example unit for the agent, in `/etc/systemd/system/agent.service`:

```ini
[Unit]
Description=Agent for the reverse proxy
After=network-online.target
Wants=network-online.target

[Service]
User=http-proxy
ExecStart=/usr/local/bin/agent run -c /etc/http-proxy/agent.json
ExecReload=/usr/local/bin/agent reload -c /etc/http-proxy/agent.json
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

The user must be able to read the configuration file, and the certificate and key files that it names. Enable and start a unit with `systemctl enable --now reverse-proxy`, and reload it after a change to its file with `systemctl reload reverse-proxy`. The programs log to standard error, which the service manager collects, unless the `log` object says otherwise. See [Logging](logging.md).
