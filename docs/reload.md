# Reload

A running program can read its configuration file again without a restart. Not every key can change this way. The outcome for each key is in its example file. See [Configuration](configuration.md).

## Reload a running program

Edit the configuration file, then run `reload` with the same file that you started the program with:

```sh
./http-proxy reload -c config.json
```

The command prints `configuration reloaded` when the program applied the new configuration. `reverse-proxy` and `agent` reload the same way. Under a service manager, see [Run under a service manager](reverse-proxy.md#run-under-a-service-manager). The [command line](command-line.md#control-socket) page explains how `reload` finds the running program.

The program logs each reload at the `info` level, and each failed reload at the `error` level.

## What a reload checks

The program validates the whole configuration before it applies any of it. A reload fails if the file is invalid, or if it changes a key that needs a restart. A failed reload changes nothing. The program keeps running with its current configuration, the `reload` command exits with status `1`, and the error has the same wording as the one that `run` would print. See [Reading an error message](configuration.md#reading-an-error-message).

The only part of a reload that can apply partly is opening listen addresses. See [Listen addresses](#listen-addresses).

Open tunnels and connections keep the settings they started with, except where this page says otherwise.

## Outcomes

Each key in the example files has one of these outcomes:

- **Applies**: used from the reload on. Requests that are already in progress finish with the old settings.
- **Next connection**: used by connections made after the reload. Connections that are already open keep the old value.
- **Restart**: restart the program to make the change. A reload that changes the key is rejected.
- **Reconnects at once**: the agent closes its connection and connects again with the new value. This is only for some keys of the `agent`.

The sections below cover the keys whose reload needs more explanation.

## Listen addresses

A reload applies changes to `listen` and `agent_listener.listen` without a restart. The reload first checks the whole configuration, and an invalid one changes nothing. Then:

1. Addresses that are open and still in the configuration keep their connections.
2. Addresses that you removed stop listening, and their open connections are closed. Each is logged at `info`, such as `stopped listening on 127.0.0.1:8080 (HTTP) because it was removed from the config; closed 2 open connections`. An agent that connected through a removed address disconnects and keeps retrying.
3. Addresses that you added open. An address can move from `listen` to `agent_listener.listen`, or the other way, in one reload.

An added address that cannot be opened is logged at `error`, such as `listen[1]: listen tcp4 0.0.0.0:8080: bind: address already in use`. The rest of the reload still applies, and the `reload` command still succeeds, so check the log after a reload that adds an address. The next reload tries again to open every address in the configuration that is not open, including default addresses that were skipped.

If no address is open, the program logs the `error` `listen: not listening on any address` and keeps running, so that a later reload can fix it.

For the rules that an address must follow, and what each family covers, see [Listen addresses](configuration.md#listen-addresses).

## Switching between HTTP and HTTPS

Adding or removing `proxy.tls` or `agent_listener.tls` needs a restart, because it switches the client listener or the agent listener between HTTP and HTTPS. A reload that does this is rejected:

```text
http-proxy: reload: config /etc/http-proxy/config.json: proxy.tls: switching the client listener between HTTP and HTTPS requires a restart
reverse-proxy: reload: config /etc/http-proxy/reverse-proxy.json: agent_listener.tls: switching the agent listener between HTTP and HTTPS requires a restart
```

## Adding or removing the agent listener

In `reverse-proxy`, adding or removing `agent_listener` needs a restart, because it decides whether agents have their own addresses or [share those of clients](reverse-proxy.md#one-port-for-clients-and-agents). A reload that does this is rejected:

```text
reverse-proxy: reload: config /etc/http-proxy/reverse-proxy.json: agent_listener: adding or removing the agent listener requires a restart
```

## Certificates

The certificates that a program serves to clients (`proxy.tls`) and those that `reverse-proxy` serves to agents (`agent_listener.tls`) can change on a reload. You can add, remove, and reorder the entries of a list. To renew a certificate, replace its files, or point the keys at new files, and run `reload`. TLS handshakes after the reload use the new list, and connections that are already open keep the certificate they have, even if it is no longer in the list. See [Several certificates](tls.md#several-certificates) for how the program chooses one.

The program compares the loaded certificates and keys and their order, not the file names, so renewing the files in place counts as a change. It logs one `warn` for each list that changed, and nothing for a list that is the same:

```text
proxy.tls changed; the new certificates apply to clients that connect afterwards, and connections already open keep the one they have
agent_listener.tls changed; the new certificates apply to agents that connect afterwards, and connections already open keep the one they have
```

If clients and agents [share the addresses](reverse-proxy.md#one-port-for-clients-and-agents), the list is `proxy.tls`, and the line says `clients and agents that connect afterwards`.

If any of the files cannot be loaded, the reload is rejected and the old certificates stay. Adding or removing `proxy.tls` or `agent_listener.tls` as a whole is not a change of certificates. See [Switching between HTTP and HTTPS](#switching-between-http-and-https).

## Agent connection settings

Some settings of the agent need a new connection to apply. When one of them changes, the agent reconnects at once. The open tunnels through the agent close, and requests routed to its upstream fail until the agent has reconnected. The agent logs the reason at the `info` level, such as `reconnecting to https://proxy.example.net:8443: configuration changed (agent.auth)`. The comment on each key in [`examples/agent.example.jsonc`](../examples/agent.example.jsonc) says whether it reconnects.

## Settings for later connections

Some settings apply only to connections that are made after the reload. The program does not reconnect for them, and logs a `warn` for each change. Certificates work the same way, see [Certificates](#certificates). The warnings read, for example:

```text
advanced.agent_link.ping_idle changed; the new value applies from the next connection
advanced.agent_link.ping_idle changed; the new value applies to agents that connect afterwards
advanced.listeners.auth_timeout changed; the new value applies to connections accepted afterwards
advanced.tcp.keepalive_idle changed; the new value applies to connections accepted or opened afterwards
```

The first is from the agent, and the second from the reverse proxy. If the same reload also changes a setting that makes the agent reconnect, the new connection uses the new values, and the agent logs no warning for the keys of `agent` and `advanced.agent_link`. A change to a key of `advanced.tcp` still logs its warning, because the key also applies to the connections that the agent opens for later requests. The comment on each key in the example files says which outcome it has.

## Advanced settings

The keys in `advanced` have all the outcomes in [Outcomes](#outcomes). See the `advanced` section of each example file for the outcome of each key, and [Advanced settings](advanced.md) for what the keys do. A reload that changes a key that needs a restart is rejected, like a change of the log file:

```text
http-proxy: reload: config /etc/http-proxy/config.json: advanced.listeners.idle_timeout: changing the idle timeout requires a restart
```

## Upstreams and their agents

In `reverse-proxy`, a reload of `proxy.upstreams` applies to new requests, and it also acts on the agent of each upstream that you removed, renamed, or gave new credentials. See [Agent connections](reverse-proxy.md#agent-connections) for what happens to each agent, and what to do next.

## Log files

Only `log.level` and `log.access.enabled` can change on a reload. A reload that changes where a log is written is rejected, because that needs a restart:

```text
http-proxy: reload: config /etc/http-proxy/config.json: log.file: changing the log file requires a restart
```

Every reload reopens the log files, which is how log rotation works. See [Rotate log files](logging.md#rotate-log-files).

Disabling `log.access.enabled` while requests are running: see [Open lines](logging.md#open-lines).
