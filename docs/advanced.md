# Advanced settings

The optional `advanced` object holds the tuning keys that most configurations never set. The defaults suit most networks. This page explains what the keys protect against and how they interact. Each key, with its default and what a [reload](reload.md#outcomes) does with it, is in the `advanced` section at the end of each example file:

- [`examples/http-proxy.example.jsonc`](../examples/http-proxy.example.jsonc)
- [`examples/reverse-proxy.example.jsonc`](../examples/reverse-proxy.example.jsonc)
- [`examples/agent.example.jsonc`](../examples/agent.example.jsonc)

The object has these groups. A program accepts only the groups that apply to it, and rejects any other group like an unknown key. All time values are whole seconds. See [Time values](configuration.md#time-values).

| Group | What it tunes | `http-proxy` | `reverse-proxy` | `agent` |
| --- | --- | --- | --- | --- |
| `listeners` | The connections that clients and agents make to the program. | yes | yes | no |
| `targets` | Reaching the destination of a request. | yes | yes | yes |
| `upstreams` | The shared HTTP/2 connections to upstream proxies. | yes | no | yes |
| `agent_link` | The HTTP/2 link between a reverse proxy and an agent. | no | yes | yes |
| `tcp` | Every TCP connection that a program accepts or opens. | yes | yes | yes |

In `reverse-proxy`, the `listeners` group applies to the client addresses (`listen`) and to the agent addresses (`agent_listener.listen`) alike. Agents that [share the addresses of clients](reverse-proxy.md#one-port-for-clients-and-agents) share their limits too.

## Clients that do not authenticate

A client that connects but never authenticates must not be able to hold a connection open. Three things make sure of it.

- A reply that rejects a request, such as `407 Proxy Authentication Required` from a proxy or `401 Unauthorized` for an agent, closes the connection. A client cannot keep a connection busy by sending a request, such as a chunked `POST`, and then never finishing its body. If the connection has had no accepted request, the program first discards what the client still sends, until the client closes its end or for up to a second. This lets a client that is still uploading read the reply. One that goes on uploading for longer can get a connection reset.
- A connection has `auth_timeout` to make its first accepted request. A request is accepted once it passes authentication. When `proxy.auth` is not set, every request that reaches routing counts. The registration of an agent is accepted when the agent authenticates. A connection that is not accepted in time is closed, and the program records that in the [access log](logging.md#access-log). Once a connection has had an accepted request, this timer never runs again.
- A client has `header_timeout` to send the headers of a request, and for HTTP/2 without TLS (h2c) the HTTP/2 preface.

A client without valid credentials can therefore hold a connection for at most `auth_timeout`, plus up to a second while the program closes it. The [connection limits](#connection-limits) bound how many connections it can hold at once, and the limit on [failed logins](#failed-logins) slows down guessing passwords. How much the program reads from a client that has not authenticated is limited too, see [Before the first accepted request](#before-the-first-accepted-request).

## Connection limits

Two limits cap the connections that clients and agents make to the program. The addresses of one `listen` setting share their counts. In `reverse-proxy`, `listen` and `agent_listener.listen` are counted separately. Without `agent_listener`, clients and agents are counted together.

- `max_connections` caps the open connections, including the ones that carry tunnels. An HTTP/2 connection counts once, however many requests and tunnels it carries.
- `max_pending_per_address` caps the connections from one client address that have no accepted request yet, in the sense of [Clients that do not authenticate](#clients-that-do-not-authenticate). It keeps one machine from taking every connection without logging in.

When the program closes a connection from a client that has sent data but had no accepted request, for example after a rejected login, a failed TLS handshake, or `header_timeout`, the connection can count against both limits for up to about 1.5 seconds longer if the client keeps its end open.

A client address is an IPv4 address, or the /64 prefix of an IPv6 address.

A connection over a limit is closed at once, without a reply. The program records that in the [access log](logging.md#access-log), which [summarizes the repeats](logging.md#repeated-events):

```text
2026-11-28T10:15:09.551+07:00 203.0.113.9:51234 - - - sent=0 received=0 duration=0s route=(undef) error="closed: over the limit of 64 pending connections from one address (advanced.listeners.max_pending_per_address)"
2026-11-28T10:15:20.000+07:00 203.0.113.9 - - - route=(undef) error="closed: over the limit of 64 pending connections from one address (advanced.listeners.max_pending_per_address)" (212 more events happened)
2026-11-28T10:17:41.020+07:00 198.51.100.7:40112 - - - sent=0 received=0 duration=0s route=(undef) error="closed: over the limit of 4096 open connections (advanced.listeners.max_connections)"
```

A connection is pending from the moment it opens, so also during the TLS handshake, and while a client that opened it ahead of time has not used it yet. A client that opens many connections at the same moment can therefore reach `max_pending_per_address` even with correct credentials. Raise it if many clients share one address, such as behind NAT or a TCP forwarder, or if many programs use the proxy from one machine.

A reload that lowers a limit closes nothing. New connections are refused until the count is below the limit again.

## Failed logins

`limit_auth_failures` slows down guessing passwords. It covers the logins of clients, when `proxy.auth` is set, and the logins of agents, which are counted separately.

- A [client address](#connection-limits) may fail 10 logins in a row, and then regains one every 6 seconds. These numbers have no setting.
- A failed login is a request with `Basic` credentials that are wrong or malformed. A request without credentials does not count, because many clients send one before they log in.
- While an address has no failure left, every login from it is refused with `429 Too Many Requests` and a `Retry-After` header, even with correct credentials, because the answer would otherwise still tell a guess apart. Like other rejections, this closes the connection. Tunnels that are already open stay open. A refused login does not count, so waiting is enough to get in again.

Clients that share an address, such as behind NAT or a TCP forwarder, share its failures, so one client with a wrong password can get the others refused for a short time.

The program remembers up to 10,000 addresses that failed lately. While there are that many, the failures of further addresses are not limited.

A refused login is in the [access log](logging.md#access-log) with `error="too many failed logins"`, which [summarizes the repeats](logging.md#repeated-events).

Setting `limit_auth_failures` to `false` and reloading also forgets the failures that were counted.

## Header size

The programs read at most 64 KiB of headers from a peer, and the limit has no setting. It protects the memory of the program from a peer that sends headers without end.

- A request from a client or an agent may have at most 64 KiB of request line and headers. An HTTP/1.1 request that has more is answered with `431 Request Header Fields Too Large`. A program that listens for HTTP/2 announces the limit as the largest header list, so a client that follows it does not send more.
- The reply of an upstream proxy to a CONNECT request, and the replies to an agent from the proxy in `agent.connect_proxy` and from the reverse proxy, may have at most 64 KiB of status line and headers. A larger reply fails the request with `upstream CONNECT failed: response headers larger than 64 KiB`, or the agent connection with `proxy CONNECT: response headers larger than 64 KiB` or `registration failed: response headers larger than 64 KiB`. A reply that is not valid HTTP fails in the same way, with `upstream CONNECT failed: malformed HTTP response`, `proxy CONNECT: malformed HTTP response`, or `registration failed: malformed HTTP response`. See [Agent connection failures](reverse-proxy.md#agent-connection-failures). The HTTP/2 connections to upstream proxies and the agent link have the same limit on what they receive.
- The reply of a destination server to a plain HTTP request that the program forwards may have at most 64 KiB of status line and headers as well. A larger reply fails the request with `502` and `error="response headers larger than 64 KiB"` in the [access log](logging.md#access-log). A reply with an invalid status line or invalid headers fails the request with `502` and `error="malformed HTTP response"`. A reply that breaks after its headers were sent to the client, so the status in the log is the one that was sent, has `error="read upstream response: malformed HTTP response"` for a bad chunk length, a malformed trailer, or a connection that closes inside the trailer, and `read upstream response: <error>` for a failure of the connection, such as `read upstream response: unexpected EOF`. When the plain HTTP request goes through an HTTP/2 tunnel, which an agent or an HTTP/2 upstream proxy uses, a failure of the tunnel is logged as the tunnel's error, such as `stream error: stream ID 3; INTERNAL_ERROR`, with the same prefix once the body has started.
- The logs never contain what a peer sent in a reply. A status is the code with its standard text, not the reason text of the status line, such as `502 Bad Gateway` in `upstream CONNECT failed: 502 Bad Gateway`. An HTTP/2 error has its code but not the text that the peer put in it, such as `stream error: stream ID 3; PROTOCOL_ERROR`, or `debug=""` for a GOAWAY frame. This holds for every error above, and for the HTTP/2 errors of upstream proxies, of the tunnel to an agent, and of the agent's own connection to the reverse proxy. The messages of Go libraries have their quoted text replaced, see [Main log](logging.md#main-log).

## Client buffers

`pending_buffer`, `stream_buffer`, and `connection_buffer` in `listeners` set how much data the program takes in from its clients. All are in KiB. In `reverse-proxy`, `pending_buffer` applies to agents in the same way, until they have registered. The data of their tunnels is limited by the [tunnel buffer](#tunnel-buffer) instead.

### Before the first accepted request

`pending_buffer` is how much the program reads from a client connection before its first accepted request, in the sense of [Clients that do not authenticate](#clients-that-do-not-authenticate). Everything counts, including the TLS handshake, the request headers, and a request body. At that amount the program stops reading, and the rest waits with the client.

- Reading goes on once a request is accepted, so the key does not limit the size of an upload by a client that is allowed in.
- A connection that is never accepted is still closed after `auth_timeout`.
- A request that is rejected closes the connection, also while the client is still uploading. See [Clients that do not authenticate](#clients-that-do-not-authenticate) for what happens to the rest of the upload.

### HTTP/2 windows

On an HTTP/2 connection from a client, with or without TLS, two flow control windows limit the data that the client has sent and the program has not yet passed on:

- `stream_buffer` is the window of one stream, which carries one request or tunnel.
- `connection_buffer` is the window of the whole connection, which all its streams share.

HTTP/1.1 does not use these windows, and they do not affect downloads.

`stream_buffer` must not be more than `connection_buffer`, also when you set only one of the two keys and the other has its default. To lower `connection_buffer` below the value of `stream_buffer`, lower `stream_buffer` as well. Otherwise the program rejects the configuration:

```text
http-proxy: run: config /etc/http-proxy/config.json: advanced.listeners.stream_buffer: must not be more than connection_buffer, but is 1024 KiB and 512 KiB
```

The windows limit the speed of uploads, including the data that a client sends into a tunnel. The upload speed of one request or tunnel is at most about `stream_buffer` divided by the round trip time between the client and the program, and that of all of them on one connection together at most about `connection_buffer` divided by it. With a window of 1024 KiB and a round trip of 100 ms, that is about 84 Mbit/s. Larger buffers allow faster uploads on a long link, and raise the memory that each connection can hold.

When a destination stops reading, the upload to it can fill its stream window, and that data also takes up the connection window until the destination reads on or the request ends. If the two keys are equal, one such upload can use the whole connection window and stall every other upload on the same connection. A `connection_buffer` larger than `stream_buffer` leaves room for the others. Each further stalled upload can take up to another `stream_buffer`.

## Idle connections

`idle_timeout` closes a connection that has no request in progress and waits for the next one. It only counts time with no request in progress. A CONNECT tunnel, such as `ssh`, `nc`, or `telnet` through the proxy, is not idle, and neither is a response that streams for a long time, such as server-sent events or a long poll. `idle_timeout` never closes them, however quiet they are.

On an HTTP/2 connection from a client or an agent, the program sends an HTTP/2 PING frame after `ping_idle` seconds without traffic, and closes the connection if the peer does not answer within `ping_timeout` seconds. This finds a peer that has vanished without closing the connection, even while a tunnel on it is quiet.

## Connections that stay open

The programs keep a connection open for as long as both ends want it. They do not cut a tunnel or a response for being slow. A client that is alive but stops reading, such as a paused `less`, a terminal after Ctrl-S, or a program stopped in a debugger, keeps its tunnel or response open indefinitely. This is deliberate. A time limit on it would also cut a user who is only away for a while.

A tunnel that is stalled this way holds memory only up to a limit. Through an agent, `agent_link.tunnel_buffer` bounds the data that one stalled tunnel holds, and the other tunnels go on. See [The agent link](#the-agent-link).

The same applies to a destination that stops reading what a client sends. On an HTTP/2 connection from a client, `stream_buffer` bounds the data that such an upload holds, and it can stall other uploads on that connection. See [HTTP/2 windows](#http2-windows).

## Peers that vanish

If a peer disappears without closing its connection, for example because its machine lost power or a firewall dropped the connection, the program learns of it by one of these:

- **TCP keepalive**. While a connection is quiet, the system sends probes. `tcp.keepalive_idle` is the quiet time before the first probe, `tcp.keepalive_interval` the time between probes, and `tcp.keepalive_count` the number of unanswered probes that end the connection. Keepalive only detects peers that vanished while the connection was idle.
- **The retransmission limit of the system**. A peer that vanishes while the program is sending data to it never acknowledges that data. The system gives up after its own retransmission limit, which is about 15 minutes by default on Linux.
- **HTTP/2 pings**, for the connections that use HTTP/2. See [Idle connections](#idle-connections).

The `tcp` group applies to every TCP connection that a program accepts, and to every one that it opens: to destinations, to upstream proxies, and, for the agent, to the reverse proxy, also through `agent.connect_proxy`. If the system refuses the settings for accepted connections (other than connections already reset or disconnected by the peer), the program logs one `warn` for the active `advanced.tcp` configuration and keeps the connections.

### Retransmit timeout

`tcp.retransmit_timeout` replaces the retransmission limit of the system for the connections of the program. It is not set by default, which leaves the limit of the system alone. Set it to find a vanished peer sooner than the system does.

Take care on Linux. On Linux, the setting also ends a connection to a peer that is alive but has stopped reading, once its data has gone unacknowledged for longer than the value. That is the stalled tunnel that [Connections that stay open](#connections-that-stay-open) keeps open when the key is not set. It was tested on Linux 7.2: a peer that had stopped reading was dropped after the limit. macOS kept such a connection. On Linux the setting also caps keepalive probing: a connection ends after at most `retransmit_timeout` seconds without an answer, whatever the keepalive keys say.

Only Linux and macOS support the key. On any other system, a configuration that sets it is rejected.

## Reaching a destination

`targets.connect_timeout` is the total time that a request has for reaching its destination, by any route. It is one limit for the whole request, not one per step or per address. The time counts from the start of the request's connect, which includes the DNS lookup, every TCP connection that the program tries, the TLS handshake with an upstream proxy, the reply of an upstream proxy to a CONNECT request, and, in `reverse-proxy`, the agent opening the tunnel. `reverse-proxy` has no upstream proxies, because its upstreams are agents. When the time is up, the request fails with `502`, and the [access log](logging.md#access-log) has the reason. The same key limits the agent when it connects out for a request. The time that the agent has to connect to the reverse proxy is `agent.connect_timeout`, which is a different key.

### Names with several addresses

A host name can resolve to several addresses, and some of them may not work. The program tries them like this, so that a broken first address does not make every request wait:

1. It takes the addresses in the order that the resolver returns them, alternating between the two IP families, and starting with the family that the resolver returned first. With IPv6 first, the order is IPv6, IPv4, IPv6, IPv4, and so on.
2. It starts a connection to the first address. If nothing has connected after 250 ms, it starts the next address, and so on, while the earlier attempts keep running. An attempt that fails, such as a refused connection, starts the next address at once.
3. The first attempt that completes the TCP handshake wins. The program cancels the others, and closes any that connected at the same moment.
4. If no attempt connects within `targets.connect_timeout` from the start of the DNS lookup, the request fails. The error in the access log is the one of the first attempt.

Only addresses that your rules route directly are raced. An address that the `ip` rules route through an upstream proxy is never raced. The program tries it alone, in its place in the order, with the time that is left of `targets.connect_timeout`, not with a new limit. If that fails, the request fails, and the program never falls back to a direct connection. When it fails after earlier direct attempts have failed, the error in the access log is the one of the first attempt, followed by the one of the upstream, such as `<first error> (then through upstream "office": <upstream error>)`. An address that is blocked ends the attempts in the same way. See [Blocked destinations](routing.md#blocked-destinations) and [How a destination is routed](routing.md#how-a-destination-is-routed).

### Upstream proxies

All requests that use one upstream proxy share one HTTP/2 connection to it when the upstream supports HTTP/2. While the program is still connecting to the upstream, other requests for it wait for that connection instead of starting their own. A client that goes away stops waiting. If the connection fails, all waiting requests fail together with its error. When an upstream only supports HTTP/1.1, which carries one tunnel per connection, requests connect in parallel.

`upstreams.ping_idle` and `upstreams.ping_timeout` check the shared HTTP/2 connection with HTTP/2 PING frames, in the same way as for [idle connections](#idle-connections). A connection that fails the check is closed, and the next request connects again.

## The agent link

The agent connects out to the reverse proxy and [registers](reverse-proxy.md#how-an-agent-registers). Its connection then becomes one HTTP/2 connection, the link. Each tunnel that the reverse proxy opens through the agent is one stream on it. See [Reverse proxy and agent](reverse-proxy.md). The `agent_link` group has the same keys in `reverse-proxy` and in `agent`, except for `shutdown_timeout`, which only `reverse-proxy` has.

`agent_link.ping_idle` and `agent_link.ping_timeout` check the link with HTTP/2 PING frames, in the same way as for [idle connections](#idle-connections). When a check fails, the agent connects again.

### Tunnel limit

`agent_link.max_tunnels` is the number of tunnels that can be open on the link at once. Both programs enforce it, and the lower of the two values applies. At the limit, a new request fails at once with `502`, and the `error=` field in the [access log](logging.md#access-log) names the setting, such as `reverse agent "remote" already has <number> open tunnels, the limit of advanced.agent_link.max_tunnels`. The reverse proxy counts the tunnels of each agent apart. When the limit of the agent is the lower one, the access log says that the agent refused the tunnel, such as `reverse agent "remote" refused the tunnel: it has reached the limit of its advanced.agent_link.max_tunnels`.

A change of `max_tunnels` in `reverse-proxy` applies to new requests as soon as it is reloaded. The agent has its own outcome, see [the agent's example](../examples/agent.example.jsonc). The link keeps the total buffer that it started with, `max_tunnels` x `tunnel_buffer` of the time when the agent connected, until the agent connects again. After you raise `max_tunnels`, reconnect the agent so that all its tunnels can fill their own buffers.

### Tunnel buffer

`agent_link.tunnel_buffer` is the amount of data that one tunnel may hold that has not been read yet, in KiB. It is the HTTP/2 window of one tunnel, on each side of the link:

- At the agent, it holds the data for a destination that reads slowly.
- At the reverse proxy, it holds the data for a client that reads slowly.

When a tunnel has this much data waiting, only that tunnel waits. The link has room for every tunnel to fill its window, which is `max_tunnels` x `tunnel_buffer`, so one stalled tunnel never blocks the others. This is also the most memory that the tunnels of a link can hold on each side. The program rejects a configuration where `max_tunnels` x `tunnel_buffer` is more than the largest HTTP/2 window, and the error names both keys.

The window also limits the speed of one tunnel. A sender has to wait for the window to be read and acknowledged, so the speed of one tunnel is at most about `tunnel_buffer` divided by the round trip time between the reverse proxy and the agent. With a buffer of 1 MiB and a round trip of 100 ms, that is about 84 Mbit/s. A larger buffer allows a higher speed on a long link, and it raises the memory that each stalled tunnel can hold.

### Asking an agent to exit

When another agent takes the place of an agent, or its upstream is removed, the reverse proxy asks the agent to exit. See [Agent connections](reverse-proxy.md#agent-connections). `agent_link.shutdown_timeout` is the time that the agent has to disconnect by itself. After that, the reverse proxy closes the connection.

## Reload

The example files give the reload outcome of each key. See [Advanced settings](reload.md#advanced-settings) in the reload page.
