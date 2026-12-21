# Routing

Routing decides, for each request, whether the program connects to the destination directly or through an upstream. The rules are keys of the `proxy` object. They work the same way in `http-proxy`, `reverse-proxy`, and `agent`. Each example file shows every key, with a comment on each.

## Routing keys

| Key | Applies to |
| --- | --- |
| `ip` | IPv4 and IPv6 CIDR prefixes. The longest matching prefix wins. |
| `domain` | Domain names. The most specific match wins. |
| `defaults.ip` | IP addresses with no matching rule. |
| `defaults.domain` | Domain names with no matching rule. |
| `defaults.unqualified_domain` | Names without a dot, such as `localhost`, with no matching rule. |

Each value is an upstream name, `null`, or `false`. To give some users other rules, see [Route sets](#route-sets).

- For an IP address, `null` means connect directly.
- For a domain name, `null` means resolve the name locally, then route the resulting addresses by the IP rules.
- A domain routed to an upstream is passed to it without local resolution.
- `false` blocks the destination. See [Blocked destinations](#blocked-destinations).

`example.com` matches only that name. `*.example.com` matches its subdomains, however deep, but not `example.com`. If several patterns match a name, an exact name wins over a pattern, and a longer pattern wins over a shorter one. Matching ignores case and a trailing dot.

## How a destination is routed

The program looks at the host in the request, which is a CONNECT target or the host of a plain HTTP request:

1. If the host is an IP address, the `ip` rules choose the route, and `defaults.ip` applies when no rule matches. An IPv4 address written in IPv6 form, such as `::ffff:10.0.0.1`, is treated as the IPv4 address.
2. Otherwise the host is a name. The `domain` rules choose the route. When no rule matches, `defaults.unqualified_domain` applies to a name without a dot, such as `localhost`, and `defaults.domain` applies to any other name. `defaults.unqualified_domain` does not fall back to `defaults.domain`: if it is `null`, the name is resolved locally.
3. If the route of a name is `null`, the program resolves the name itself and routes each address by the `ip` rules. The addresses are tried in the resolver's order, alternating between IPv6 and IPv4. Addresses that are routed directly are tried together, a few at a time, and the first connection wins. If an address is routed to an upstream and that fails, the request fails, and it never falls back to a direct connection. An address that is blocked ends the attempts in the same way, and the addresses after it are never tried. See [Blocked destinations](#blocked-destinations) and [Names with several addresses](advanced.md#names-with-several-addresses). A request has one time limit for reaching its destination by any route, which covers all of these attempts. See [Reaching a destination](advanced.md#reaching-a-destination).

The Linux release binaries use Go's own DNS resolver instead of the system resolver, because [`build.sh`](../build.sh) builds them without cgo. It can behave differently from the system resolver on some networks. This matters on Linux for every name with a `null` route, because the program resolves those names itself. When traffic goes through an agent, the agent routes it with its own rules, so the agent resolves the names that its own rules route locally.

## Blocked destinations

A rule with the value `false` blocks the destination. The program refuses a blocked request before it looks anything up or connects. The client gets a `403` response with the body `blocked by routing rule`, and the [access log](logging.md#access-log) has `route=(blocked)` and `error="blocked by routing rule"`. This holds for a CONNECT and for a plain HTTP request.

A block is matched like any other value, so the most specific rule wins. A rule with a longer prefix or a more specific domain and another value is an exception to the block. To allow only what the rules name, set all three `defaults` to `false`.

When a name has a `null` route and one of its addresses is blocked, the request fails when the attempts reach that address. If that address is the first one tried, the client gets `403`. If direct attempts before it failed, the client gets `502`, and the access log has `route=(blocked)` and the error of the first attempt followed by the block, such as `dial 192.0.2.1:443: refused (then blocked by routing rule)`.

When the traffic goes through an agent, the agent applies its own rules. If they block the destination, the reverse proxy answers its client with `403`, and its access log has the agent name as the route and `error="reverse agent \"remote\": blocked by routing rule"`. Any other failure of an agent is a `502`, and so is a block by the agent that follows failed direct attempts of the reverse proxy.

## Destination rules

The program checks the destination of a request before it looks anything up or routes it. A request that fails a check gets a `400` response, and the [access log](logging.md#access-log) has `error="invalid destination: <reason>"`. The rules apply to every destination, whatever route it would take, to a CONNECT and to a plain HTTP request, on HTTP/1.1 and on HTTP/2.

- A CONNECT request must target `host:port`. A target with user information, a path, or a query, such as `alice:s3cret@example.com:443` or `example.com:443/x`, has the reason `CONNECT requires host:port`. A plain HTTP request without a port uses port 80.
- A destination that cannot be read as `host:port` has the reason `invalid authority`. Brackets are only for an IPv6 address, so any other text in brackets, such as `[example.com]` or `[10.0.0.1]`, and any unmatched, stray, or repeated bracket, such as `[[::1]]` or `]example.com[`, is `invalid authority`. So is anything after the port, such as `example.com:80:90` or `[::1]:80:90`.
- The port is a decimal number from 1 to 65535, with no sign and no leading zero (`invalid port`).
- An IP address is not checked further, except that a scoped IPv6 address, such as `fe80::1%eth0`, is not supported (`scoped IPv6 destinations are not supported`).
- A host name must be written in ASCII. For an internationalized name, the client must send its punycode form, such as `xn--bcher-kva.example`. The program does not convert it (`host name must be ASCII; use its punycode form (xn--...)`).
- A host name is at most 253 bytes, not counting a trailing dot (`host name is longer than 253 bytes`).
- A host name has no empty label, so `a..example` and `.example` are not valid (`host name has an empty label`). A label is at most 63 bytes (`host name has a label longer than 63 bytes`).
- A host name has only letters, digits, `-`, `_`, and `.` (`host name contains a character other than letters, digits, "-", "_", or "."`).

## Request loops

A plain HTTP request can lead back to the program that forwards it, such as a request to the program's own listen address. To keep it from being forwarded again and again, `http-proxy` and `reverse-proxy` add a `Via` header to each plain HTTP request that they forward, with a random name that changes every few minutes. A request that comes back gets a `508` response, and the [access log](logging.md#access-log) has `error="request loop detected"`. Check that the destination is not the program itself, and that no upstream or other server sends the request back to it.

Destinations see the `Via` header, and some servers respond differently to a request that has it, such as without compression. A service that copies the headers of a request and sends it through the same program again is refused too. To send no `Via` header and accept such requests, set `proxy.loop_detection` to `false`, which the [`http-proxy`](../examples/http-proxy.example.jsonc) and [`reverse-proxy`](../examples/reverse-proxy.example.jsonc) examples show. CONNECT requests are not affected.

## Upstreams

In `http-proxy` and `agent`, `proxy.upstreams` names the proxies that traffic can go through. Each upstream has these keys:

- `host` is an `http://` or `https://` proxy URL, with no credentials, path, query, or fragment. The host and port in the URL follow the bracket and port rules of [destinations](#destination-rules), and so do the URLs in `agent.address` and `agent.connect_proxy.host`. A host that does not follow them, such as `http://[fe80::1%25en%5B0]:3128` with a bracket in its zone, is rejected when the file loads.
- `auth` holds the credentials for the upstream, if it needs them. See [Credentials](configuration.md#credentials).
- `ca` is the CA file for an `https://` host. See [Trusted certificates](tls.md#trusted-certificates).
- `h2c` connects to an `http://` host using HTTP/2 without TLS (h2c, prior knowledge) to multiplex CONNECT tunnels over one connection. It is valid only with an `http://` host. An `https://` host negotiates HTTP/2 via TLS ALPN with HTTP/1.1 fallback.

The upstream must support CONNECT, because the program uses it for every request, including plain HTTP requests. If the upstream fails, the request fails with `502`. It never falls back to a direct connection.

A name in a routing key must be the name of an upstream, or the configuration is rejected with an error such as `unknown upstream "office"`. Any other value than a name, `null`, or `false`, such as `true` or a number, is rejected with `must be an upstream name, null, or false`. Upstream names are 1 to 127 characters and may contain only lowercase ASCII letters, digits, and hyphens.

In `reverse-proxy`, an upstream is an agent. Its name is the username of the agent, and it has only `password`, the password of the agent. Its name follows the [username rules](configuration.md#credentials) instead of those of upstream names. See [Reverse proxy and agent](reverse-proxy.md). Traffic that the reverse proxy routes to an agent is routed again by the agent, with the `proxy` rules of the agent. If the rules of the agent block the destination, the client gets a `403`. See [Blocked destinations](#blocked-destinations).

## Route sets

`proxy.route_sets` gives individual users their own routing. In `http-proxy` and `reverse-proxy`, a route set is a named object with the same `defaults`, `ip`, and `domain` keys as the `proxy` object. A user in `proxy.auth` selects one with `routes`. A user without `routes` follows the rules of the `proxy` object, as does every client when `proxy.auth` is not set. `proxy.route_sets` requires `proxy.auth`, and the `agent` has neither because it has no proxy clients.

A route set extends the rules of the `proxy` object, it does not replace them:

- A default that the set gives replaces the same default of the `proxy` object. A default that it leaves out is kept. `null` is a value, so `"domain": null` in a set is not the same as leaving `domain` out.
- The `ip` and `domain` rules of the set are added to those of the `proxy` object. A rule for the same prefix or the same domain pattern replaces the one of the `proxy` object, and the most specific rule of the two still wins. A set cannot remove a rule, but it can give the same key another value.
- A set uses the upstreams of the `proxy` object.

The route set applies to every request of the user. A reload changes it for new requests.

For example, `bob` can reach only `docs.example.com`, through `office`, while `alice` follows the rules of the `proxy` object:

```json
"proxy": {
  "auth": {
    "alice": {"password": "alice-password"},
    "bob": {"password": "bob-password", "routes": "guest"}
  },
  "upstreams": {
    "office": {"host": "http://proxy.example.net:3128"}
  },
  "defaults": {"domain": "office"},
  "ip": {"10.0.0.0/8": null},
  "route_sets": {
    "guest": {
      "defaults": {"ip": false, "domain": false, "unqualified_domain": false},
      "ip": {"10.0.0.0/8": false},
      "domain": {"docs.example.com": "office"}
    }
  }
}
```

The rule for `10.0.0.0/8` in `guest` is needed because the rule of the `proxy` object would otherwise still send that range directly. In `reverse-proxy` the upstreams are agents, so a route set chooses which agent carries the traffic of a user, and the agent then applies its own rules.

A `routes` that names no set, or an empty one, is rejected with an error such as `proxy.auth.bob.routes: unknown route set "guest"`. Route set names follow the rules of upstream names.

## Worked examples

Send everything through one upstream, except the private networks. The private IP ranges connect directly. Names have a `null` route, so the program resolves them and routes the addresses by the `ip` rules:

```json
"proxy": {
  "upstreams": {
    "office": {"host": "http://proxy.example.net:3128"}
  },
  "defaults": {"ip": "office"},
  "ip": {
    "10.0.0.0/8": null,
    "172.16.0.0/12": null,
    "192.168.0.0/16": null,
    "fc00::/7": null
  }
}
```

If you set `defaults.domain` to `"office"` instead, the upstream receives names and resolves them, and a name that points to a private address goes to the upstream too.

Split by domain. The names of two networks go to their own upstreams, with one exception that connects directly. Everything else connects directly:

```json
"proxy": {
  "upstreams": {
    "office": {"host": "http://proxy.example.net:3128"},
    "lab": {"host": "https://lab-proxy.example.net:8443", "ca": "lab-ca.crt"}
  },
  "domain": {
    "*.office.example.com": "office",
    "*.lab.example.com": "lab",
    "www.lab.example.com": null
  }
}
```

Block a range, except one part of it. The destinations in `10.0.0.0/8` are refused, but `10.1.0.0/16` connects directly:

```json
"proxy": {
  "ip": {
    "10.0.0.0/8": false,
    "10.1.0.0/16": null
  }
}
```

Allow only the names of one domain, through an upstream. Every other destination is blocked:

```json
"proxy": {
  "upstreams": {
    "office": {"host": "http://proxy.example.net:3128"}
  },
  "defaults": {
    "ip": false,
    "domain": false,
    "unqualified_domain": false
  },
  "domain": {
    "*.example.com": "office"
  }
}
```
