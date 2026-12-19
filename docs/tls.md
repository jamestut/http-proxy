# TLS and certificates

## Serving clients over HTTPS

By default `http-proxy` and `reverse-proxy` accept clients over plain HTTP, with HTTP/1.1 and HTTP/2 without TLS (h2c, prior knowledge). To serve clients over HTTPS, with HTTP/1.1 and HTTP/2 over TLS, add `tls` to the `proxy` object. It is a list of certificates, and one is enough. Each entry needs both keys, set to PEM files:

```json
"tls": [
  {"cert": "server.crt", "key": "server.key"}
]
```

Relative paths start from the directory of the configuration file. Clients must trust the certificate and use an `https://` proxy URL. The `agent` has no clients, so it does not accept `proxy.tls`.

A self-signed certificate works if each client trusts it. [Create a certificate](reverse-proxy.md#2-create-a-certificate) shows how to make one. In `reverse-proxy`, `agent_listener.tls` is a list of the same kind, for serving agents over HTTPS. Without `agent_listener`, agents share the addresses of clients, and `proxy.tls` serves both. See [One port for clients and agents](reverse-proxy.md#one-port-for-clients-and-agents).

Over HTTP/2, whether over plain HTTP (h2c) or HTTPS, a tunnel closes when the destination stops sending. Use HTTP/1.1 for protocols that keep sending to the destination after that. HTTP/2 clients reach `https://` destinations with CONNECT; over HTTPS, a non-CONNECT HTTP/2 request with the `https` scheme is rejected with `400`.

Client credentials in `proxy.auth` are not encrypted on a plain HTTP listener, and the program logs a warning about it. HTTPS removes that risk.

To change the certificates while the program runs, see [Certificates](reload.md#certificates). To switch between HTTP and HTTPS, see [Switching between HTTP and HTTPS](reload.md#switching-between-http-and-https).

## Several certificates

A listener can serve a different certificate for each host name that it is reached by. Add an entry to `proxy.tls` or `agent_listener.tls` for each certificate:

```json
"tls": [
  {"cert": "rproxy.example.com.crt", "key": "rproxy.example.com.key"},
  {"cert": "myproxy.hello.net.crt", "key": "myproxy.hello.net.key"}
]
```

During the TLS handshake, a client or agent sends the host name from its proxy URL or `agent.address` (Server Name Indication, SNI). The program compares it with the subject alternative names of the certificates, ignoring case, and chooses:

1. A certificate that lists the name itself.
2. A certificate that covers the name with a wildcard. `*.example.com` covers `proxy.example.com`, but not `example.com` or `a.b.example.com`.
3. The first certificate in the list, if none matches or the client sends no name. Clients send no name when the URL has an IP address, so put the certificate for that address first.

If several certificates fit equally well, the first of them in the list is used. The program skips certificates that the client cannot use, such as one with an ECDSA key for a client that supports only RSA. You can therefore list an RSA and an ECDSA certificate for the same name.

The common name (CN) of a certificate is not compared. If the list has only one certificate, every client gets it.

## Trusted certificates

The programs check the certificate of each HTTPS server they connect to: the reverse proxy when `agent.address` uses `https://`, and `https://` upstreams. The certificate must match the host name in the URL and come from a trusted CA. Otherwise the connection fails before any credentials are sent. TLS inside a client's tunnel is between the client and the destination, so the client checks that certificate.

By default, only the system's trusted CAs are used. For a self-signed certificate or a private CA, set `ca` to the path of its PEM file, next to the URL it applies to:

- `agent.ca` for an `https://` reverse proxy at `agent.address`.
- `ca` in an upstream, for its `https://` host. Each upstream has its own `ca`:

```json
"upstreams": {
  "office": {"host": "https://proxy.example.net:8443", "ca": "office-ca.crt"}
}
```

The file adds to the system's trusted CAs and does not replace them. A certificate from a public CA for the same host name is also accepted. A relative path starts from the directory of the configuration file.

`agent.ca` is accepted only with an `https://` `agent.address`, and the `ca` of an upstream is accepted only with an `https://` host.

If a program cannot verify a certificate, the error text contains `tls: failed to verify certificate: x509:`. A request through an upstream fails with `502`, and the line of the request in the [access log](logging.md#access-log) has that text in its `error=` field. For an agent, see [Agent connection failures](reverse-proxy.md#agent-connection-failures).
