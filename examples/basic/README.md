# 1 · Observe a TLS handshake

[All examples](../README.md) · [2 · Decide before ServerHello →](../stream/README.md)

Use this pattern when your application already drives a moontls handshake
and you want to log JA3 and JA4. A client and a server run in the same
process, so you need no certificate files or separate server.

## Run and test

From the repository root, use the MoonBit SDK and a C compiler. Moon loads
moontls, mooncred and mooncrypt from [moon.mod](moon.mod).

```sh
moon -C examples/basic run .
moon -C examples/basic test --target native --deny-warn
```

The run itself checks that the client completed TLS. The workspace test
command runs the library tests. This example has no separate test file.

## Expected output

Look for these lines among the output with the included client. The port
varies. The two longer `*_raw` lines contain the canonical fingerprint inputs.

```text
ja3=429f860694d079cecba3dfb75a03f279
ja4=t13d0909h2_f91f431d341e_77ae1405c601
client=connected tls=Tls13 alpn=h2
```

The last line confirms that the peers agreed on TLS 1.3 and selected
`h2` through Application-Layer Protocol Negotiation (ALPN). The demo ends
after the handshake, before any HTTP messages.

## Walk through the code

1. [main.mbt](main.mbt) passes the server handler `serve` to
   [run_loopback](loopback.mbt). The helper creates a short-lived certificate
   for `localhost`, trusts it in this client and connects to `127.0.0.1` on
   a free port. The two peers run concurrently under a ten-second timeout.
2. The client writes its queued ClientHello. On the server, `sock.read()`
   supplies the same bytes to two independent consumers. The observer
   computes fingerprints and `@tls.Conn` handles TLS.
3. While the result is `NeedMore`, call `observer.push(data[:])` once per
   read. A TCP read can split even the TLS record header. Starting at byte
   zero and keeping one observer preserves the record lengths across reads.
4. On `Found(f)`, print the peer address, raw inputs and fingerprints.
   On `Rejected(reason)`, log `fingerprint_unavailable`. Either result
   stops observation for this connection.
5. Always call `conn.receive(data[:])` with the original read, including
   the last chunk seen by the observer. Send `conn.take()` back to the
   client so TLS can progress independently of logging.

## Caveats

The fingerprint describes the first visible client offer. Other clients
can produce the same value. A `Found` result alone says nothing about
whether TLS completed. If you need to close a connection before the first
server reply, use [stream](../stream/README.md).
