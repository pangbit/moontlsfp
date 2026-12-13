# 2 · Decide before ServerHello

[All examples](../README.md) · [3 · Check HTTPS with curl →](../https/README.md)

Use this pattern when a connection policy needs the client's JA4 **before**
the TLS server sends any bytes. A matching offer closes TCP. An allowed
offer continues on the very same socket.

## Run and test

From the repository root, use the MoonBit SDK and a C compiler. The module
includes its own [loopback client and certificate setup](loopback.mbt).

```sh
moon -C examples/stream run .
moon -C examples/stream test --target native --deny-warn
```

## Expected output

With the example's moontls 0.10.1 client, the first offer matches the JA4
from [basic](../basic/README.md). The second offers only HTTP/1.1.

```text
action=block ja4=t13d0909h2_f91f431d341e_77ae1405c601
client=closed_before_server_hello
action=allow ja4=t13d0909h1_f91f431d341e_77ae1405c601
client=connected tls=Tls13 alpn=http/1.1
```

The [policy test](policy_wbtest.mbt) adds an empty-denylist run first.
That establishes that the first client can complete TLS before the rule
is added. A partial TLS reply followed by EOF fails the test.

## Walk through the code

1. [main.mbt](main.mbt) builds an exact JA4 denylist. Each call to
   `try_client` opens a fresh loopback connection and passes the policy
   to `serve`. The server has a certificate but has yet to start TLS.
2. `sock.peek_at_least(seen + 1)` waits for at least one unseen byte.
   Peeking keeps the prefix in the socket buffer for the TLS engine.
3. Push only `pending[seen:end]` into one `ClientHelloStream`. If the first
   peek supplied 64 bytes and the next exposes 100, feed bytes 64 through
   99 next. Replaying bytes 0 through 63 would corrupt the observation.
   The 64-byte step makes incremental parsing visible even on loopback.
4. On `NeedMore`, advance the offset and repeat. On `Rejected` or a matching
   `Found(f)`, return. The deferred socket close runs before a TLS server
   connection exists, so the client sees EOF without a TLS reply.
5. On an allowed `Found(f)`, create the server connection. Ordinary
   `read()` still starts at byte zero. Pass each read unchanged to
   `conn.receive` and write the queued replies until the handshake completes.

## Caveats

The sample rule depends on the client's offer and library version. A JA4
can be shared by many clients. The helper bounds each exchange to ten
seconds. For explicit limits on buffered bytes, EOF handling and decisions
based on HTTP paths, see the [ASGI guard](../asgi/README.md).
