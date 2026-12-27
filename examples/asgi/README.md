# 5 · Guard TLS connections and ASGI requests

[All examples](../README.md) · [Sample policy](policy.example.json)

Use this example when you need two different decisions. At the connection
layer (L4), the guard can close TCP before sending any TLS bytes. At the
HTTP layer (L7), ASGI middleware can return a 403 for one request while
other requests on the same TLS connection still succeed.

## Run and test

Run from the repository root with MoonBit `1.0.0-rc2+ca74ebe6d`, a C
compiler and access to the dependencies listed in [moon.mod](moon.mod).
The first command uses the bundled policy. The last shows how to pass
a policy file explicitly. Paths are relative to the example directory.

```sh
moon -C examples/asgi run .
moon -C examples/asgi test --target native --deny-warn
moon -C examples/asgi run . -- --policy policy.example.json
```

[Handshake tests](handshake_wbtest.mbt) check for zero reply bytes on
denial and a successful handshake after fragmented input. [HTTP tests](http_wbtest.mbt)
cover both protocols, forged headers, request isolation and flow control.
[Additional HTTP tests](http_edge_wbtest.mbt) exercise disconnects, pipelined
requests, response framing, stream resets and graceful HTTP/2 shutdown.
[Policy tests](guard/policy_test.mbt) exercise the configuration loader.

## Expected output

[The demo](main.mbt) runs both peers in one process on ephemeral
`127.0.0.1` ports, then exits. The client verifies a fresh in-memory
certificate for `localhost`. The [default policy](policy.example.json)
uses the fingerprints of these particular test clients.

| Client and request | Expected result |
| --- | --- |
| No ALPN, matching the sample JA4 | TCP EOF before any TLS reply |
| HTTP/1.1 or HTTP/2, `/public` | 200 with the observed JA3 and JA4 |
| Same connection, `/admin` | 403 with `Restricted route` |
| Same connection, `/public` with a browser User-Agent | 403 with `User-Agent mismatch` |

The first line starts with `no-ALPN EOF before ServerHello`. The remaining
six lines show the three HTTP results for `http/1.1` and again for `h2`.

## Walk through the code

1. [main.mbt](main.mbt) loads the policy before opening a listener. The
   [loopback client](loopback.mbt) creates a fresh connection for each ALPN
   offer and computes a reference fingerprint from its own outgoing bytes.
   This explains how the demo can print a JA4 even when the server stays silent.
2. [The guard](guard/server.mbt) peeks without consuming, sending each new
   byte to one `ClientHelloStream`. Exact JA4 or JA3 matches, matching JA4
   prefixes and (by default) rejected observations close TCP before the
   server creates a TLS connection. The 5-second handshake deadline includes
   the peek. The observer limits the handshake body to 256 KiB and the guard
   limits the entire peek to 320 KiB including record headers.
3. On allowed sockets the [TLS transport](internal/transport/tls.mbt) reads
   the original bytes from byte zero. The server offers `h2` and
   `http/1.1`. Negotiated `h2` uses [HTTP/2 streams](guard/http2.mbt).
   HTTP/1.1 and absent ALPN use [HTTP/1 keep-alive](guard/http1.mbt).
4. [The ASGI adapter](guard/asgi.mbt) removes **all** instances of
   `x-tls-ja3`, `x-tls-ja3-raw`, `x-tls-ja3n`, `x-tls-ja3n-raw`, `x-tls-ja4`,
   `x-tls-ja4-raw`, `x-tls-ja4-o` and `x-tls-ja4-ro` without regard to case.
   HTTP/2 itself rejects uppercase names
   ([RFC 9113 §8.2.1](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.2.1)).
   Each request gets a fresh `HttpScope.extensions` entry named
   `tls.fingerprint`, a JSON object with `ja3`, `ja3_raw`, `ja3n`, `ja3n_raw`,
   `ja4`, `ja4_raw`, `ja4_o` and `ja4_ro`. Both the middleware and the inner
   `@moonasgi.AsgiApp` read it with `@guard.fingerprint(http)`. There is no
   trusted-header fallback.
5. The middleware evaluates the [HTTP rules](guard/policy.mbt) in order.
   The first match sends the configured status and reason. Otherwise the
   demo app returns the two fingerprints. Each HTTP/2 stream has an
   independent response, just as each HTTP/1.1 keep-alive request does.

## Configure policy

Load a UTF-8 file once with `@guard.load_policy_file(path)`, parse a string
with `@guard.Policy::from_json(text)`, or construct a policy in code.
The following fragment assumes an accepted socket, a configured
`@tls.Server`, an ASGI app and the import `"example/moontlsfp-asgi/guard"`.

```moonbit
let policy = @guard.Policy::new(
  deny_ja4_prefixes=["t10", "t11", "t12i"],
  http_rules=[
    @guard.HttpRule::new(path_prefix="/admin", ja4_prefix="t13d0909"),
    @guard.HttpRule::new(ua_contains="Chrome/", ja4_prefix="t13d0909"),
  ],
)
@guard.serve(sock, config, policy, app)
```

- The optional lists `deny_ja4`, `deny_ja3`, `deny_ja4_prefixes` and
  `http_rules` default to empty. JA3 uses 32 lowercase hex digits. JA4
  uses the library's TCP format, including case-sensitive ALPN characters.
- `fail_closed_on_rejected` defaults to `true`. Setting it to `false` lets
  TLS attempt a rejected observation. If TLS succeeds, the extension is
  absent and fingerprint rules cannot match. EOF and timeout still close TCP.
- Each HTTP rule needs at least one of `ja4`, `ja4_prefix` or `ja3`.
  All specified conditions must match. `path_prefix` matches the decoded
  ASGI path without the query, by literal prefix. `ua_contains` matches a
  case-sensitive substring in any User-Agent field. The first match wins.
  `status` defaults to 403 and accepts 400–599. `reason` is the UTF-8
  response body and defaults to `Forbidden`.
- A 401 rule must now include `www_authenticate`, for example
  `"www_authenticate": "Bearer realm=\"api\""`. The application chooses a
  complete ASCII challenge appropriate for its authentication scheme.
  The guard checks the scheme token and header syntax, then sends it in
  `WWW-Authenticate` ([RFC 9110 §15.5.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5.2)).
  Other statuses reject this setting.
- The [loader](guard/ruleset.mbt) rejects malformed JSON, duplicate or
  unknown keys, empty objects, nulls and invalid selectors with
  `@guard.InvalidPolicy`. The demo exits with code 2 before listening.

## HTTP behavior

- Both protocols answer [Expect: 100-continue](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.1.1)
  before waiting for the body. A declared size over 1 MiB receives 413
  instead of an invitation to upload.
- A HEAD response carries no body. The adapter uses the size of the
  buffered GET representation or, when the app omits the body, its
  validated [Content-Length](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.6).
  Responses with status 204, [205](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3.6)
  or 304 also carry no body.
- On HTTP/1.1, a waiting ASGI `receive` gets
  [HttpDisconnect](https://asgi.readthedocs.io/en/stable/specs/www.html#disconnect-receive-event)
  on peer EOF. The reader preserves pipelined input and pauses read-ahead
  once the parser has buffered at least 16 KiB of the next exchange.
- On HTTP/2, invalid response fields produce a 500 on that stream.
  A client reset cancels its own task. A graceful
  [GOAWAY](https://www.rfc-editor.org/rfc/rfc9113.html#section-6.8)
  stops new streams and allows existing replies to finish across flow-control
  windows within the connection deadline.

## Caveats

Different applications can share fingerprints and a client can change
its offer. Review local traffic and false positives before using any rule.
Keep authentication and authorization in the application.

The guard owns one accepted socket and closes it on every exit. It allows
30 seconds of HTTP processing per connection and 16 concurrent HTTP/2
streams. The adapter buffers at most 1 MiB each for a request and response.
It delivers one `HttpRequest`, collects one `HttpResponseStart` and one or
more `HttpResponseBody` events, and derives response framing from the
result. HTTP/2 handles flow control and cancellation per stream.
Unsupported or incomplete ASGI responses yield 500. This example covers
ordinary HTTP requests, without WebSocket, CONNECT tunnels, response
trailers, long polling or unbounded streaming.

The [workspace](moon.work) links the repository root two levels up.
[Module dependencies](moon.mod) keep moontls 0.10.1, mooncrypt 0.5.2 and
mooncred 0.8.1 with moonhttp 0.16.1 and moonasgi 0.12.0. Socket and file I/O
use `moonbitlang/core/async` here. The root SDK remains free of I/O and
the entire example stays outside its release ZIP.
