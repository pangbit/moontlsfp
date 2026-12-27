# moontlsfp

[简体中文](README.zh-CN.md)

Compute JA3, JA3N, JA4 and JA4_o for the first visible TLS ClientHello on a TCP
connection. `pangbit/moontlsfp` runs on **native**, **wasm-gc** and **js**. It
performs no I/O. You supply the bytes or a parsed ClientHello and get `ja3`,
`ja3n`, `ja4`, `ja4_o` and their canonical inputs: `ja3_raw`, `ja3n_raw`,
`ja4_raw` and `ja4_ro`. `ja3n` sorts non-GREASE extension IDs numerically to
stay stable across extension permutation, while `ja4_o` and `ja4_ro` keep
original wire order including SNI (`0000`) and ALPN (`0010`). `Fingerprints`
fields are read-only.

## Install

```sh
moon add pangbit/moontlsfp
```

For a byte stream or a complete ClientHello body, add this import to `moon.pkg`.

```moonbit
import {
  "pangbit/moontlsfp" @fp,
}
```

To use all four snippets together, run `moon add moonbitstack/moontls@0.10.1`
if your module doesn't already depend on moontls. Use the following imports
in a native package. Keep only the imports your code uses. The socket
examples use `@socket`, the handshake uses `@tls`, the typed input uses `@msg`
and the ALPN lookup uses `@ext`.

```moonbit
import {
  "pangbit/moontlsfp" @fp,
  "moonbitlang/core/async/socket",
  "moonbitstack/moontls/tls",
  "moonbitstack/moontls/msg",
  "moonbitstack/moontls/ext",
}
```

## Observe a handshake without changing TLS traffic

Pass a connected TCP socket and a fresh moontls server connection. Use one
observer per connection, starting at the first client byte. Feed each byte
once, in order, including the TLS record headers.

```moonbit
///|
pub async fn observe_handshake(
  sock : @socket.Tcp,
  conn : @tls.Conn,
) -> @fp.Observation {
  let observer = @fp.ClientHelloStream::new()
  let mut result = @fp.NeedMore
  while !conn.is_connected() {
    guard sock.read() is Some(data) else { return observer.finish() }
    if result is NeedMore {
      result = observer.push(data[:])
      if result is Found(f) {
        println("ja3=\{f.ja3} ja4=\{f.ja4}")
      }
    }
    conn.receive(data[:])
    let reply = conn.take()
    if !reply.is_empty() {
      sock.write(reply[:])
    }
  }
  result
}
```

`Found` and `Rejected` stop observation. Every read still reaches
`conn.receive` unchanged. At EOF, `finish()` returns `Rejected(Truncated)`
if more bytes were needed and preserves any earlier result. Check
`conn.is_connected()` separately before exchanging application data.

The observer returns `Rejected(LimitExceeded)` if the declared ClientHello
body exceeds 256 KiB (262,144 bytes). The four-byte handshake header and TLS
record headers are excluded. To bound memory per connection, pass a lower
limit such as `ClientHelloStream::new(max_body_size=16384)`; a negative value
aborts. A non-handshake record at the start yields
`NotClientHello`. One that interrupts a fragmented ClientHello yields
`MalformedRecord`.

## Block a JA4 before ServerHello

Call `allow_client` before creating the TLS server connection. Each peek
includes the previous bytes, so only the suffix starting at `seen` is new.
This example closes TCP on a denylist match or a rejected observation.

```moonbit
///|
pub async fn allow_client(sock : @socket.Tcp, denied : Set[String]) -> Bool {
  let observer = @fp.ClientHelloStream::new()
  let mut seen = 0
  for ;; {
    let pending = sock.peek_at_least(seen + 1)
    match observer.push(pending[seen:]) {
      NeedMore => seen = pending.length()
      Found(f) if !denied.contains(f.ja4) => return true
      Found(_) | Rejected(_) => {
        sock.close()
        return false
      }
    }
  }
}
```

On `true`, start the normal handshake on the same socket. Its first read
still starts at byte zero. On `false`, stop processing. The caller handles
I/O errors, including early EOF, and sets the handshake timeout. Different
clients can share a JA4, so a match alone cannot establish identity.

## Read the server name and other ClientHello fields

After `Found`, `observer.hello()` returns the decoded `@msg.Hello`, so
you can log or match fields that the fingerprints omit without decoding the
body again. `server_name` extracts the SNI host name and the moontls `@ext`
readers handle the other extensions.

```moonbit
///|
pub fn describe(observer : @fp.ClientHelloStream) -> String? {
  guard observer.hello() is Some(hello) else { return None }
  let sni = @fp.server_name(hello).unwrap_or("-")
  let alpn = @ext.find(hello.extensions, Alpn)
    .bind(e => @ext.read_protocols(e.data[:]))
    .unwrap_or([])
  Some("sni=\{sni} alpn=\{alpn.join(",")}")
}
```

`hello()` stays `None` until `Found` and after any `Rejected`. `server_name`
returns `None` if the extension is absent or malformed, including a name that
is empty, repeated or outside visible ASCII (0x21 to 0x7e). The name is returned as sent, so
compare it case-insensitively. Like JA4, it is chosen by the client and does not
prove which server the client really wants.

## Use a parsed Hello or a complete body

Pass a `moonbitstack/moontls/msg.Hello` directly, or pass the complete
ClientHello body **without** the TLS record and handshake headers.
These helpers select JA4 from the returned fingerprints.

```moonbit
///|
pub fn ja4_from_hello(hello : @msg.Hello) -> String raise @fp.FingerprintError {
  @fp.fingerprint(hello).ja4
}

///|
pub fn ja4_from_body(body : BytesView) -> String? raise @fp.FingerprintError {
  @fp.scan_client_hello_body(body).map(f => f.ja4)
}
```

A body that moontls cannot decode returns `None`. Both entry points can
raise `FingerprintError` for invalid fields. See the [public interface](pkg.generated.mbti)
and [validation rules](docs/compatibility.md#input-validation).

## Run the repository examples

Start with the [examples guide](https://github.com/pangbit/moontlsfp/blob/main/examples/README.md)
for a walkthrough of all five programs. Run the commands from the root of a
[Git checkout](https://github.com/pangbit/moontlsfp). Each example is a
standalone native module whose `moon.work` links to the library two levels
up. The Mooncakes ZIP excludes `examples/` and `tools/`.

Use MoonBit `1.0.0-rc2+ca74ebe6d`, a C compiler and dependencies from the
local cache or Mooncakes. The [launcher](https://github.com/pangbit/moontlsfp/blob/main/tools/demo.py)
for HTTPS and PCAP needs Python 3.9+. HTTPS also requires curl and OpenSSL
with `req -addext` support.

| Example | What to look for | Run |
| --- | --- | --- |
| 1 · [basic](https://github.com/pangbit/moontlsfp/blob/main/examples/basic/README.md) | A completed loopback handshake and both fingerprints with their inputs | `moon -C examples/basic run .` |
| 2 · [stream](https://github.com/pangbit/moontlsfp/blob/main/examples/stream/README.md) | The same JA4 blocked before ServerHello, then a successful handshake with a different ALPN offer | `moon -C examples/stream run .` |
| 3 · [https](https://github.com/pangbit/moontlsfp/blob/main/examples/https/README.md) | curl verifies a temporary certificate and gets the same HTTP 200 response with observation off and on | `python3 tools/demo.py https` |
| 4 · [pcap](https://github.com/pangbit/moontlsfp/blob/main/examples/pcap/README.md) | MoonCap reassembles out-of-order and repeated TCP bytes offline | `python3 tools/demo.py pcap --raw` |
| 5 · [asgi](https://github.com/pangbit/moontlsfp/blob/main/examples/asgi/README.md) | A TCP denial followed by route and User-Agent checks over HTTP/1.1 and HTTP/2 | `moon -C examples/asgi run .` |

The [stream test](https://github.com/pangbit/moontlsfp/blob/main/examples/stream/policy_wbtest.mbt)
checks that the same offer succeeds with an empty denylist. The ASGI tests
use a [sample policy](https://github.com/pangbit/moontlsfp/blob/main/examples/asgi/policy.example.json)
and check that the server's `tls.fingerprint` extension takes its values
from the connection even when the client sends forged headers.

```sh
moon -C examples/stream test --target native --deny-warn
moon -C examples/asgi test --target native --deny-warn
```

HTTPS uses TLS 1.2 by default. Add `--tls both` if curl also supports TLS 1.3.
The PCAP demo generates a temporary synthetic capture. To keep and replay
the same sample, give it a new path.

```sh
sample_dir="$(mktemp -d)"
python3 tools/demo.py fixture "$sample_dir/hello.pcap"
python3 tools/demo.py pcap "$sample_dir/hello.pcap" --raw
```

Both PCAP commands produce the same four fields.

```text
ja3_raw=771,156,,,
ja3=6ee7f9475e7f8107f2bf5164f4e9e9c0
ja4_raw=t12i010000_009c_
ja4=t12i010000_dc2b145ead28_000000000000
```

## Verify a candidate ZIP

Use a trusted checkout of the candidate revision and Node.js 24 for JS
tests. If you already have the ZIP, skip `moon package` and set `archive`
to its absolute path.

```sh
moon package
archive="$PWD/_build/publish/pangbit-moontlsfp-0.2.0.zip"
python3 tools/check_package.py --archive "$archive"
python3 tools/demo.py https --archive "$archive"
python3 tools/demo.py pcap --raw --archive "$archive"
python3 tools/check_pcap.py --archive "$archive"
```

Each `--archive` command checks all 13 files byte for byte against the
checkout. The [package check](https://github.com/pangbit/moontlsfp/blob/main/tools/check_package.py) runs the
public API tests in a separate consumer on native, wasm-gc and js. It then
runs `basic` and tests and runs `stream` and `asgi` against the extracted library.
See [compatibility and verification](docs/compatibility.md) for coverage and limits.

Licensed under [Apache-2.0](LICENSE).
