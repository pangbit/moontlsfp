# moontlsfp

[简体中文](README.zh-CN.md)

Compute JA3 and JA4 for the first visible TLS ClientHello on a TCP connection.
`pangbit/moontlsfp` runs on **native**, **wasm-gc** and **js**. It performs
no I/O. You supply the bytes or a parsed ClientHello and get `ja3`, `ja4`
and their canonical inputs, `ja3_raw` and `ja4_raw`.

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

To use all three snippets together, run `moon add moonbitstack/moontls@0.10.1`
if your module doesn't already depend on moontls. Use the following imports
in a native package. Keep only the imports your code uses. The socket
examples use `@socket`, the handshake uses `@tls` and the typed input uses `@msg`.

```moonbit
import {
  "pangbit/moontlsfp" @fp,
  "moonbitlang/core/async/socket",
  "moonbitstack/moontls/tls",
  "moonbitstack/moontls/msg",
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

**Run all commands below from a [Git checkout](https://github.com/pangbit/moontlsfp).**
The Mooncakes ZIP omits `examples/`, `integration/` and `tools/`. Use MoonBit
`1.0.0-rc2+ca74ebe6d`, a C compiler and access to the dependencies through
the local cache or Mooncakes.

```sh
cd examples
moon run basic
moon run stream
moon test --target native --deny-warn
cd ..
```

The [loopback helper](https://github.com/pangbit/moontlsfp/blob/main/examples/internal/loopback/loopback.mbt)
creates a temporary certificate and connects a real client to `127.0.0.1`.
[basic](https://github.com/pangbit/moontlsfp/blob/main/examples/basic/main.mbt) prints both fingerprints and their
inputs. [stream](https://github.com/pangbit/moontlsfp/blob/main/examples/stream/main.mbt) blocks the same JA4
before ServerHello, then completes a handshake with a different ALPN offer.
The [policy test](https://github.com/pangbit/moontlsfp/blob/main/examples/stream/policy_wbtest.mbt) also verifies
the first client succeeds with an empty denylist.

## Try HTTPS and offline PCAP

The [demo launcher](https://github.com/pangbit/moontlsfp/blob/main/tools/demo.py) needs Python 3.9+.
For HTTPS, install curl and OpenSSL with `req -addext` support.

```sh
python3 tools/demo.py https
python3 tools/demo.py pcap --raw
```

The [HTTPS demo](https://github.com/pangbit/moontlsfp/blob/main/integration/https/README.md) checks that curl
verifies the temporary loopback certificate and receives HTTP 200 with the
same body (`fingerprint`) with observation off and on. The default is TLS 1.2.
Add `--tls both` if curl also supports TLS 1.3.

The [MoonCap demo](https://github.com/pangbit/moontlsfp/blob/main/integration/pcap/README.md) reads a temporary
synthetic PCAP with out-of-order and duplicate TCP segments. To keep and
replay the same sample, give it a new path.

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
archive="$PWD/_build/publish/pangbit-moontlsfp-0.1.0.zip"
python3 tools/check_package.py --archive "$archive"
python3 tools/demo.py https --archive "$archive"
python3 tools/demo.py pcap --raw --archive "$archive"
python3 tools/check_pcap.py --archive "$archive"
```

Each `--archive` command checks all 11 files byte for byte against the
checkout. The [package check](https://github.com/pangbit/moontlsfp/blob/main/tools/check_package.py) runs the
public API tests in a separate consumer on native, wasm-gc and js, then
tests and runs the checkout's native examples against the extracted library.
See [compatibility and verification](docs/compatibility.md) for coverage and limits.

Licensed under [Apache-2.0](LICENSE).
