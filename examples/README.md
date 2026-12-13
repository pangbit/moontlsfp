# Five ways to use moontlsfp

[简体中文](README.zh-CN.md) · [Library API](../README.md)

Run these commands from the **repository root**. Start with **basic** to see a
real handshake, or pick the row that matches where you get your bytes.

| Level | Use case | Key moontlsfp API | Dependencies and tools | Run |
| --- | --- | --- | --- | --- |
| 1 · [basic](basic/README.md) | Log JA3 and JA4 during a handshake | `ClientHelloStream::new`, `push`, `Found` | moontls, mooncred, mooncrypt | `moon -C examples/basic run .` |
| 2 · [stream](stream/README.md) | Block a matching JA4 before ServerHello | `push`, `NeedMore`, `Rejected`, `f.ja4` | Same TLS modules, TCP `peek_at_least` | `moon -C examples/stream run .` |
| 3 · [https](https/README.md) | Verify that observation preserves a curl response | `observer.push`, `f.ja3`, `f.ja4` | moontls, mooncred, async, Python 3.9+, OpenSSL, curl | `python3 tools/demo.py https` |
| 4 · [pcap](pcap/README.md) | Fingerprint a reassembled capture offline | `push`, `ja3_raw`, `ja4_raw` | MoonCap, async, Python 3.9+, optional TShark | `python3 tools/demo.py pcap --raw` |
| 5 · [asgi](asgi/README.md) | Check a connection, then each HTTP/1.1 request or HTTP/2 stream | `push`, `finish`, `Fingerprints` | TLS modules, moonhttp, moonasgi, moonjson | `moon -C examples/asgi run .` |

## Before you run

Use a Git checkout, the MoonBit SDK (CI uses `1.0.0-rc2+ca74ebe6d`) and a C
compiler for native code. Moon resolves each module's dependencies from its
cache or Mooncakes. On a fresh installation, run `moon update` to populate
the package index. HTTPS needs OpenSSL with `req -addext` support. Its
[optional client checks](https/README.md#compare-external-clients) add Go,
Chrome or TShark 4.6.9.

The network demos use temporary certificates and listen on `127.0.0.1` on
OS-assigned ports. They exit after the exchange. The PCAP demo generates
synthetic traffic in a file and never opens a network interface.

## Follow the bytes

The client starts TLS with a **ClientHello** listing the options it offers.
JA3 and JA4 summarize that offer. The server's **ServerHello** comes later,
so the guard can decide whether to reply before it knows any HTTP path.

1. Start in the chosen example's `main.mbt`. The import alias `@fp` means
   `pangbit/moontlsfp`. Create one `ClientHelloStream` per client connection.
2. Start at **byte zero** of the client-to-server TCP payload, including the
   first TLS record header. Feed each byte once in order. A read yields new
   bytes, a peek repeats its prefix, and a capture can contain retransmissions.
3. On `NeedMore`, keep the same observer. `Found` gives both fingerprints and
   their canonical inputs. `Rejected` explains why observation stopped.
   At EOF, `finish()` turns an unfinished observation into `Rejected(Truncated)`.
4. Decide separately what to do with the connection. **basic** and **https**
   pass every original read to TLS. **stream** and **asgi** leave the bytes
   buffered until policy allows TLS. **pcap** requires a contiguous prefix
   through the end of the record completing the first ClientHello.

## Why each example has its own module

The [root library](../moon.mod) computes fingerprints without I/O on
`native`, `wasm-gc` and `js`. Its Mooncakes ZIP contains exactly 11 reviewed
files covering source, tests, manifests, interface, license and documentation.
The example programs and Python launchers live only in the repository.

Each `examples/<name>/` is a standalone **native** module. Its `moon.mod`
declares dependencies, `moon.pkg` imports packages, and `moon.work` lists
`["../..", "."]` to pair the library checkout with this example. The parent
`examples/` is a directory of guides and modules. There is no shared build
or setup step. The small loopback demos each include their own helper.

The HTTPS and PCAP launchers prepare the inputs, package the library and
build a copy of the selected example against the extracted ZIP. To reuse a
specific build, pass `--archive` as in the [candidate checks](../README.md#verify-a-candidate-zip).
The launchers check every file against the checkout before running.
