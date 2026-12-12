# moontlsfp

[简体中文](README.zh-CN.md)

Compute JA3 and JA4 from a visible TLS-over-TCP ClientHello in MoonBit.
The library returns the fingerprints and their canonical inputs. The caller
owns the connection and decides what to log.

## 1. Observe a live HTTPS request with stock moontls

Run from the module root on macOS or Linux with MoonBit
`1.0.0-rc2+ca74ebe6d`, a C compiler, Python 3.9+, curl and OpenSSL with
`req -addext`. MoonBit needs the declared dependencies in its cache or
available from Mooncakes. The examples use the local library.

```sh
python3 tools/demo.py https
```

The [MoonBit server](integration/https/main.mbt) listens on `127.0.0.1`.
curl verifies a temporary certificate and makes two requests, first with
observation off and then on. Look for this line followed by one `ja3=` and
one `ja4=` line. The values depend on your curl build.

```text
TLS 1.2  HTTP 200  body=fingerprint  observer=off,on
```

Both responses must have status 200 and identical bodies. The observed
connection uses small reads so the ClientHello arrives in pieces. Create
one `let observer = @fp.ClientHelloStream::new()` per connection and initialize
`let mut observation = @fp.NeedMore`. The essential lines in the read loop are

```moonbit
if observation is NeedMore {
  observation = observer.push(data[:])
}
conn.receive(data[:])
```

The same bytes always reach the TLS stack. `Found(f)` provides `f.ja3` and
`f.ja4`. Both `Found` and `Rejected` stop observation while TLS continues.
For TLS 1.3 capable curl builds, append `--tls both` to test both versions.
See the [HTTPS walkthrough](integration/https/README.md).

## 2. Read a synthetic PCAP with MoonCap

Generate a repeatable file and pass its path to the [MoonBit reader](integration/pcap/main.mbt).

```sh
sample_dir="$(mktemp -d)"
python3 tools/demo.py fixture "$sample_dir/hello.pcap"
python3 tools/demo.py pcap "$sample_dir/hello.pcap" --raw
```

The generator writes a fixed TLS 1.2 ClientHello with out-of-order and
duplicate TCP segments. It never opens a capture device or overwrites a
file. The last four lines should be

```text
ja3_raw=771,156,,,
ja3=6ee7f9475e7f8107f2bf5164f4e9e9c0
ja4_raw=t12i010000_009c_
ja4=t12i010000_dc2b145ead28_000000000000
```

Run `python3 tools/demo.py pcap` for a temporary sample, or pass a compatible
classic PCAP path. The example expects one client TCP flow to port 443
with a SYN, no sequence wrap and a complete first ClientHello. It ignores
unrelated IP fragments. Gaps before completion, conflicting retransmissions
and fragments that could belong to the selected flow yield no fingerprint.
See [MoonCap input and direct invocation](integration/pcap/README.md).

## Verify a candidate ZIP

Run these commands in a trusted checkout of the intended revision.
For an existing candidate, set
`archive` to its absolute path and start with `python3 tools/check_package.py`.

```sh
moon package
archive="$PWD/_build/publish/pangbit-moontlsfp-0.1.0.zip"
python3 tools/check_package.py --archive "$archive"
python3 tools/demo.py https --archive "$archive"
python3 tools/demo.py pcap --raw --archive "$archive"
```

Each command with `--archive` compares the file list and bytes with the
checkout and builds from the verified ZIP in a temporary workspace.
`check_package.py` runs the public API tests in a separate consumer.

## Other inputs and scope

For a parsed `moonbitstack/moontls/msg.Hello`, call `fingerprint`. For a
complete handshake body, call `scan_client_hello_body` with the record and
handshake headers removed. See the [public interface](pkg.generated.mbti)
and [compatibility evidence](docs/compatibility.md). The library does not
capture traffic, decrypt data, identify clients or implement server
fingerprints, QUIC, DTLS or WAF integration.

Licensed under [Apache-2.0](LICENSE).
