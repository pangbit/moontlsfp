# moontlsfp

[简体中文](README.zh-CN.md)

A client-side TLS fingerprinting library for MoonBit. It computes JA3 and
JA4 for a visible TLS-over-TCP ClientHello and returns both the fingerprints
and the canonical inputs used for comparison. It accepts the public
`moonbitstack/moontls/msg.Hello` type directly. It does not own a socket,
decrypt traffic, or decide whether a client is trustworthy.

## Install and run

No version has been published to Mooncakes yet. Run these commands from
a checkout with MoonBit `1.0.0-rc2+ca74ebe6d` and a native C compiler.

```sh
moon check --target native --deny-warn
moon test --target native --deny-warn
moon run examples/basic --target native
moon package
```

The [basic example](examples/basic/main.mbt) passes a synthetic
`@msg.Hello` to `@fp.fingerprint` and prints JA3 and JA4. After release,
add `pangbit/moontlsfp` with `moon add`. For a complete handshake body,
call `scan_client_hello_body` without TLS record or handshake headers. For
ordered TCP payload, feed one `ClientHelloStream` per connection. Its first
terminal result persists. Keep the original bytes for your TLS stack.

## Verify a candidate ZIP

Use Python 3 from the checkout or from a fresh extraction of the same ZIP.
For an extracted copy, set `archive` to the original ZIP's absolute path.
MoonBit needs the declared dependencies available locally or from Mooncakes.

```sh
archive="_build/publish/pangbit-moontlsfp-0.1.0.zip"
python3 tools/check_package.py --archive "$archive"
python3 tools/check_pcap.py --archive "$archive"
```

Both commands compare the archive with the local sources before building in
temporary workspaces. The first runs the public API example. The second
uses [MoonCap](integration/pcap/README.md) to check a valid synthetic flow,
a gap and a conflicting retransmission. The [loopback HTTPS
example](integration/https/README.md) uses the same ZIP with stock moontls.

## Scope

The [verification notes](docs/compatibility.md) cover the TShark comparisons
and the independent capture corpus still needed before release. Server
fingerprints, QUIC, DTLS, live capture, client identification and WAF
integration are outside the scope of this library.

Licensed under [Apache-2.0](LICENSE).
