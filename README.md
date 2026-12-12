# moontlsfp

[简体中文](README.zh-CN.md)

A client-side TLS fingerprinting library for MoonBit. It computes JA3 and
JA4 for a visible TLS-over-TCP ClientHello and returns both the fingerprints
and the canonical inputs used for comparison. It accepts the public
`moonbitstack/moontls/msg.Hello` type directly. It does not own a socket,
decrypt traffic, or decide whether a client is trustworthy.

## Install and run

No version has been published to Mooncakes yet. From a checkout with
MoonBit 1.0.0-rc2, run:

```sh
moon check --target native --deny-warn
moon test --target native --deny-warn
moon run examples/basic --target native
moon package
```

The example supplies a synthetic ClientHello and prints the two
fingerprints. To use the library in a consumer after release, add
`pangbit/moontlsfp` with `moon add` and call `fingerprint` with the
`Hello` your adapter already has. When you have a complete handshake
body rather than a parsed object, use `scan_client_hello_body`;
it does not accept TLS record or handshake headers.

## Scope

The library provides typed, complete-body and incremental TCP input.
An [independent loopback HTTPS consumer](integration/https/README.md)
exercises the locally packaged library alongside unmodified moontls.
The MoonCap capture and independent capture-corpus checks are tracked in
[compatibility and verification](docs/compatibility.md); they are not
claimed as complete. No server fingerprints, QUIC, DTLS, network capture,
client identity detection, or WAF integration.

Licensed under [Apache-2.0](LICENSE).
