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
it does not accept TLS record or handshake headers. For ordered TCP
payload, feed a per-connection `ClientHelloStream`. The caller retains
all original bytes for its TLS stack.

## Scope

The library provides typed, complete-body and incremental TCP input.
An [independent loopback HTTPS consumer](integration/https/README.md)
exercises the locally packaged library alongside unmodified moontls.
A [MoonCap consumer](integration/pcap/README.md) verifies offline use on
one synthetic flow, including gaps and conflicting retransmissions.
The independent capture corpus remains a release gate; see
[compatibility and verification](docs/compatibility.md). No server
fingerprints, QUIC, DTLS, live capture, client identity detection, or WAF
integration.

Licensed under [Apache-2.0](LICENSE).
