# Compatibility and independent verification

The intended initial release is limited to the visible ClientHello for TLS
over TCP. It does not implement TLS itself, infer client identity, control
connections, or recover encrypted inner handshakes. JA3 and JA4 are
fingerprint definitions, not IETF TLS protocol standards.

Reference sources:

- [TLS 1.3 message and record formats (RFC 9846)](https://www.rfc-editor.org/rfc/rfc9846.html)
- [Salesforce JA3](https://github.com/salesforce/ja3)
- [FoxIO client JA4 and its technical detail](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md)
- [Wireshark TLS fields](https://www.wireshark.org/docs/dfref/t/tls.html)

The existing [yhsrtty/moontls-parser](https://github.com/yhsrtty/MoonTLS-Parser)
provides passive record parsing, JA3, and a JA4-a-style summary. This
project targets integration with the public moontls ClientHello type and
full client JA4. It does not duplicate a general-purpose TLS parser.
Implementation is independent; do not copy code or fixtures without
checking their provenance and license. FoxIO licenses the client JA4
method separately from the other JA4+ methods; those other methods
are outside this project.

## Input validation

For manually constructed Hello values, `fingerprint` checks the version,
cipher suite IDs and extension types against the 16-bit wire range.
Out-of-range values raise `InvalidVersion`, `InvalidCipherSuite` or
`InvalidExtension` with the offending value. Callers matching every
`FingerprintError` variant should handle the two new cases.

Duplicate extension types, including GREASE types, raise `InvalidExtension`.
The body decoder delegates structural checks to moontls and returns `None`
for duplicates. See [RFC 9846 §4.2.2](https://datatracker.ietf.org/doc/html/rfc9846#section-4.2.2)
and [§4.3](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3).

Both paths reject a present but empty list of groups, point formats, signature
algorithms or versions, as well as lengths that do not match the data.
See [RFC 9846 §4.3](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3)
and [RFC 8422 §5.1.2](https://www.rfc-editor.org/rfc/rfc8422.html#section-5.1.2).

Only the first ALPN name contributes to JA4. All names must fit within
the list, and subsequent names must be nonempty
([RFC 7301 §3.1](https://www.rfc-editor.org/rfc/rfc7301.html#section-3.1)).
For an empty list or empty first name, the observer preserves the
[JA4 fallback](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md#alpn-extension-value)
of `00`. A fingerprint does not certify that the handshake is valid TLS.

These list errors raise `InvalidExtension` from the typed and body APIs.
The stream reports `Rejected(MalformedHello)` and retains that
result. It waits for the end of the record containing the first ClientHello
and ignores any later messages. Call `finish()` at EOF to distinguish an
incomplete stream from a pending read.

The observer reports `NotClientHello` if the first record is not a
handshake or the first handshake message has another type. Once the
ClientHello type byte arrives, a non-handshake record interrupts the
message and yields `MalformedRecord`, even if the handshake header is
still incomplete. See [RFC 9846 §5.1](https://www.rfc-editor.org/rfc/rfc9846.html#section-5.1).

By default the stream accepts a declared ClientHello body length of up to
256 KiB (262,144 bytes), excluding the four-byte handshake header and all
record headers. `ClientHelloStream::new(max_body_size=n)` replaces that limit
with `n` bytes. Values above 16,777,215, the largest 24-bit length, disable
the check, and a negative value aborts. A larger declaration yields
`LimitExceeded` as soon as the handshake header is complete. The separate
16 KiB limit applies to each TLS plaintext record payload.

## Server name extraction

`server_name` reads the `server_name` extension
([RFC 6066 §3](https://www.rfc-editor.org/rfc/rfc6066.html#section-3)) and
returns the single `host_name` entry exactly as sent. Entries of other name
types are skipped. It returns `None` if the extension is absent or repeated,
or if the list length does not match the data, the list or a name is empty, a
name overruns the list, more than one `host_name` entry appears, or a host name
contains a byte outside visible ASCII (0x21 to 0x7e). It does not check DNS
label syntax, lowercase the name or strip a trailing dot. JA4 only checks
whether the extension is present, so an unusable name still yields `d`.

`ClientHelloStream::hello()` returns the decoded ClientHello only after
`Found`. It returns `None` while input is pending and after every `Rejected`,
including a body that decodes but fails fingerprint validation.

## JA4 version selection

Following the [FoxIO JA4 definition](https://github.com/FoxIO-LLC/ja4/blob/93219487700bbdb8fb8baea2c328fd8572a0e976/technical_details/JA4.md#tls-and-dtls-version),
the observer takes the highest non-GREASE value in `supported_versions`
before mapping it to a JA4 code. Only an absent extension selects the
ClientHello legacy version. For example, `0x0304` and `0x7f1c` together yield
`t00` in either order because the higher value is unknown.

If every offered version is GREASE or the highest non-GREASE value is
zero, this library produces `t00`, consistent with the
[FoxIO Zeek implementation](https://github.com/FoxIO-LLC/ja4/blob/93219487700bbdb8fb8baea2c328fd8572a0e976/zeek/scripts/fingerprints/ja4/helpers.zeek#L105-L120).
[TShark 4.6.9](https://github.com/wireshark/wireshark/blob/2d548b197c7582332f143c15259e1650aff7cc26/epan/dissectors/packet-tls-utils.c#L10043-L10050)
falls back to the legacy version in these cases, giving `t12` for `0x0303`.

## JA3N and original-order JA4

`ja3n` and `ja3n_raw` follow JA3's five decimal fields and GREASE omission,
except that the non-GREASE extension IDs are sorted numerically in ascending
order. The version, cipher suites, supported groups and EC point formats remain
in wire order.

`ja4_o` and `ja4_ro` follow the original-order (`-o`) output in the
[FoxIO JA4 definition](https://github.com/FoxIO-LLC/ja4/blob/93219487700bbdb8fb8baea2c328fd8572a0e976/technical_details/JA4.md#raw-output).
They keep the original wire order for cipher suites and extensions, omit
GREASE, retain SNI (`0000`) and ALPN (`0010`) in the extension list, and
append non-GREASE signature algorithms in wire order after `_` (omitting `_`
when there are none). Empty cipher or extension inputs hash to `000000000000`,
matching sorted JA4.

`Fingerprints` is a read-only `pub struct` (rather than `pub(all) struct`) so
callers read fields directly while future read-only additions stay compatible.

## Package and CI checks

Run the tools from a trusted Git checkout. The Mooncakes ZIP contains
12 files, covering the module and package manifests, library sources,
black-box tests, benchmarks, generated interface, license and documentation.
The five standalone native modules in `examples/` and the launchers in
`tools/` stay in the repository. See the [examples guide](https://github.com/pangbit/moontlsfp/blob/main/examples/README.md)
or [中文示例导览](https://github.com/pangbit/moontlsfp/blob/main/examples/README.zh-CN.md)
for prerequisites and commands.

[`python3 tools/check_package.py`](https://github.com/pangbit/moontlsfp/blob/main/tools/check_package.py)
builds the ZIP or accepts an [existing candidate](../README.md#verify-a-candidate-zip)
with `--archive`. It checks every path and byte against the checkout before
using the extracted library in four separate temporary workspaces. Each
example copy excludes its build output, dependency cache and local
`moon.work`. The new workspace points to the extracted SDK.

1. A standalone consumer imports the library and the public moontls message
   and extension packages. It runs the packaged black-box tests on
   `native`, `wasm-gc` and `js` with warnings treated as errors.
2. [basic](https://github.com/pangbit/moontlsfp/blob/main/examples/basic/README.md)
   observes the first ClientHello and checks that the TLS client connects.
3. [stream](https://github.com/pangbit/moontlsfp/blob/main/examples/stream/README.md)
   tests and runs the pre-ServerHello JA4 policy, covering the empty denylist,
   a matching offer and a different ALPN offer.
4. The [ASGI guard](https://github.com/pangbit/moontlsfp/blob/main/examples/asgi/README.md)
   tests and runs both tiers against the extracted library. It checks for
   zero TLS bytes on denial and verifies route and User-Agent decisions over
   HTTP/1.1 keep-alive and multiple HTTP/2 streams. The middleware reads the
   server's `tls.fingerprint` scope extension after removing forged headers.

The [CI workflow](https://github.com/pangbit/moontlsfp/blob/main/.github/workflows/ci.yml)
targets Ubuntu 24.04 and macOS 15 with MoonBit `1.0.0-rc2+ca74ebe6d`.
Both jobs check formatting in the root and all five example modules.
On all three backends they check the library, build in release
mode and test in debug and release modes with `--deny-warn`. JS tests use
Node.js 24 and wasm-gc tests use the SDK's `moonrun`. Each job also runs
`basic`, tests and runs `stream` and `asgi` from the checkout, then checks
the committed interface with `moon info`.

Each job verifies one ZIP, compares two independently generated synthetic
PCAPs byte for byte and runs the [MoonCap reader](https://github.com/pangbit/moontlsfp/blob/main/examples/pcap/README.md)
and its regression checks against that ZIP. Linux also runs
[loopback HTTPS](https://github.com/pangbit/moontlsfp/blob/main/examples/https/README.md) for TLS 1.2 and
1.3, comparing certificate-verified responses with observation off and on.
These consumers use the checkout's example sources and the extracted
library. Dependencies such as moontls and MoonCap must be available.
The optional client and TShark comparisons run separately.

## Local evidence and limits

The synthetic Hello with a TLS 1.3 suite and no `supported_versions`
extension tests the legacy version fallback. Unit tests cover TCP splits
and TLS record fragmentation separately, including truncated input and
the first terminal result. The MoonCap
example accepts a synthetic out-of-order flow with duplicate bytes and
rejects a gap or conflicting retransmission. Deterministic fuzz and property
tests verify crash-freedom, chunking invariance, format consistency, and
permutation/GREASE invariance on mutated records, bodies, and extensions
across all three backends.

Eight loopback handshakes were checked against TShark 4.6.9. macOS covered
curl with TLS 1.2, Go with TLS 1.2 and 1.3, and headless Chrome with TLS 1.3.
Linux covered curl and Go with both versions. For Linux, the comparison
used an offline replay of the same test handshakes. All 32 field comparisons
matched across the live observer, MoonCap and TShark. The replay files
contained reconstructed test traffic and are excluded from the package.

The independent checks below complement these locally generated inputs.
A GitHub Actions run, a fresh install from Mooncakes after publication
and external acceptance are separate milestones.

## Pinned TShark comparison

`python3 tools/check_pcap.py --tshark /path/to/tshark` opts into an
offline comparison of both raw fingerprints and both hashes. Both check
scripts require TShark 4.6.9 when a reference executable is supplied.
All four fields matched on each of seven synthetic
captures on macOS, including an ALPN identifier starting with a space and a
GREASE signature ID. The comparison also checks that the remaining signature
IDs are in wire order.

## Independent capture corpus

The optional offline check uses four [FoxIO captures](https://github.com/FoxIO-LLC/ja4/tree/93219487700bbdb8fb8baea2c328fd8572a0e976/pcap)
and four [Wireshark test captures](https://github.com/wireshark/wireshark/tree/2d548b197c7582332f143c15259e1650aff7cc26/test/captures).
Only filenames, SHA-256 digests and expected stream counts are stored in
the project. The captures stay outside the repository and release ZIP.

Run from a trusted checkout. Only the two curl commands fetch captures.
The optional `--archive` argument also works with `--corpus`.

```sh
corpus="$(mktemp -d)"
curl -q -fsSL -o "$corpus/#1" 'https://raw.githubusercontent.com/FoxIO-LLC/ja4/93219487700bbdb8fb8baea2c328fd8572a0e976/pcap/{browsers-x509.pcapng,tls-alpn-h2.pcap,tls-handshake.pcapng,tls12.pcap}'
curl -q -fsSL -o "$corpus/#1" 'https://raw.githubusercontent.com/wireshark/wireshark/2d548b197c7582332f143c15259e1650aff7cc26/test/captures/{tls12-aes128ccm.pcap,tls12-aes256gcm.pcap,tls12-chacha20poly1305.pcap,tls13-rfc8446.pcap}'
python3 tools/check_pcap.py --tshark /path/to/tshark --corpus "$corpus"
```

TShark reads each original file after the script verifies its digest.
The check compares the first ClientHello on each TCP stream with the
MoonCap reader built against the packaged library. Repeated ClientHello
messages on the same stream are excluded. A missing file, a changed digest,
a different stream count or any field mismatch fails the check.

| Input | Streams | Input to MoonCap |
| --- | ---: | --- |
| FoxIO `browsers-x509.pcapng` | 3 | Original Ethernet frames from the SYN through the first ClientHello, one stream per classic PCAP |
| Other FoxIO files | 61 | Original TLS records in synthetic TCP flows |
| Wireshark test files | 11 | Original TLS records in synthetic TCP flows |

Some sources lack the initial SYN or use a different link layer. The 72
reconstructed cases each carry a single complete first TLS record and
exercise out-of-order delivery and duplicate segments. The three original
frame prefixes exclude later traffic. For example, stream 2 in the browser
capture has a later keepalive probe that triggers the reader's strict
overlap check if the full connection is supplied.

On macOS with TShark 4.6.9, all 300 field comparisons across 75 streams
matched, with 17 distinct JA4 values. These counts describe recorded
handshakes. They do not establish how many different applications were used.
