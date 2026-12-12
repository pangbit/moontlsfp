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

## Package and CI checks

`python3 tools/check_package.py` builds a local ZIP and checks the exact
file list and contents against the checkout. A temporary consumer imports
the library and the public moontls message and extension packages. It runs
the same black-box tests as the library. The synthetic Hello with a TLS 1.3
suite and no supported_versions extension is a regression test for the
legacy version fallback. The HTTPS example uses curl's actual ClientHello.
To reuse an existing candidate, pass
[`--archive` to the checks](../README.md#verify-a-candidate-zip).
Each consumer uses a temporary MoonBit workspace and the sources in that
ZIP. Dependencies such as moontls and MoonCap still need to be available.

The CI workflow targets Ubuntu 24.04 and macOS 15 with MoonBit
`1.0.0-rc2+ca74ebe6d`. Both jobs check formatting, native compilation,
debug and release tests and the committed interfaces. They run the
standalone consumer, compare two independently generated synthetic PCAPs
byte for byte, then run the [MoonCap example](../integration/pcap/README.md)
and rejection tests against one ZIP per job. Linux also checks the same ZIP with
[loopback HTTPS](../integration/https/README.md), comparing certificate-verified
responses with observation on and off for TLS 1.2 and 1.3.
The optional client and TShark comparisons run separately.

## Local evidence and limits

Unit tests cover TCP splits and TLS record fragmentation separately,
including truncated input and the first terminal result. The MoonCap
example accepts a synthetic out-of-order flow with duplicate bytes and
rejects a gap or conflicting retransmission.

Eight loopback handshakes were checked against TShark 4.6.9. macOS covered
curl with TLS 1.2, Go with TLS 1.2 and 1.3, and headless Chrome with TLS 1.3.
Linux covered curl and Go with both versions. For Linux, the comparison
used an offline replay of the same test handshakes. All 32 field comparisons
matched across the live observer, MoonCap and TShark. The replay files
contained reconstructed test traffic and are excluded from the package.

These checks cover locally generated inputs. The independent capture
corpus remains an open release gate. A GitHub Actions run, a fresh install
from Mooncakes after publication and external acceptance are separate
milestones.

## Pinned TShark comparison

`python3 tools/check_pcap.py --tshark /path/to/tshark` opts into an
offline comparison of both raw fingerprints and both hashes. TShark 4.6.9
is the primary reference: all four fields matched on each of seven synthetic
captures on macOS, including an ALPN identifier starting with a space and a
GREASE signature ID. The comparison also checks that the remaining signature
IDs are in wire order.

TShark 4.2.2 is retained for the original five captures. In the bare TLS 1.2
case, 4.2.2 differs only in the JA4 extension hash: it hashes the empty input,
whereas the FoxIO definition uses twelve zeros. Wireshark documents this
as [issue 20066](https://gitlab.com/wireshark/wireshark/-/issues/20066),
fixed in [4.2.9](https://www.wireshark.org/docs/relnotes/wireshark-4.2.9).
The script checks the exact two outputs for that case, not a general
exception for mismatches. The remaining four cases compare exactly.
These captures do not represent a broad set of real client implementations.
