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

The local packaging smoke test is `python3 tools/check_package.py`. It
extracts the candidate ZIP into a disposable workspace and verifies
the two fingerprints from a standalone consumer. It does not download
a published version or exercise HTTPS. The separate
`tools/check_https.py` checks a real, certificate-verified loopback HTTP
response over both TLS 1.2 and 1.3. `tools/check_pcap.py` checks a
synthetic PCAP using MoonCap, including a gap and a conflicting segment.
Neither example establishes parity with an independent capture corpus.

Acceptance evidence to collect before release:

1. Pin the reference versions and compare both raw and hashed outputs for
   synthetic or redistributable TLS 1.2/1.3 fixtures.
2. Build a separate consumer and prove a live loopback HTTPS response is
   identical with the observer enabled and disabled, using stock moontls.
3. Pass a checked offline TCP stream from MoonCap to the same library.
4. Test TCP splitting and TLS record fragmentation separately; no
   fingerprint may be emitted from truncated input.
5. Install the exact packaged candidate in a fresh consumer. GitHub CI,
   registry publication and external acceptance are separate milestones.

## Pinned TShark comparison

`python3 tools/check_pcap.py --tshark /path/to/tshark` opts into an
offline comparison with TShark 4.2.2. It runs on five generated captures
and compares both fingerprint strings and both hashes. The bare TLS 1.2
case differs only in the JA4 extension hash: 4.2.2 hashes the empty input,
whereas the FoxIO definition uses twelve zeros. Wireshark documents this
as [issue 20066](https://gitlab.com/wireshark/wireshark/-/issues/20066),
fixed in [4.2.9](https://www.wireshark.org/docs/relnotes/wireshark-4.2.9).
The script checks the exact two outputs for that case, not a general
exception for mismatches. The remaining four cases compare exactly.
A fixed-version comparison and broader corpus still need to be run.
