# Changelog

All notable changes to `pangbit/moontlsfp` are documented in this file.
This project adheres to [Semantic Versioning](https://semver.org/).

## [0.2.1] - 2026-12-30

### Fixed

- Declared `ClientHelloStream` as an abstract struct (`struct ClientHelloStream`
  without redundant field `priv` modifiers) to clear MoonBit `1.0.0-rc3`
  warning `0102` (`pub_struct_all_private`) under `--deny-warn`.
- Regenerated `pkg.generated.mbti` and updated the pinned CI and documentation
  toolchain to MoonBit `1.0.0-rc3+59b6157b9`.

## [0.2.0] - 2026-12-27

### Breaking

- `Fingerprints` is now a read-only `pub struct` (previously `pub(all) struct`)
  so callers continue to read fields directly while future read-only additions
  stay source-compatible. Direct struct literal construction outside
  `pangbit/moontlsfp` is no longer permitted.

### Added

- `Fingerprints` now includes `ja3n` and `ja3n_raw` (JA3 with non-GREASE
  extension IDs sorted numerically in ascending order) as well as `ja4_o` and
  `ja4_ro` (original-order JA4 retaining wire order plus SNI `0000` and ALPN
  `0010`).
- `ClientHelloStream::hello()` returns the decoded `@msg.Hello` after `Found`
  (and `None` while `NeedMore` or after `Rejected`).
- `server_name(@msg.Hello) -> String?` extracts a single RFC 6066 `host_name`
  SNI entry in visible ASCII (`0x21`–`0x7e`), rejecting malformed or duplicate
  `server_name` extensions.
- `ClientHelloStream::new(max_body_size? : Int32)` allows customizing the
  declared ClientHello body cap (default 256 KiB; negative values abort).
- `moon bench` benchmark suite in `moontlsfp_bench_test.mbt` and deterministic
  fuzz/property tests across `native`, `wasm-gc`, and `js`.

### Performance

- Added a zero-copy single-record ClientHello fast path and zero-allocation
  packed header / lazy `Buffer` state in `ClientHelloStream::push`, plus
  `StringBuilder`-based JA3 formatting and deduplicated hashes when sorted and
  wire-order inputs match.

## [0.1.0] - 2026-12-15

- Initial release with zero-I/O JA3 and client JA4 (`ja3`, `ja3_raw`, `ja4`,
  `ja4_raw`) on `native`, `wasm-gc`, and `js`, incremental `ClientHelloStream`
  observation, `fingerprint` and `scan_client_hello_body` entry points, five
  standalone native examples (`basic`, `stream`, `https`, `pcap`, `asgi`), and
  TShark 4.6.9 verification.
