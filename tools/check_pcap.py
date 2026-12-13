"""Test the MoonCap consumer against the packaged library with synthetic captures."""

import argparse
import hashlib
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from check_package import add_archive_option, build_example, extract_candidate, run

EXPECTED = [
    "6ee7f9475e7f8107f2bf5164f4e9e9c0",
    "t12i010000_dc2b145ead28_000000000000",
]

# Public fixtures stay outside the release. See docs/compatibility.md for revisions.
# Each entry pins both the file and the number of TCP streams with a ClientHello.
CORPUS = {
    "browsers-x509.pcapng": (3, "e05937fe5f3659f1b94b46305e419b878ba309ebcba8308750acaac704112906"),
    "tls-alpn-h2.pcap": (1, "8c00fd3e6c370b39dac61ad3a15c693088f74f3dbc836ee4e8f57105b1e84a91"),
    "tls-handshake.pcapng": (59, "5a0c9f3d0f437e16fc68c3ce0d87998edf4f229b335c391361ed301bd22a513e"),
    "tls12.pcap": (1, "d8c9ae8781c9bbba3a1bf5a95d7a6f309a3edd14c64a7c8adbc673d337fd5af4"),
    "tls12-aes128ccm.pcap": (1, "175e4e1186aa06029e5c5a8abedb98c2d36a2fd0033f1e39f3272299ee246a57"),
    "tls12-aes256gcm.pcap": (1, "24d95f17af5b0b6a6d178ddfc920b62429759d96c29ca568479bfa34fba4f826"),
    "tls12-chacha20poly1305.pcap": (7, "fc69b8b1bf48472957477c86d585bed1bf9fcd168484aa9c20ba9435d62d1f7b"),
    "tls13-rfc8446.pcap": (2, "e24aaedb2912f9ea371f8a1fbd360ccccc0154737aa5e422e206cd8bc0b783aa"),
}


def ipv4(src, dst, protocol, data, fragment=0):
    ethernet = bytes.fromhex("0200000000020200000000010800")
    ip = struct.pack(
        ">BBHHHBBH4s4s", 0x45, 0, 20 + len(data), 0, fragment, 64, protocol, 0, src, dst,
    )
    return ethernet + ip + data


def tcp_segment(src_port, dst_port, seq, payload, flags=0x18):
    return struct.pack(">HHIIBBHHH", src_port, dst_port, seq, 0, 0x50, flags, 65535, 0, 0) + payload


def frame(seq, payload, flags=0x18, *, client_port=40000, reverse=False):
    client, server = bytes((192, 0, 2, 1)), bytes((192, 0, 2, 2))
    src, dst = (server, client) if reverse else (client, server)
    ports = (443, client_port) if reverse else (client_port, 443)
    return ipv4(src, dst, 6, tcp_segment(*ports, seq, payload, flags))


def tls_record(suites, extensions):
    suite_bytes = b"".join(struct.pack(">H", code) for code in suites)
    ext_bytes = b"".join(
        struct.pack(">HH", code, len(value)) + value for code, value in extensions
    )
    body = (
        b"\x03\x03" + bytes(32) + b"\x00"
        + struct.pack(">H", len(suite_bytes)) + suite_bytes + b"\x01\x00"
        + struct.pack(">H", len(ext_bytes)) + ext_bytes
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake


def write_capture(path, mode, record=None):
    if record is None:
        # Fixed TLS 1.2 input with a matching suite, no optional extensions.
        record = tls_record([0x009C], [])
    if mode == "truncated":
        record = record[:-1]
    split = 17
    first = record[:split]
    after = record[split:]
    packets = [frame(1000, b"", 0x02), frame(1001 + split, after)]
    if mode != "gap":
        packets += [frame(1001, first), frame(1001, first)]
    if mode == "conflict":
        packets += [frame(1001, bytes((first[0] ^ 1,)) + first[1:])]
    elif mode == "syn-ack":
        packets[0] = frame(1000, b"", 0x12)
    elif mode == "wrap":
        packets = [frame(0xFFFFFFFF, b"", 0x02), frame(0, record)]
    elif mode == "mixed-direction":
        # Both endpoints use port 443 and share a direction-independent flow key.
        packets = [frame(1000, b"", 0x02, client_port=443),
                   frame(1001, record, client_port=443, reverse=True)]
    elif mode.endswith("-fragment"):
        src, dst = bytes((192, 0, 2, 1)), bytes((192, 0, 2, 2))
        if mode == "other-host-fragment":
            src = bytes((192, 0, 2, 3))
        if mode == "udp-fragment":
            protocol, data = 17, struct.pack(">HHHH", 40000, 443, 32, 0) + bytes(24)
        else:
            port = 40001 if mode == "other-port-fragment" else 40000
            protocol, data = 6, tcp_segment(port, 443, 1001, record)
        # Last fragment before the SYN, first fragment after the ClientHello.
        packets.insert(0, ipv4(src, dst, protocol, data[24:], 3))
        if mode != "orphan-fragment":
            packets.append(ipv4(src, dst, protocol, data[:24], 0x2000))
    with path.open("xb") as out:
        out.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for index, packet in enumerate(packets):
            out.write(struct.pack("<IIII", 1, index, len(packet), len(packet)))
            out.write(packet)


def check_tshark(tshark):
    version = run([tshark, "--version"], capture_output=True, text=True).stdout.splitlines()[0]
    if not re.search(r"\b4\.6\.9\b", version):
        raise SystemExit(f"expected TShark 4.6.9, got {version}")
    print(version)


def tshark_hellos(tshark, path):
    lines = run(
        [tshark, "-n", "-r", path, "-d", "tcp.port==443,tls",
         "-o", "tcp.reassemble_out_of_order:TRUE", "-Y", "tcp && tls.handshake.type==1",
         "-T", "fields", "-e", "tcp.stream", "-e", "frame.number", "-e", "tcp.payload",
         "-e", "tls.handshake.ja3_full", "-e", "tls.handshake.ja3",
         "-e", "tls.handshake.ja4_r", "-e", "tls.handshake.ja4"],
        capture_output=True, text=True,
    ).stdout.splitlines()
    rows = [line.split("\t") for line in lines]
    if any(len(row) != 7 or not all(row) for row in rows):
        raise RuntimeError(f"{path.name}: incomplete TShark fields")
    return rows


def tshark_values(tshark, path):
    rows = tshark_hellos(tshark, path)
    if len(rows) != 1:
        raise RuntimeError(f"{path.name}: expected exactly one decoded ClientHello")
    return rows[0][3:]


def compare_corpus(app, tshark, workspace, directory):
    total = 0
    profiles = set()
    for name, (count, digest) in CORPUS.items():
        source = directory / name
        if not source.is_file() or hashlib.sha256(source.read_bytes()).hexdigest() != digest:
            raise SystemExit(f"{source}: missing capture or SHA-256 mismatch")
        seen = set()
        for stream, number, payload, *expected in tshark_hellos(tshark, source):
            if stream in seen:
                continue
            seen.add(stream)
            path = workspace / f"{name}-{stream}.pcap"
            if name == "browsers-x509.pcapng":
                # Preserve original frames through the first ClientHello only.
                prefix = f"tcp.stream=={stream} && frame.number<={number}"
                run([tshark, "-n", "-r", source, "-Y", prefix,
                     "-F", "pcap", "-w", path])
            else:
                # Other fixtures lack a SYN or use a different link layer. Each
                # first ClientHello occupies one complete record in one segment.
                record = bytes.fromhex(payload)
                if len(record) != 5 + int.from_bytes(record[3:5], "big"):
                    raise RuntimeError(f"{name} stream {stream}: incomplete or coalesced record")
                write_capture(path, "valid", record)
            actual = run([app, "--raw", path], capture_output=True, text=True).stdout.splitlines()
            if actual != expected:
                raise RuntimeError(f"{name} stream {stream}: MoonCap and TShark differ: {actual} vs {expected}")
            profiles.add(actual[3])
        if len(seen) != count:
            raise RuntimeError(f"{name}: expected {count} streams, found {len(seen)}")
        print(f"{name}: {count} first ClientHello comparisons passed.")
        total += count
    print(f"Corpus: {total} streams, {len(profiles)} distinct JA4 values, {4 * total} fields matched.")


def compare_with_tshark(app, tshark, workspace):
    host = b"example.invalid"
    sni = struct.pack(">HBH", len(host) + 3, 0, len(host)) + host
    extension_set = [
        (0, sni),
        (10, bytes.fromhex("0004001d0017")),
        (11, bytes.fromhex("0100")),
        (13, bytes.fromhex("0006040308040401")),
        (16, bytes.fromhex("000302") + b"h2"),
        (43, bytes.fromhex("0403040303")),
    ]
    cases = [
        ("bare-tls12", tls_record([0x1301], [])),
        ("tls13", tls_record([0x1301, 0x1302], extension_set)),
        ("reordered", tls_record([0x1302, 0x1301], list(reversed(extension_set)))),
        ("grease", tls_record([0x2A2A, 0x1301, 0x1302], [(0x0A0A, b"")] + extension_set)),
        ("no-sni", tls_record([0x1301, 0x1302], extension_set[1:])),
        ("grease-signature", tls_record([0x1301, 0x1302], [
            (code, bytes.fromhex("000804030a0a08040401") if code == 13 else value)
            for code, value in extension_set
        ])),
        ("alpn-space", tls_record([0x1301, 0x1302], [
            (code, bytes.fromhex("000302") + b" a" if code == 16 else value)
            for code, value in extension_set
        ])),
    ]
    fingerprints = {}
    for name, record in cases:
        path = workspace / f"ref-{name}.pcap"
        write_capture(path, "valid", record)
        actual = run([app, "--raw", path], capture_output=True, text=True).stdout.splitlines()
        observed = tshark_values(tshark, path)
        fingerprints[name] = actual
        if actual != observed:
            raise RuntimeError(f"{name}: MoonCap and TShark differ: {actual} vs {observed}")
        print(f"{name}: JA3 and JA4 raw values and hashes all match.")
    if fingerprints["grease-signature"] != fingerprints["tls13"]:
        raise RuntimeError("GREASE signature changed the fingerprints")
    if not fingerprints["tls13"][2].endswith("_0403,0804,0401"):
        raise RuntimeError("JA4 signature order changed")
    if not fingerprints["alpn-space"][2].split("_", 1)[0].endswith("21"):
        raise RuntimeError("JA4 did not encode the ALPN endpoints in hex")


def main():
    parser = argparse.ArgumentParser()
    add_archive_option(parser)
    parser.add_argument("--tshark", help="optional TShark 4.6.9 executable")
    parser.add_argument("--corpus", type=Path, help="directory of pinned public test captures")
    args = parser.parse_args()
    if args.corpus and not args.tshark:
        parser.error("--corpus requires --tshark")
    if args.tshark:
        check_tshark(args.tshark)
    with tempfile.TemporaryDirectory(prefix="moontlsfp-pcap-") as path:
        workspace = Path(path)
        extract_candidate(workspace / "sdk", args.archive)
        app = build_example(workspace, "pcap")
        accepted = ("valid", "udp-fragment", "other-host-fragment", "other-port-fragment")
        rejected = ("mixed-direction", "wrap", "syn-ack", "gap", "conflict", "truncated",
                    "target-fragment", "orphan-fragment")
        for mode in accepted + rejected:
            fixture = workspace / f"{mode}.pcap"
            write_capture(fixture, mode)
            result = subprocess.run([app, fixture], text=True, capture_output=True, timeout=10)
            output = result.stdout.strip().splitlines()
            if mode in accepted:
                if result.returncode != 0 or output != EXPECTED:
                    raise RuntimeError(f"unexpected synthetic PCAP result: {result}")
            elif (result.returncode != 1 or output
                  or "no complete, unambiguous ClientHello" not in result.stderr):
                raise RuntimeError(f"{mode}: expected a clean rejection without a fingerprint: {result}")
            print(f"MoonCap consumer: {mode} passed.")
        if args.tshark:
            compare_with_tshark(app, args.tshark, workspace)
            if args.corpus:
                compare_corpus(app, args.tshark, workspace, args.corpus)


if __name__ == "__main__":
    main()
