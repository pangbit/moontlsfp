"""Generate synthetic captures and run the packaged MoonCap consumer."""

import argparse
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


def tshark_values(tshark, path):
    lines = run(
        [tshark, "-n", "-r", path, "-d", "tcp.port==443,tls",
         "-o", "tcp.reassemble_out_of_order:TRUE", "-Y", "tls.handshake.type==1",
         "-T", "fields", "-e", "tls.handshake.ja3_full", "-e", "tls.handshake.ja3",
         "-e", "tls.handshake.ja4_r", "-e", "tls.handshake.ja4"],
        capture_output=True, text=True,
    ).stdout.splitlines()
    if len(lines) != 1:
        raise RuntimeError(f"{path.name}: expected exactly one decoded ClientHello")
    fields = lines[0].split("\t")
    if len(fields) != 4 or not all(fields):
        raise RuntimeError(f"{path.name}: incomplete TShark fingerprints: {fields}")
    return fields


def compare_with_tshark(app, tshark, workspace):
    version = run([tshark, "--version"], capture_output=True, text=True).stdout.splitlines()[0]
    legacy = bool(re.search(r"\b4\.2\.2\b", version))
    if not legacy and not re.search(r"\b4\.6\.9\b", version):
        raise SystemExit(f"expected TShark 4.2.2 or 4.6.9, got {version}")
    print(version)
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
    ]
    if not legacy:
        cases += [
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
        if legacy and name == "bare-tls12":
            # Wireshark issue 20066, fixed in 4.2.9. Compare the other fields
            # exactly, and assert the dependency's legacy discrepancy explicitly.
            if (observed[3] != "t12i010000_0f2cb44170f4_e3b0c44298fc"
                    or actual != observed[:3] + ["t12i010000_0f2cb44170f4_000000000000"]):
                raise RuntimeError(f"{name}: unexpected legacy result: {actual} vs {observed}")
            print("bare-tls12: three exact fields; known TShark 4.2.2 empty-extension hash difference.")
            continue
        if actual != observed:
            raise RuntimeError(f"{name}: MoonCap and TShark differ: {actual} vs {observed}")
        print(f"{name}: JA3 and JA4 raw values and hashes all match.")
    if not legacy:
        if fingerprints["grease-signature"] != fingerprints["tls13"]:
            raise RuntimeError("GREASE signature changed the fingerprints")
        if not fingerprints["tls13"][2].endswith("_0403,0804,0401"):
            raise RuntimeError("JA4 signature order changed")
        if not fingerprints["alpn-space"][2].split("_", 1)[0].endswith("21"):
            raise RuntimeError("JA4 did not encode the ALPN endpoints in hex")


def main():
    parser = argparse.ArgumentParser()
    add_archive_option(parser)
    parser.add_argument("--tshark", help="optional TShark 4.2.2 (legacy) or 4.6.9 executable")
    args = parser.parse_args()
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


if __name__ == "__main__":
    main()
