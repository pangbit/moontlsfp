"""Generate synthetic captures and run the packaged MoonCap consumer."""

import argparse
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = [
    "ea1e247991e541e39bf918cb7cfa5139",
    "t12i010000_0f2cb44170f4_000000000000",
]


def run(args, **kwargs):
    return subprocess.run(args, check=True, timeout=600, **kwargs)


def frame(seq, payload, flags=0x18):
    ethernet = bytes.fromhex("0200000000020200000000010800")
    ip = struct.pack(
        ">BBHHHBBH4s4s", 0x45, 0, 40 + len(payload), 0, 0, 64, 6, 0,
        bytes((192, 0, 2, 1)), bytes((192, 0, 2, 2)),
    )
    tcp = struct.pack(">HHIIBBHHH", 40000, 443, seq, 0, 0x50, flags, 65535, 0, 0)
    return ethernet + ip + tcp + payload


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
        record = tls_record([0x1301], [])
    split = 17
    first = record[:split]
    after = record[split:]
    packets = [frame(1000, b"", 0x02), frame(1001 + split, after)]
    if mode != "gap":
        packets += [frame(1001, first), frame(1001, first)]
    if mode == "conflict":
        packets += [frame(1001, bytes((first[0] ^ 1,)) + first[1:])]
    with path.open("wb") as out:
        out.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for index, packet in enumerate(packets):
            out.write(struct.pack("<IIII", 1, index, len(packet), len(packet)))
            out.write(packet)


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
        oracle = run(
            [
                tshark, "-n", "-r", path, "-d", "tcp.port==443,tls",
                "-o", "tcp.reassemble_out_of_order:TRUE", "-Y", "tls.handshake.type==1",
                "-T", "fields", "-e", "tls.handshake.ja3_full", "-e", "tls.handshake.ja3",
                "-e", "tls.handshake.ja4_r", "-e", "tls.handshake.ja4",
            ],
            capture_output=True, text=True,
        ).stdout.splitlines()
        assert len(oracle) == 1, (name, oracle)
        observed = oracle[0].split("\t")
        fingerprints[name] = actual
        if legacy and name == "bare-tls12":
            # Wireshark issue 20066, fixed in 4.2.9. Compare the other fields
            # exactly, and assert the dependency's legacy discrepancy explicitly.
            assert actual[:3] == observed[:3], (name, actual, observed)
            assert observed[3] == "t12i010000_0f2cb44170f4_e3b0c44298fc", observed
            assert actual[3] == EXPECTED[1], actual
            print("bare-tls12: three exact fields; known TShark 4.2.2 empty-extension hash difference.")
        else:
            assert actual == observed, (name, actual, observed)
            print(f"{name}: JA3 and JA4 raw values and hashes all match.")
    if not legacy:
        assert fingerprints["grease-signature"] == fingerprints["tls13"]
        assert fingerprints["tls13"][2].endswith("_0403,0804,0401")
        assert fingerprints["alpn-space"][2].split("_", 1)[0].endswith("21")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--tshark", help="optional TShark 4.2.2 (legacy) or 4.6.9 executable")
    args = parser.parse_args()
    manifest = (ROOT / "moon.mod").read_text()
    version = re.search(r'^version = "([^"]+)"$', manifest, re.M).group(1)
    run(["moon", "package"], cwd=ROOT)
    archive = ROOT / "_build" / "publish" / f"pangbit-moontlsfp-{version}.zip"
    with tempfile.TemporaryDirectory(prefix="moontlsfp-pcap-") as path:
        workspace = Path(path)
        consumer = workspace / "consumer"
        shutil.copytree(ROOT / "integration" / "pcap", consumer)
        sdk = workspace / "sdk"
        with zipfile.ZipFile(archive) as package:
            package.extractall(sdk)
        run(["moon", "work", "init", "consumer", "sdk"], cwd=workspace)
        run(["moon", "build", "--target", "native", "--deny-warn"], cwd=consumer)
        app = next(workspace.glob("**/native/debug/build/**/moontlsfp-pcap.exe"), None)
        if app is None:
            raise RuntimeError("native PCAP consumer executable missing")
        for mode in ("valid", "gap", "conflict"):
            fixture = workspace / f"{mode}.pcap"
            write_capture(fixture, mode)
            result = subprocess.run([app, fixture], text=True, capture_output=True, timeout=10)
            output = result.stdout.strip().splitlines()
            if mode == "valid":
                assert result.returncode == 0 and output == EXPECTED, result
            else:
                assert result.returncode != 0 and not output, result
            print(f"MoonCap consumer: {mode} passed.")
        if args.tshark:
            compare_with_tshark(app, args.tshark, workspace)


if __name__ == "__main__":
    main()
