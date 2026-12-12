"""Generate synthetic captures and run the packaged MoonCap consumer."""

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


def write_capture(path, mode):
    body = bytes.fromhex("0303") + bytes(32) + bytes.fromhex("000002130101000000")
    hello = len(body).to_bytes(4, "big")
    handshake = b"\x01" + hello[1:] + body
    record = b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake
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


def main():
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


if __name__ == "__main__":
    main()
