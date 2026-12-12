"""Run the standalone MoonBit examples, or write a deterministic offline fixture."""

import argparse
from pathlib import Path
import subprocess
import tempfile

from check_https import run_https
from check_package import add_archive_option, build_example, extract_candidate
from check_pcap import EXPECTED, write_capture


def run_pcap(archive, source, raw):
    if source is not None and not source.is_file():
        raise SystemExit(f"PCAP file not found: {source}")
    with tempfile.TemporaryDirectory(prefix="moontlsfp-demo-") as directory:
        workspace = Path(directory)
        path = source or workspace / "synthetic.pcap"
        if source is None:
            write_capture(path, "valid")
            print("Generated a synthetic TLS 1.2 ClientHello in a temporary PCAP.")
        extract_candidate(workspace / "sdk", archive)
        app = build_example(workspace, "pcap")
        args = [app, "--raw", path] if raw else [app, path]
        result = subprocess.run(args, capture_output=True, text=True, timeout=10)
        if result.returncode:
            raise SystemExit("MoonCap could not read a complete, unambiguous ClientHello.")
        keys = ("ja3_raw", "ja3", "ja4_raw", "ja4") if raw else ("ja3", "ja4")
        values = result.stdout.splitlines()
        if len(values) != len(keys):
            raise SystemExit("Unexpected output from the MoonCap example.")
        fields = dict(zip(keys, values))
        if source is None and [fields["ja3"], fields["ja4"]] != EXPECTED:
            raise SystemExit("Unexpected synthetic ClientHello fingerprints.")
        for key, value in fields.items():
            print(f"{key}={value}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    https = commands.add_parser("https", help="compare loopback HTTPS with observation off and on")
    add_archive_option(https)
    https.add_argument("--tls", choices=("1.2", "1.3", "both"), default="1.2")
    fixture = commands.add_parser("fixture", help="create a new classic PCAP without any network access")
    fixture.add_argument("output", type=Path)
    pcap = commands.add_parser("pcap", help="read a classic PCAP with MoonCap")
    add_archive_option(pcap)
    pcap.add_argument("file", type=Path, nargs="?", help="default: a temporary synthetic PCAP")
    pcap.add_argument("--raw", action="store_true", help="also print the canonical inputs")
    args = parser.parse_args()
    if args.command == "fixture":
        try:
            write_capture(args.output, "valid")
        except OSError as exc:
            raise SystemExit(f"Cannot create {args.output}: {exc.strerror}") from exc
        print(f"Wrote synthetic TLS 1.2 fixture to {args.output}")
    elif args.command == "https":
        run_https(args.archive, ("1.2", "1.3") if args.tls == "both" else (args.tls,))
    else:
        run_pcap(args.archive, args.file, args.raw)


if __name__ == "__main__":
    main()
