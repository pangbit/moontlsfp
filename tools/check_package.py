"""Build a standalone consumer from the locally generated Mooncakes ZIP."""

import argparse
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
MODULE = "pangbit/moontlsfp"
RELEASE_FILES = {
    "moon.mod", "moon.pkg", "pkg.generated.mbti",
    "moontlsfp.mbt", "stream.mbt", "moontlsfp_test.mbt",
    "LICENSE", "README.md", "README.zh-CN.md", "CONTRIBUTING.md",
    "docs/compatibility.md",
    "examples/basic/main.mbt", "examples/basic/moon.pkg", "examples/basic/pkg.generated.mbti",
    "tools/check_package.py", "tools/check_https.py", "tools/check_pcap.py", "tools/check_clients.py",
} | {
    f"integration/{example}/{name}"
    for example in ("https", "pcap")
    for name in ("README.md", "moon.mod", "moon.pkg", "main.mbt")
}
EXPECTED = [
    "ea1e247991e541e39bf918cb7cfa5139",
    "t12i010000_0f2cb44170f4_000000000000",
]


def add_archive_option(parser):
    parser.add_argument("--archive", type=Path, help="use the ZIP for this source revision without repackaging")


def extract_candidate(sdk, archive):
    if archive is None:
        version = re.search(r'^version = "([^"]+)"$', (ROOT / "moon.mod").read_text(), re.M).group(1)
        subprocess.run(["moon", "package"], cwd=ROOT, check=True, timeout=600)
        archive = ROOT / "_build" / "publish" / f"pangbit-moontlsfp-{version}.zip"
    with zipfile.ZipFile(archive) as package:
        names = package.namelist()
        if len(set(names)) != len(names):
            raise SystemExit("duplicate archive paths")
        missing = RELEASE_FILES - set(names)
        extra = set(names) - RELEASE_FILES
        if missing or extra:
            raise SystemExit(f"archive missing {sorted(missing)}, unexpected {sorted(extra)}")
        for name in names:
            if package.read(name) != (ROOT / name).read_bytes():
                raise SystemExit(f"archive differs from local source: {name}")
        package.extractall(sdk)
    print(f"Verified {len(names)} files in {archive}.", flush=True)


def main():
    parser = argparse.ArgumentParser()
    add_archive_option(parser)
    args = parser.parse_args()
    manifest = (ROOT / "moon.mod").read_text(encoding="utf-8")
    version = re.search(r'^version = "([^"]+)"$', manifest, re.M).group(1)
    tls = re.search(r'"moonbitstack/moontls@([^"]+)"', manifest).group(1)
    with tempfile.TemporaryDirectory(prefix="moontlsfp-consumer-") as directory:
        workspace = Path(directory)
        sdk = workspace / "sdk"
        consumer = workspace / "consumer"
        consumer.mkdir()
        extract_candidate(sdk, args.archive)
        (consumer / "moon.mod").write_text(
            'name = "example/fingerprint-consumer"\nversion = "0.1.0"\n'
            f'import {{ "{MODULE}@{version}", "moonbitstack/moontls@{tls}" }}\n',
            encoding="utf-8",
        )
        for name in ["main.mbt", "moon.pkg"]:
            (consumer / name).write_bytes((sdk / "examples" / "basic" / name).read_bytes())
        subprocess.run(["moon", "work", "init", "consumer", "sdk"], cwd=workspace, check=True)
        result = subprocess.run(
            ["moon", "run", ".", "--target", "native", "--deny-warn"],
            cwd=consumer, check=True, capture_output=True, text=True,
        )
        actual = result.stdout.strip().splitlines()
        if actual != EXPECTED:
            raise SystemExit(f"packaged example output differs: {actual!r}")
        print("Standalone consumer: both fingerprints match the expected output.")


if __name__ == "__main__":
    main()
