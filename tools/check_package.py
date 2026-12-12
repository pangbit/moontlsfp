"""Build a standalone consumer from the locally generated Mooncakes ZIP."""

from pathlib import Path, PurePosixPath
import re
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
MODULE = "pangbit/moontlsfp"
EXPECTED = [
    "ea1e247991e541e39bf918cb7cfa5139",
    "t12i010000_0f2cb44170f4_000000000000",
]


def assert_archive_has_no_local_artifacts(names):
    for name in names:
        path = PurePosixPath(name)
        if any(part in {"__pycache__", ".git", ".mooncakes", "_build"} for part in path.parts):
            raise SystemExit(f"local artifact in package: {name}")
        if path.suffix in {".pyc", ".pcap", ".pcapng", ".tls", ".key", ".pem"} or path.name.startswith(".env"):
            raise SystemExit(f"local artifact in package: {name}")


def main():
    manifest = (ROOT / "moon.mod").read_text(encoding="utf-8")
    version = re.search(r'^version = "([^"]+)"$', manifest, re.M).group(1)
    tls = re.search(r'"moonbitstack/moontls@([^"]+)"', manifest).group(1)
    subprocess.run(["moon", "package", "--frozen"], cwd=ROOT, check=True)
    archive = ROOT / "_build" / "publish" / f"pangbit-moontlsfp-{version}.zip"
    with tempfile.TemporaryDirectory(prefix="moontlsfp-consumer-") as directory:
        workspace = Path(directory)
        sdk = workspace / "sdk"
        consumer = workspace / "consumer"
        consumer.mkdir()
        with zipfile.ZipFile(archive) as package:
            names = package.namelist()
            if len(set(names)) != len(names) or any(
                PurePosixPath(name).is_absolute() or ".." in PurePosixPath(name).parts
                for name in names
            ):
                raise SystemExit("invalid archive paths")
            assert_archive_has_no_local_artifacts(names)
            for name in [
                "LICENSE", "README.md", "moon.mod", "moon.pkg",
                "pkg.generated.mbti", "examples/basic/main.mbt",
                "examples/basic/moon.pkg",
            ]:
                if name not in names:
                    raise SystemExit(f"archive missing {name}")
            package.extractall(sdk)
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
