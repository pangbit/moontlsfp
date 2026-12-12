"""Build a standalone consumer from the locally generated Mooncakes ZIP."""

import argparse
from pathlib import Path
import re
import shutil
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
    "tools/demo.py",
    "tools/check_package.py", "tools/check_https.py", "tools/check_pcap.py", "tools/check_clients.py",
} | {
    f"integration/{example}/{name}"
    for example in ("https", "pcap")
    for name in ("README.md", "moon.mod", "moon.pkg", "main.mbt")
}


def run(args, **kwargs):
    return subprocess.run(args, check=True, timeout=600, **kwargs)


def add_archive_option(parser):
    parser.add_argument("--archive", type=Path, help="use the ZIP for this source revision without repackaging")


def extract_candidate(sdk, archive):
    if archive is None:
        source = ROOT
        if not (ROOT / ".moonignore").is_file():
            # Unpacked ZIPs omit .moonignore. Keep the user's generated PCAP
            # and any other local files out of the temporary rebuild.
            source = sdk.parent / "source"
            for name in RELEASE_FILES:
                (source / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / name, source / name)
        version = re.search(r'^version = "([^"]+)"$', (ROOT / "moon.mod").read_text(), re.M).group(1)
        run(["moon", "package"], cwd=source)
        archive = source / "_build" / "publish" / f"pangbit-moontlsfp-{version}.zip"
    with zipfile.ZipFile(archive) as package:
        names = package.namelist()
        if len(set(names)) != len(names):
            raise SystemExit("duplicate archive paths")
        missing = RELEASE_FILES - set(names)
        extra = set(names) - RELEASE_FILES
        if missing or extra:
            raise SystemExit(f"archive missing {sorted(missing)}, unexpected {sorted(extra)}")
        for name in names:
            expected = (ROOT / name).read_bytes()
            with package.open(name) as member:
                data = member.read(len(expected) + 1)
            if data != expected:
                raise SystemExit(f"archive differs from local source: {name}")
            target = sdk / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
    print(f"Verified {len(names)} files in {archive}.", flush=True)


def build_example(root, name):
    # Separate workspaces keep the two examples' dependencies independent.
    parent = root / (name + "-work")
    parent.mkdir()
    consumer = parent / "consumer"
    shutil.copytree(root / "sdk" / "integration" / name, consumer)
    run(["moon", "work", "init", "consumer", "../sdk"], cwd=parent)
    run(["moon", "build", "--target", "native", "--deny-warn"], cwd=consumer)
    app = next(parent.glob(f"**/native/debug/build/**/moontlsfp-{name}.exe"), None)
    if app is None:
        raise RuntimeError(f"packaged {name} executable not found")
    return app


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
        # The library's black-box suite imports only public APIs. Reuse it
        # outside the SDK to exercise the same expectations as a downstream user.
        (consumer / "moon.pkg").write_text(
            f'import {{ "{MODULE}", "moonbitstack/moontls/msg", '
            '"moonbitstack/moontls/ext" } for "test"\n',
            encoding="utf-8",
        )
        shutil.copyfile(sdk / "moontlsfp_test.mbt", consumer / "public_test.mbt")
        run(["moon", "work", "init", "consumer", "sdk"], cwd=workspace)
        run(["moon", "test", ".", "--target", "native", "--deny-warn"], cwd=consumer)


if __name__ == "__main__":
    main()
