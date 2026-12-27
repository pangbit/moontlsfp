"""Test the Mooncakes ZIP with an independent consumer and the checkout's examples."""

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
    "moontlsfp_bench_test.mbt",
    "LICENSE", "README.md", "README.zh-CN.md", "CONTRIBUTING.md",
    "CHANGELOG.md",
    "docs/compatibility.md",
}
IGNORE_LOCAL = shutil.ignore_patterns("_build", ".mooncakes", "moon.work")


def run(args, **kwargs):
    return subprocess.run(args, check=True, timeout=600, **kwargs)


def add_archive_option(parser):
    parser.add_argument("--archive", type=Path, help="use the ZIP for this source revision without repackaging")


def extract_candidate(sdk, archive):
    if archive is None:
        version = re.search(r'^version = "([^"]+)"$', (ROOT / "moon.mod").read_text(), re.M).group(1)
        run(["moon", "package"], cwd=ROOT)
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
            expected = (ROOT / name).read_bytes()
            with package.open(name) as member:
                data = member.read(len(expected) + 1)
            if data != expected:
                raise SystemExit(f"archive differs from local source: {name}")
            target = sdk / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
    print(f"Verified {len(names)} files in {archive}.", flush=True)


def prepare_example(root, name):
    # Replace the checkout's ../.. workspace link with the extracted candidate.
    consumer = root / name
    shutil.copytree(ROOT / "examples" / name, consumer, ignore=IGNORE_LOCAL)
    run(["moon", "work", "init", ".", "../sdk"], cwd=consumer)
    return consumer


def build_example(root, name):
    consumer = prepare_example(root, name)
    run(["moon", "build", "--target", "native", "--deny-warn"], cwd=consumer)
    app = next(consumer.glob(f"**/native/debug/build/**/moontlsfp-{name}.exe"), None)
    if app is None:
        raise RuntimeError(f"{name} executable not found")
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
        run(["moon", "work", "init", ".", "../sdk"], cwd=consumer)
        for target in ("native", "wasm-gc", "js"):
            print(f"Testing standalone consumer on {target}.", flush=True)
            run(["moon", "test", ".", "--target", target, "--deny-warn"], cwd=consumer)

        for name in ("basic", "stream", "asgi"):
            print(f"Checking examples/{name} against the extracted ZIP.", flush=True)
            example = prepare_example(workspace, name)
            if name in ("stream", "asgi"):
                run(["moon", "test", "--target", "native", "--deny-warn"], cwd=example)
            run(["moon", "run", "."], cwd=example)


if __name__ == "__main__":
    main()
