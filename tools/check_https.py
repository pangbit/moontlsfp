"""Check a standalone HTTPS consumer of the local Mooncakes archive."""

import argparse
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time

from check_package import add_archive_option, extract_candidate


def run(args, **kwargs):
    return subprocess.run(args, check=True, timeout=600, **kwargs)


def connect(workspace, executable, cert, key, mode, version):
    port_file = workspace / f"port-{mode}-{version}"
    with subprocess.Popen(
        [executable, cert, key, port_file, mode],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    ) as server:
        try:
            deadline = time.monotonic() + 8
            while not port_file.exists() or not port_file.read_text().strip():
                if server.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError("loopback server did not start")
                time.sleep(0.03)
            port = int(port_file.read_text())
            result = run(
                [
                    "curl", "-q", "--silent", "--show-error", "--fail", "--noproxy", "*",
                    "--max-time", "5", "--http1.1", "--cacert", cert,
                    f"--tlsv{version}", "--tls-max", version,
                    f"https://127.0.0.1:{port}/",
                ],
                capture_output=True,
            )
            out, err = server.communicate(timeout=6)
            if server.returncode != 0:
                raise RuntimeError(err)
            return result.stdout, out.splitlines()
        finally:
            if server.poll() is None:
                server.kill()


def main():
    parser = argparse.ArgumentParser()
    add_archive_option(parser)
    parser.add_argument("--curl-tls12-only", action="store_true",
                        help="omit TLS 1.3 when curl's TLS backend does not support it")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="moontlsfp-https-") as path:
        workspace = Path(path)
        consumer = workspace / "consumer"
        sdk = workspace / "sdk"
        extract_candidate(sdk, args.archive)
        shutil.copytree(sdk / "integration" / "https", consumer)
        run(["moon", "work", "init", "consumer", "sdk"], cwd=workspace)
        run(["moon", "build", "--target", "native", "--deny-warn"], cwd=consumer)
        executable = next(workspace.glob("**/native/debug/build/**/moontlsfp-https.exe"), None)
        if executable is None:
            raise RuntimeError("native consumer executable missing")
        cert = workspace / "cert.pem"
        key = workspace / "key.pem"
        run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-days", "1", "-subj", "/CN=localhost", "-addext",
                "subjectAltName=IP:127.0.0.1", "-out", cert, "-keyout", key,
            ],
            capture_output=True,
        )
        versions = ("1.2",) if args.curl_tls12_only else ("1.2", "1.3")
        for version in versions:
            body_off, logs_off = connect(workspace, executable, cert, key, "off", version)
            body_on, logs_on = connect(workspace, executable, cert, key, "on", version)
            assert body_off == body_on == b"fingerprint\n"
            assert logs_off == []
            assert len(logs_on) == 2
            assert re.fullmatch(r"ja3=[0-9a-f]{32}", logs_on[0])
            assert re.fullmatch(r"ja4=t" + version.replace(".", "") + r"[A-Za-z0-9]{7}_[0-9a-f]{12}_[0-9a-f]{12}", logs_on[1])
            print(f"TLS {version}: response unchanged, JA3 and JA4 emitted once.")


if __name__ == "__main__":
    main()
