"""Check a standalone HTTPS consumer of the local Mooncakes archive."""

import argparse
from pathlib import Path
import re
import subprocess
import tempfile
import time

from check_package import add_archive_option, build_example, extract_candidate, run


def issue_certificate(workspace):
    cert, key = workspace / "cert.pem", workspace / "key.pem"
    run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-days", "1", "-subj", "/CN=localhost", "-addext",
            "subjectAltName=IP:127.0.0.1", "-addext", "extendedKeyUsage=serverAuth",
            "-out", cert, "-keyout", key,
        ],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    return cert, key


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
                    "--max-time", "5", "--http1.1", "--cacert", cert, "--write-out", "%{http_code}",
                    f"--tlsv{version}", "--tls-max", version,
                    f"https://127.0.0.1:{port}/",
                ],
                stdout=subprocess.PIPE,
            )
            out, err = server.communicate(timeout=6)
            if server.returncode != 0:
                raise RuntimeError(err)
            # JA4 describes the offer. Check the negotiated version on both connections.
            logs = out.splitlines()
            negotiated = {"tls_version=771": "1.2", "tls_version=772": "1.3"}.get(
                logs[0] if logs else None, "unknown"
            )
            if negotiated != version:
                raise SystemExit(f"Requested TLS {version}, negotiated TLS {negotiated} with observer {mode}.")
            return result.stdout[-3:].decode("ascii"), result.stdout[:-3], logs[1:]
        except subprocess.CalledProcessError as exc:
            if exc.returncode == 4:
                raise SystemExit(f"This curl build cannot run the TLS {version} check.") from exc
            raise
        finally:
            if server.poll() is None:
                server.kill()


def run_https(archive, versions):
    with tempfile.TemporaryDirectory(prefix="moontlsfp-https-") as path:
        workspace = Path(path)
        extract_candidate(workspace / "sdk", archive)
        executable = build_example(workspace, "https")
        cert, key = issue_certificate(workspace)
        for version in versions:
            off = connect(workspace, executable, cert, key, "off", version)
            status, body, logs = connect(workspace, executable, cert, key, "on", version)
            if off != ("200", b"fingerprint\n", []) or (status, body) != off[:2]:
                raise RuntimeError(f"TLS {version}: unexpected HTTPS response or baseline output")
            prefix = "ja4=t" + version.replace(".", "")
            if (len(logs) != 2 or not re.fullmatch(r"ja3=[0-9a-f]{32}", logs[0])
                    or not re.fullmatch(prefix + r"[di][0-9]{4}[A-Za-z0-9]{2}_[0-9a-f]{12}_[0-9a-f]{12}", logs[1])):
                raise RuntimeError(f"TLS {version}: expected one JA3 and one JA4")
            print(f"TLS {version}  HTTP {status}  body={body.decode().strip()}  observer=off,on")
            print(*logs, sep="\n")


def main():
    parser = argparse.ArgumentParser()
    add_archive_option(parser)
    parser.add_argument("--curl-tls12-only", action="store_true",
                        help="omit TLS 1.3 when curl's TLS backend does not support it")
    args = parser.parse_args()
    run_https(args.archive, ("1.2",) if args.curl_tls12_only else ("1.2", "1.3"))


if __name__ == "__main__":
    main()
