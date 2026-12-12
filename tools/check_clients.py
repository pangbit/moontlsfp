"""Compare real clients against the standalone, packaged integration examples."""

import argparse
import base64
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
import zipfile

from check_pcap import ROOT, run, write_capture


GO_SOURCE = r"""
package main
import ("crypto/tls"; "crypto/x509"; "fmt"; "io"; "net/http"; "os"; "time")
func main() {
    cert, e := os.ReadFile(os.Args[1]); if e != nil { panic(e) }
    roots := x509.NewCertPool()
    if !roots.AppendCertsFromPEM(cert) { panic("invalid test certificate") }
    v := uint16(tls.VersionTLS13)
    if os.Args[3] == "1.2" { v = tls.VersionTLS12 }
    transport := &http.Transport{TLSClientConfig: &tls.Config{
        RootCAs: roots, MinVersion: v, MaxVersion: v,
        NextProtos: []string{"http/1.1"},
    }}
    defer transport.CloseIdleConnections()
    client := &http.Client{Transport: transport, Timeout: 8 * time.Second}
    response, e := client.Get(os.Args[2]); if e != nil { panic(e) }
    defer response.Body.Close()
    body, e := io.ReadAll(response.Body)
    if e != nil || response.StatusCode != 200 || response.TLS.Version != v ||
        response.TLS.NegotiatedProtocol != "http/1.1" { panic("unexpected HTTPS result") }
    fmt.Print(string(body))
}
"""


def build(root, name):
    # Separate workspaces keep the two examples' dependencies independent.
    parent = root / (name + "-work")
    parent.mkdir()
    workspace = parent / "consumer"
    shutil.copytree(ROOT / "integration" / name, workspace)
    run(["moon", "work", "init", "consumer", "../sdk"], cwd=parent)
    run(["moon", "build", "--target", "native", "--deny-warn"], cwd=workspace)
    app = next(parent.glob(f"**/native/debug/build/**/moontlsfp-{name}.exe"), None)
    if app is None:
        raise RuntimeError(f"packaged {name} executable not found")
    return app


def first_hello_records(data):
    """Keep only complete TLS records carrying the first handshake message."""
    payload = bytearray()
    offset = 0
    while offset + 5 <= len(data):
        end = offset + 5 + int.from_bytes(data[offset + 3:offset + 5], "big")
        if end > len(data) or data[offset] != 22 or end == offset + 5:
            break
        payload.extend(data[offset + 5:end])
        if len(payload) >= 4:
            length = int.from_bytes(payload[1:4], "big")
            if payload[0] != 1 or len(payload) > length + 4:
                break
            if len(payload) == length + 4:
                return data[:end]
        offset = end
    raise RuntimeError("expected only complete first-ClientHello records")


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
    return lines[0].split("\t")


def one(workspace, server, pcap, cert, key, name, version, client_command, tshark):
    stem = f"{name}-tls{version.replace('.', '')}"
    hello = workspace / (stem + ".tls")
    port_file = workspace / (stem + ".port")
    with subprocess.Popen([server, cert, key, port_file, "record", hello],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
        try:
            deadline = time.monotonic() + 10
            while not port_file.exists() or not port_file.read_text().strip():
                if proc.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("loopback TLS server did not start")
                time.sleep(0.03)
            url = f"https://127.0.0.1:{int(port_file.read_text())}/"
            try:
                response = run(client_command(url), capture_output=True, text=True)
            except subprocess.CalledProcessError as exc:
                raise RuntimeError(f"{stem}: HTTPS client failed: {exc.stderr.strip()}") from exc
            if name == "chrome" and not re.search(r">fingerprint\s*</pre>", response.stdout):
                codes = sorted(set(re.findall(r"\bERR_[A-Z_]+\b", response.stdout)))
                raise RuntimeError(f"{stem}: Chrome did not render the HTTPS response ({codes})")
            logs, err = proc.communicate(timeout=6)
            if proc.returncode != 0:
                raise RuntimeError(err)
        finally:
            if proc.poll() is None:
                proc.kill()
    if name != "chrome" and response.stdout != "fingerprint\n":
        raise RuntimeError(f"{name}: unexpected HTTPS body")
    fields = dict(line.split("=", 1) for line in logs.splitlines())
    if fields["alpn"] != "http/1.1" or fields["tls_version"] != {"1.2": "771", "1.3": "772"}[version]:
        raise RuntimeError(f"{stem}: unexpected negotiated TLS/ALPN")
    online = [fields[k] for k in ("ja3_raw", "ja3", "ja4_raw", "ja4")]
    path = workspace / (stem + ".pcap")
    write_capture(path, "valid", first_hello_records(hello.read_bytes()))
    offline = run([pcap, "--raw", path], capture_output=True, text=True).stdout.splitlines()
    if online != offline:
        raise RuntimeError(f"{stem}: live observer and offline MoonCap differ")
    if tshark and online != tshark_values(tshark, path):
        raise RuntimeError(f"{stem}: TShark raw fields or hashes differ")
    print(f"{stem}: HTTPS and ALPN verified; 4 fields match online and MoonCap"
          + (" and TShark." if tshark else "."))
    return path, online


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--curl-tls12-only", action="store_true",
                        help="omit curl TLS 1.3 when its TLS backend does not support it")
    parser.add_argument("--chrome", type=Path, help="optional local Chrome executable")
    parser.add_argument("--tshark", type=Path, help="optional TShark 4.6.9 executable")
    parser.add_argument("--output", type=Path, help="optional new directory for test-only reconstructed PCAPs")
    args = parser.parse_args()
    if args.tshark:
        v = run([args.tshark, "--version"], capture_output=True, text=True).stdout.splitlines()[0]
        if not re.search(r"\b4\.6\.9\b", v):
            raise SystemExit(f"expected TShark 4.6.9, got {v}")
        print(v)
    version = re.search(r'^version = "([^"]+)"$', (ROOT / "moon.mod").read_text(), re.M).group(1)
    run(["moon", "package", "--frozen"], cwd=ROOT)
    archive = ROOT / "_build" / "publish" / f"pangbit-moontlsfp-{version}.zip"
    with tempfile.TemporaryDirectory(prefix="moontlsfp-clients-") as tmp:
        ws = Path(tmp)
        with zipfile.ZipFile(archive) as package:
            package.extractall(ws / "sdk")
        server, pcap = (build(ws, name) for name in ("https", "pcap"))
        cert, key = ws / "cert.pem", ws / "key.pem"
        run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-days", "1", "-subj", "/CN=localhost", "-addext",
             "subjectAltName=IP:127.0.0.1", "-out", cert, "-keyout", key], capture_output=True)
        go_main, go_client = ws / "main.go", ws / "go-client"
        go_main.write_text(GO_SOURCE)
        run(["go", "build", "-o", go_client, go_main])
        if args.output:
            args.output.mkdir(mode=0o700)
        cases = []
        for proto in ("1.2", "1.3"):
            if proto != "1.3" or not args.curl_tls12_only:
                cases.append(("curl", proto, lambda url, v=proto: [
                    "curl", "--silent", "--show-error", "--fail", "--noproxy", "*",
                    "--max-time", "8", "--http1.1", "--cacert", cert,
                    f"--tlsv{v}", "--tls-max", v, url,
                ]))
            cases.append(("go", proto, lambda url, v=proto: [go_client, cert, url, v]))
        if args.chrome:
            cert_pub = run(["openssl", "x509", "-in", cert, "-pubkey", "-noout"], capture_output=True).stdout
            der = run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=cert_pub, capture_output=True).stdout
            pin = base64.b64encode(hashlib.sha256(der).digest()).decode()
            cases.append(("chrome", "1.3", lambda url: [
                args.chrome, "--headless", "--disable-background-networking",
                "--disable-component-update", "--disable-sync", "--no-first-run",
                "--no-default-browser-check", "--no-proxy-server", "--disable-quic",
                "--host-resolver-rules=EXCLUDE 127.0.0.1, EXCLUDE localhost, MAP * ~NOTFOUND",
                f"--user-data-dir={ws / 'chrome-profile'}",
                f"--ignore-certificate-errors-spki-list={pin}", "--dump-dom", url,
            ]))
        for name, proto, client in cases:
            path, expected = one(ws, server, pcap, cert, key, name, proto, client, args.tshark)
            if args.output:
                shutil.copyfile(path, args.output / path.name)
                (args.output / path.with_suffix(".txt").name).write_text("\n".join(expected) + "\n")


if __name__ == "__main__":
    main()
