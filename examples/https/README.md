# 3 · Verify HTTPS with an external client

[All examples](../README.md) · [4 · Read a PCAP offline →](../pcap/README.md)

Use this example to check whether observing a ClientHello changes what a
real HTTPS client receives. The launcher compares two requests to a stock
moontls server, first with observation off and then with it on.

## Run and test

From the repository root, use MoonBit, a C compiler, Python 3.9+, curl and
OpenSSL with `req -addext` support. Put OpenSSL 3 on `PATH` if needed.
The default command tests TLS 1.2 and checks both responses automatically.

```sh
python3 tools/demo.py https
```

For curl builds that support TLS 1.3, run both versions or select just 1.3.

```sh
python3 tools/demo.py https --tls both
python3 tools/demo.py https --tls 1.3
```

Each command builds the example against a fresh local package. Add
`--archive /path/to/pangbit-moontlsfp-0.1.0.zip` to reuse a candidate.

## Expected output

For each TLS version, look for a summary like this followed by one `ja3=`
and one `ja4=` line. Their values depend on curl's TLS implementation.

```text
TLS 1.2  HTTP 200  body=fingerprint  observer=off,on
```

The check requires both requests to return HTTP 200 with the exact body
`fingerprint` followed by a newline. It checks the negotiated version
separately because JA4 describes the client's offer.

## Walk through the code

1. [demo.py](../../tools/demo.py) calls [check_https.py](../../tools/check_https.py)
   to build the server and generate a temporary certificate for `127.0.0.1`.
   The launcher passes the certificate, key, port file and mode to
   [main.mbt](main.mbt). Running the bare executable requires these arguments.
2. The server listens on a free loopback port, writes it to the port file
   and accepts one client. curl uses `--cacert` to verify the certificate
   without installing it into a system trust store.
3. In `off` mode the server drives TLS normally. In `on` mode it reads at
   most 17 bytes at a time. While the result is `NeedMore`, the observer
   gets every new chunk once, starting with the first record header.
4. Both modes pass every read unchanged to `conn.receive`, even the chunk
   producing `Found` or `Rejected`. The server writes queued TLS records
   and looks for the end of the headers in **decrypted** HTTP data.
5. The server sends the fixed response and closes TLS. The launcher compares
   the two responses and checks that only the watched run printed fingerprints.

## Caveats

The sample handles one HTTP/1.1 request per process, limits headers to
16 KiB and times out after 15 seconds. It is designed for local checks.
If curl lacks TLS 1.3 support, keep the default TLS 1.2 command.

## Compare external clients

Install Go for the optional [client comparison](../../tools/check_clients.py).
Choose the second command if curl supports TLS 1.2 only. Both commands
exercise Go with TLS 1.2 and 1.3.

```sh
python3 tools/check_clients.py
python3 tools/check_clients.py --curl-tls12-only
```

The script uses `record` mode to compare both raw inputs and both fingerprints
with the [MoonCap reader](../pcap/README.md) built against the same ZIP.
It accepts `--archive` and optionally `--tshark /path/to/tshark` to compare
all four fields with TShark 4.6.9.

Pass `--chrome /path/to/chrome` to add Chrome's headless TLS 1.3 client with
a disposable profile and trust scoped to the generated test certificate's
public key. All HTTPS requests go to IPv4 loopback. For offline replay the
script wraps only the first ClientHello records in a synthetic PCAP using
documentation addresses. Files are temporary unless you request a new
output directory with `--output DIR`.
