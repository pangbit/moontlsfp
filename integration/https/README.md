# Loopback HTTPS integration

Run `python3 tools/check_https.py` from a checkout with OpenSSL, curl and
MoonBit on macOS or Linux. To reuse a candidate from the checkout or a
clean extraction of that ZIP, run the following from the module root.

```sh
python3 tools/check_https.py --archive /path/to/pangbit-moontlsfp-0.1.0.zip
```

The script builds this separate consumer and the library from the same ZIP.
It creates a short-lived test certificate in a temporary directory. curl
checks the certificate and connects only to IPv4 loopback. The default
checks both TLS 1.2 and 1.3. If curl lacks TLS 1.3 support, append
`--curl-tls12-only` for a TLS 1.2 check. Use OpenSSL 3 in PATH if your
system OpenSSL lacks the required certificate options.

The server gives both the stream observer and stock moontls the same input.
Observation does not control the connection. The sample handles exactly one
request and has a timeout; do not deploy it as an HTTP server.

## Compare real ClientHello messages

With Go, a TLS-capable curl, OpenSSL and MoonBit installed, run
`python3 tools/check_clients.py --tshark /path/to/tshark` from the checkout.
The same `--archive` option works here.
TShark 4.6.9 is optional; without it the program still compares the online
observer and the separate MoonCap consumer from the same local ZIP. The Go
and curl clients use an isolated test certificate and test TLS 1.2 and 1.3.
If curl's TLS backend does not support TLS 1.3, pass `--curl-tls12-only`.
That flag leaves both Go checks enabled.

Pass `--chrome /path/to/chrome` to add Chrome's headless TLS 1.3 client with
a disposable profile and trust scoped to the generated test certificate's
public key. All HTTPS requests go to IPv4 loopback. The only TCP bytes used
for comparison are each connection's first ClientHello, wrapped in a
generated PCAP with documentation addresses for offline replay. This is
not an interface packet capture. Files are temporary unless you explicitly
request a new output directory with `--output`.
