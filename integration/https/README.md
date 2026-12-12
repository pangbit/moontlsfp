# Loopback HTTPS integration

Run `python3 tools/check_https.py` from the repository root on a native
macOS or Linux machine with OpenSSL, curl and MoonBit. The script builds this
separate consumer against the local Mooncakes ZIP. It creates a short-lived
test certificate in a temporary directory and verifies the certificate
from curl, which connects only to IPv4 loopback.

The server gives both the stream observer and stock moontls the same input.
Observation does not control the connection. The sample handles exactly one
request and has a timeout; do not deploy it as an HTTP server.

## Compare real ClientHello messages

With Go, a TLS-capable curl, OpenSSL and MoonBit installed, run
`python3 tools/check_clients.py --tshark /path/to/tshark` from the checkout.
TShark 4.6.9 is optional; without it the program still compares the online
observer and the separate MoonCap consumer from the same local ZIP. The Go
and curl clients use an isolated test certificate and test TLS 1.2 and 1.3.
If curl's TLS backend does not support TLS 1.3, pass `--curl-tls12-only`.
On macOS use OpenSSL 3 in PATH if the system OpenSSL command does not support
the certificate options.

Pass `--chrome /path/to/chrome` to add Chrome's headless TLS 1.3 client with
a disposable profile and trust scoped to the generated test certificate's
public key. All HTTPS requests go to IPv4 loopback. The only TCP bytes used
for comparison are each connection's first ClientHello, wrapped in a
generated PCAP with documentation addresses for offline replay. This is
not an interface packet capture. Files are temporary unless you explicitly
request a new output directory with `--output`.
