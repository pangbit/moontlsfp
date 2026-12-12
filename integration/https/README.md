# Loopback HTTPS integration

Run `python3 tools/check_https.py` from the repository root on a native
macOS or Linux machine with OpenSSL, curl and MoonBit. The script builds this
separate consumer against the local Mooncakes ZIP. It creates a short-lived
test certificate in a temporary directory and verifies the certificate
from curl, which connects only to IPv4 loopback.

The server gives both the stream observer and stock moontls the same input.
Observation does not control the connection. The sample handles exactly one
request and has a timeout; do not deploy it as an HTTP server.
