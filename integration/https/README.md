# Loopback HTTPS integration

Run from the module root with MoonBit, Python 3.9+, a C compiler, OpenSSL
and curl. Each invocation creates a local test certificate and builds the
[standalone server](main.mbt) against the local library. The default
uses TLS 1.2. With a TLS 1.3 capable curl, add `--tls 1.3` or `--tls both`.

```sh
python3 tools/demo.py https
```

Append `--archive /path/to/pangbit-moontlsfp-0.1.0.zip` to run an exact
candidate. The server binds to an ephemeral port on IPv4 loopback. curl
checks the certificate using `--cacert`. Use OpenSSL 3 in PATH if your
system OpenSSL lacks `req -addext`. Nothing is installed into a trust store.

The launcher starts one server per request. The first request supplies a
baseline. On the second, the server reads at most 17 bytes at a time.
While the observer needs data, `observer.push(data[:])` sees each chunk.
Every chunk also goes to `conn.receive(data[:])`, including the chunk that
completed the ClientHello. The server flushes pending TLS output and reads
the decrypted HTTP request through stock moontls. A rejected observation
stops only the observer.

Both connections must negotiate the requested TLS version. The launcher
checks the server's negotiated version separately from the client offer in JA4.
Both requests must return HTTP 200 and the body `fingerprint` followed
by a newline. The launcher prints the response summary and the observed
`ja3` and `ja4` once per TLS version. This one-request sample has a timeout
and is intended for local use only.

## Compare real ClientHello messages

With Go, a TLS-capable curl, OpenSSL and MoonBit installed, run
`python3 tools/check_clients.py --tshark /path/to/tshark` from the checkout.
The same `--archive` option works here.
TShark 4.6.9 is optional. The program always compares the online observer
and the separate MoonCap reader, both built from the checkout against the
same library ZIP. The Go and curl clients use an isolated test certificate
and test TLS 1.2 and 1.3.
If curl's TLS backend does not support TLS 1.3, pass `--curl-tls12-only`.
That flag leaves both Go checks enabled.

Pass `--chrome /path/to/chrome` to add Chrome's headless TLS 1.3 client with
a disposable profile and trust scoped to the generated test certificate's
public key. All HTTPS requests go to IPv4 loopback. The only TCP bytes used
for comparison are each connection's first ClientHello, wrapped in a
generated PCAP with documentation addresses for offline replay. This is
not an interface packet capture. Files are temporary unless you explicitly
request a new output directory with `--output`.
