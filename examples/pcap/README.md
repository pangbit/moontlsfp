# 4 · Read a PCAP with MoonCap

[All examples](../README.md) · [5 · Guard ASGI requests →](../asgi/README.md)

Use this pattern when your input is a capture file and the TCP segments
may be out of order or duplicated. MoonCap handles packet decoding and
reassembly. Only consecutive client bytes reach the fingerprint observer.

## Run and test

From the repository root, use MoonBit, a C compiler and Python 3.9+.
The launcher builds the [reader](main.mbt) against the local library ZIP
and creates a temporary capture. The regression check tests 12 inputs.

```sh
python3 tools/demo.py pcap --raw
python3 tools/check_pcap.py
```

To keep the fixture, choose a new file and replay it through the launcher
or run the native program directly. The fixture command needs only Python.

```sh
sample_dir="$(mktemp -d)"
python3 tools/demo.py fixture "$sample_dir/hello.pcap"
python3 tools/demo.py pcap "$sample_dir/hello.pcap" --raw
moon -C examples/pcap run . -- --raw "$sample_dir/hello.pcap"
```

## Expected output

The launcher labels these four lines. The native program prints only the
values in the same order. Omit `--raw` to print just JA3 and JA4.

```text
ja3_raw=771,156,,,
ja3=6ee7f9475e7f8107f2bf5164f4e9e9c0
ja4_raw=t12i010000_009c_
ja4=t12i010000_dc2b145ead28_000000000000
```

## Walk through the code

1. [The fixture generator](../../tools/check_pcap.py) writes a SYN and a
   TLS 1.2 ClientHello with suite `0x009c`, a 32-byte zero random field and
   no extensions. The suffix arrives before the initial 17 bytes, which
   arrive twice. The addresses and checksums are for offline tests.
2. In [observe](main.mbt), decode the link, IP and TCP layers. Select one
   client direction to port 443. The client SYN consumes a sequence number,
   so the first payload byte must begin at the SYN sequence plus one.
3. Insert payloads into MoonCap by sequence number. Identical retransmissions
   collapse into one range. Conflicting bytes make the result ambiguous.
   Scan the entire capture so a late conflict still invalidates the result.
4. Resolve IP fragments separately. Only an initial fragment carries ports.
   Match later fragments by IP identification, even if they arrived first.
   Reject any fragment that may belong to the selected connection.
5. Pass only the first contiguous range starting at byte zero to
   `ClientHelloStream::new().push`. A later range follows a gap. If the
   first range cannot produce `Found`, the reader has no reliable fingerprint.

## Caveats

Use classic PCAP like the Ethernet/IPv4 fixture above. The reader does
not open a network interface, read PCAPNG directly or reassemble IP
datagrams. Unrelated traffic may be present. Multiple client flows to
port 443 are ambiguous. A SYN-ACK cannot establish the starting sequence,
and sequence numbers must not wrap.

MoonCap 0.1.0 reassembles at most 262144 bytes here. The input must remain
contiguous through the end of the TLS record that completes the ClientHello.
A gap in this prefix, conflicting retransmissions or truncation produce
exit status 1 with a diagnostic on stderr and no fingerprint.

## Compare with TShark

The [regression check](../../tools/check_pcap.py) accepts four clean or
unrelated-fragment cases and rejects eight ambiguous or incomplete inputs.
For seven additional comparisons of both fingerprints and their raw inputs,
use TShark 4.6.9. Add `--corpus DIR` to check the
[pinned external captures](../../docs/compatibility.md#independent-capture-corpus).

```sh
python3 tools/check_pcap.py --tshark /path/to/tshark
```

## Run against a specific ZIP

Both `demo.py pcap` and `check_pcap.py` accept
`--archive /path/to/pangbit-moontlsfp-0.1.0.zip`. To see how isolation
works, unpack a local candidate manually. Copy only the consumer sources
so its original workspace cannot resolve the library from the checkout.

```sh
moon package
archive="$PWD/_build/publish/pangbit-moontlsfp-0.1.0.zip"
work="$(mktemp -d)"
python3 -m zipfile -e "$archive" "$work/sdk"
python3 tools/demo.py fixture "$work/hello.pcap"
mkdir "$work/consumer"
(cd examples/pcap && cp moon.mod moon.pkg main.mbt "$work/consumer/")
moon -C "$work/consumer" work init . ../sdk
moon -C "$work/consumer" run . --target native -- --raw "$work/hello.pcap"
```
