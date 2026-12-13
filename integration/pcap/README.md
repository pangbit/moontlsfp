# Read a PCAP with MoonCap

From the module root, run the [MoonBit reader](main.mbt) with a temporary
fixture, or generate a named file for repeated use.

```sh
python3 tools/demo.py pcap
sample_dir="$(mktemp -d)"
python3 tools/demo.py fixture "$sample_dir/hello.pcap"
python3 tools/demo.py pcap "$sample_dir/hello.pcap" --raw
```

The `fixture` command needs only Python 3.9+. It creates a new file with
documentation addresses, a SYN and a fixed TLS 1.2 ClientHello split
across out-of-order TCP segments. The first segment is repeated. The
fixture uses suite `0x009c`, a 32-byte zero random field and no extensions.
It contains no user traffic. Checksums are placeholders for offline parsing.

The reader prints JA3 and JA4. `--raw` adds the canonical inputs. Omit it
when only the hashes are needed. Add `--archive /path/to/pangbit-moontlsfp-0.1.0.zip`
to build the checkout's reader against that exact library ZIP.

## Input contract

Use a classic PCAP like the Ethernet/IPv4 fixture above. The example reads
one client-to-server TCP flow to port 443, starting with its SYN. A SYN-ACK
cannot establish the starting sequence. Sequence numbers must not wrap.
Unrelated traffic may be present. The reader skips non-TCP fragments
and fragments with a different address pair or direction. For the same
TCP address pair, the initial fragment must identify different ports.
Later fragments can arrive first and are matched by IP identification.
The reader rejects target fragments, ambiguous tails and multiple
unfragmented client flows to port 443. It does not reassemble IP datagrams
or read PCAPNG directly.
MoonCap 0.1.0 reassembles at most 262144 bytes. Only consecutive bytes from
the start of that flow reach `ClientHelloStream`. A gap before the complete
first ClientHello, conflicting retransmissions or a truncated handshake
produce exit status 1 with a diagnostic on stderr and no fingerprint.
No network interface is opened.

## Run the MoonBit program directly

From a checkout, create an isolated workspace with the local candidate
and a separate copy of the consumer. The final command passes the PCAP
path directly to the executable.

```sh
moon package
archive="$PWD/_build/publish/pangbit-moontlsfp-0.1.0.zip"
work="$(mktemp -d)"
python3 -m zipfile -e "$archive" "$work/sdk"
python3 tools/demo.py fixture "$work/hello.pcap"
mkdir "$work/consumer"
(cd integration/pcap && cp moon.mod moon.pkg main.mbt "$work/consumer/")
cd "$work"
moon work init consumer sdk
cd consumer
moon run . --target native -- --raw "$work/hello.pcap"
```

The native program writes four unlabelled lines in raw JA3, JA3, raw JA4,
JA4 order. The Python launcher labels those lines for display.

## Regression checks

Run `python3 tools/check_pcap.py` from the checkout to test valid input,
mixed directions, sequence wrap at the SYN, a SYN-ACK without a client SYN,
gaps, conflicting retransmissions, truncation and mixed IP fragments.
Append `--tshark /path/to/tshark` for the separate
seven-case TShark 4.6.9 comparison. Add `--corpus DIR` to also check
[the pinned external captures](../../docs/compatibility.md#independent-capture-corpus).
