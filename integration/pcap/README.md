# MoonCap integration

Run `python3 tools/check_pcap.py` from a checkout to build a local ZIP.
To use an existing ZIP, run the following from the checkout or a clean
extraction of the same ZIP.

```sh
python3 tools/check_pcap.py --archive /path/to/pangbit-moontlsfp-0.1.0.zip
```

This standalone native consumer uses MoonCap 0.1.0 to read a synthetic
classic PCAP and supply ordered TCP bytes to the packaged library. The
three checks print `valid passed`, `gap passed` and `conflict passed`.

The demonstration accepts one client-direction TCP flow to port 443, with
its SYN present and no wrapping sequence numbers or IP fragmentation.
It does not reconstruct arbitrary captures. The synthetic fixtures avoid
user traffic; a gap or a conflicting retransmission is not fingerprinted.

`--raw FILE` on the demo executable also prints the two canonical
inputs. Append `--tshark /path/to/tshark` to compare all four fields for
seven synthetic captures with TShark 4.6.9. The legacy 4.2.2 comparison
covers five captures and checks the [known empty-extension hash
difference](../../docs/compatibility.md#pinned-tshark-comparison).
