# MoonCap integration

Run `python3 tools/check_pcap.py` from the repository root. This
standalone native consumer uses MoonCap 0.1.0 to read a synthetic classic
PCAP and supply ordered TCP bytes to the local moontlsfp package.

The demonstration accepts one client-direction TCP flow to port 443, with
its SYN present and no wrapping sequence numbers or IP fragmentation.
It does not reconstruct arbitrary captures. The synthetic fixtures avoid
user traffic; a gap or a conflicting retransmission is not fingerprinted.
