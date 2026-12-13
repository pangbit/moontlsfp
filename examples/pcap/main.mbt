///|
/// Classic PCAP, one complete client direction to TCP port 443, no sequence wrap.
fn observe(bytes : BytesView) -> @fp.Fingerprints? {
  // 1. Decode the file offline. Limit the TCP data kept for reassembly
  // separately from the capture parser's own limits.
  guard @capture.parse_pcap(bytes, @core.Limits::default()) is Ok(cap) else {
    return None
  }
  guard @flow.TcpReassembler::new(262144) is Ok(reassembler) else {
    return None
  }
  let mut selected : (@net.IpAddress, @net.IpAddress, UInt32)? = None
  let fragments : Array[@net.IpPacket] = []
  let mut beginning : UInt32? = None
  // 2. Walk the link, IP and TCP layers. Save fragmented TCP packets for
  // a second pass because a tail can arrive before its ports are known.
  for record in cap.records {
    guard @link.decode_link(record) is Ok(link) else { continue }
    guard @net.decode_network(link) is Ok(Ip(ip) as packet) else { continue }
    if ip.protocol != 6U {
      continue
    }
    if ip.fragment_offset != 0 || ip.more_fragments {
      fragments.push(ip)
      continue
    }
    guard @transport.decode_transport(packet) is Ok(Tcp(tcp)) else { continue }
    if tcp.destination_port != 443 {
      continue
    }
    // Port 443 is fixed. The remaining three fields select one direction.
    // Mixing clients or folding the reverse path into it would invent bytes.
    let identity = (ip.source, ip.destination, tcp.source_port)
    match selected {
      Some(first) => if first != identity { return None }
      None => selected = Some(identity)
    }
    // 3. Only a client SYN establishes byte zero. It consumes one sequence
    // number, so SYN payload starts at seq + 1. Exclude SYN-ACK and wrap.
    let syn = (tcp.flags & 2) != 0
    if syn && ((tcp.flags & 0x10) != 0 || tcp.sequence == 0xffffffffU) {
      return None
    }
    let seq = tcp.sequence + (if syn { 1 } else { 0 })
    if syn {
      if beginning is Some(previous) && previous != seq {
        return None
      }
      beginning = Some(seq)
    }
    // 4. Insert by sequence number, independent of capture order. Identical
    // retransmissions are harmless. Differing bytes at one offset make the
    // result ambiguous, even if an earlier packet looked complete.
    if !tcp.payload.is_empty() {
      guard reassembler.push(seq, tcp.payload) is Ok(update) else {
        return None
      }
      if update.conflicting_bytes != 0 {
        return None
      }
    }
  }
  guard beginning is Some(start) else { return None }
  guard selected is Some((src, dst, port)) else { return None }
  // 5. Only the first IP fragment carries ports. For this address pair,
  // remember IDs proven to belong to other ports. Reject target fragments
  // and any tails we cannot account for without IP reassembly.
  let other : Map[UInt32, Unit] = Map([])
  for ip in fragments {
    if ip.source != src || ip.destination != dst || ip.fragment_offset != 0 {
      continue
    }
    guard ip.payload is [a, b, c, d, ..] else { return None }
    if ((a.to_uint() << 8) | b.to_uint()) == port &&
      ((c.to_uint() << 8) | d.to_uint()) == 443U {
      return None
    }
    other[ip.identification] = ()
  }
  for ip in fragments {
    if ip.source == src &&
      ip.destination == dst &&
      !other.contains(ip.identification) {
      return None
    }
  }
  // 6. MoonCap merges adjacent ranges. Only the first can start at byte
  // zero. Appending a later range would silently skip a gap in the stream.
  guard reassembler.ranges() is [first, ..] && first.sequence == start else {
    return None
  }
  // There are no more contiguous bytes to supply if push returns NeedMore.
  match @fp.ClientHelloStream::new().push(first.data[:]) {
    Found(value) => Some(value)
    _ => None
  }
}

///|
async fn main {
  let (path, raw) = match @env.args() {
    [_, file] => (file, false)
    [_, "--raw", file] => (file, true)
    _ => fail("usage: pcap [--raw] FILE")
  }
  let bytes = @fs.read_file(path).binary()
  guard observe(bytes[:]) is Some(value) else {
    fail("no complete, unambiguous ClientHello in this capture")
  }
  // The launchers compare these lines by position. In raw mode each
  // canonical input immediately precedes its fingerprint.
  if raw {
    println(value.ja3_raw)
  }
  println(value.ja3)
  if raw {
    println(value.ja4_raw)
  }
  println(value.ja4)
}
