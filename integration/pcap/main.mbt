///|
/// Classic PCAP, one complete client direction to TCP port 443, no sequence wrap.
fn observe(bytes : BytesView) -> @fp.Fingerprints? {
  guard @capture.parse_pcap(bytes, @core.Limits::default()) is Ok(cap) else {
    return None
  }
  guard @flow.TcpReassembler::new(262144) is Ok(reassembler) else {
    return None
  }
  let mut selected : (@net.IpAddress, @net.IpAddress, UInt32)? = None
  let fragments : Array[@net.IpPacket] = []
  let mut beginning : UInt32? = None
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
    let identity = (ip.source, ip.destination, tcp.source_port)
    match selected {
      Some(first) => if first != identity { return None }
      None => selected = Some(identity)
    }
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
  // Only the first fragment carries ports. Resolve out-of-order fragments
  // within the selected TCP direction and reject any unaccounted-for tails.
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
  // MoonCap coalesces adjacent bytes. Every later range follows a gap.
  guard reassembler.ranges() is [first, ..] && first.sequence == start else {
    return None
  }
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
  if raw {
    println(value.ja3_raw)
  }
  println(value.ja3)
  if raw {
    println(value.ja4_raw)
  }
  println(value.ja4)
}
