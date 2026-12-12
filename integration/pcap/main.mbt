///|
/// Classic PCAP, one complete client direction to TCP port 443, no sequence wrap.
fn observe(bytes : BytesView) -> @fp.Fingerprints? {
  guard @capture.parse_pcap(bytes, @core.Limits::default()) is Ok(cap) else {
    return None
  }
  guard @flow.TcpReassembler::new(262144) is Ok(reassembler) else {
    return None
  }
  let mut selected : @flow.FlowKey? = None
  let mut beginning : UInt32? = None
  for record in cap.records {
    guard @link.decode_link(record) is Ok(link) else { continue }
    guard @net.decode_network(link) is Ok(Ip(ip) as packet) else { continue }
    if ip.fragment_offset != 0 || ip.more_fragments {
      return None
    }
    guard @transport.decode_transport(packet) is Ok(Tcp(tcp) as transport) else {
      continue
    }
    if tcp.destination_port != 443 {
      continue
    }
    guard @flow.identify_flow(ip, transport) is Ok(identity) else {
      return None
    }
    match selected {
      Some(key) => if key != identity.key { return None }
      None => selected = Some(identity.key)
    }
    let syn = (tcp.flags & 2) != 0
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
  let stream = @fp.ClientHelloStream::new()
  let mut next = start
  for range in reassembler.ranges() {
    if range.sequence != next {
      return None
    }
    if stream.push(range.data[:]) is Found(value) {
      return Some(value)
    }
    next += range.data.length().reinterpret_as_uint()
  }
  None
}

///|
async fn main {
  let (path, raw) = match @env.args() {
    [_, file] => (file, false)
    [_, "--raw", file] => (file, true)
    _ => abort("usage: pcap [--raw] FILE")
  }
  let bytes = @fs.read_file(path).binary()
  guard observe(bytes[:]) is Some(value) else {
    abort("no complete, unambiguous ClientHello in this capture")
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
