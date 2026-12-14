///|
const MAX_CLIENT_HELLO_BODY_SIZE : Int32 = 256 * 1024

///|
/// Outcome of inspecting the beginning of a client-to-server TLS-over-TCP stream.
#derive(Eq, Debug)
pub(all) enum Observation {
  /// Feed more bytes or call `finish()` at EOF.
  NeedMore
  /// The first ClientHello and its final TLS record are complete.
  Found(Fingerprints)
  /// Observation stopped without a fingerprint.
  Rejected(StreamFailure)
}

///|
/// Reasons a stream did not yield a fingerprint.
#derive(Eq, Debug)
pub(all) enum StreamFailure {
  /// The first record is not a handshake or the first message is not a ClientHello.
  NotClientHello
  /// A record header is invalid or another record type interrupted the ClientHello.
  MalformedRecord
  /// The complete ClientHello body failed decoding or fingerprint validation.
  MalformedHello
  /// The declared ClientHello body exceeds 256 KiB, excluding the handshake header.
  LimitExceeded
  /// Input ended before the first ClientHello and its final record were complete.
  Truncated
}

///|
/// Incremental observer for the first visible ClientHello only.
/// Feed ordered, deduplicated TCP payload from a single connection and direction.
/// The declared body may contain at most 256 KiB (262,144 bytes). The four-byte
/// handshake header and TLS record headers do not count toward this limit.
pub struct ClientHelloStream {
  priv header : Array[Byte]
  priv mut hello : Buffer
  priv mut record_remaining : Int32
  priv mut hello_size : Int32
  priv mut state : Observation
}

///|
/// Start at the first TLS record header of a new connection.
///
/// ```mbt check
/// test {
///   let stream = @moontlsfp.ClientHelloStream::new()
///   assert_eq(stream.push(b"\x16\x03"[:]), NeedMore)
///   assert_eq(stream.push(b"\x01\x00\x01\x01"[:]), NeedMore)
///   assert_eq(stream.finish(), Rejected(Truncated))
/// }
/// ```
pub fn ClientHelloStream::new() -> ClientHelloStream {
  {
    header: [],
    hello: Buffer(),
    record_remaining: 0,
    hello_size: 0,
    state: NeedMore,
  }
}

///|
fn ClientHelloStream::set_terminal(
  self : ClientHelloStream,
  state : Observation,
) -> Observation {
  self.state = state
  self.header.clear()
  self.hello = Buffer()
  state
}

///|
/// Mark end of input. An unfinished handshake is reported as truncated.
pub fn ClientHelloStream::finish(self : ClientHelloStream) -> Observation {
  match self.state {
    NeedMore => self.set_terminal(Rejected(Truncated))
    other => other
  }
}

///|
/// Observe bytes without consuming them on behalf of the TLS implementation.
/// Both a partial TCP read and a handshake spanning TLS records are supported.
/// A terminal result is sticky, including across later handshake messages.
pub fn ClientHelloStream::push(
  self : ClientHelloStream,
  input : BytesView,
) -> Observation {
  guard self.state is NeedMore else { return self.state }
  let mut pos = 0
  while pos < input.length() {
    if self.record_remaining == 0 {
      self.header.push(input[pos])
      pos += 1
      if self.header.length() == 5 {
        let ty = self.header[0].to_int()
        let version = self.header[1].to_int() * 256 + self.header[2].to_int()
        let len = self.header[3].to_int() * 256 + self.header[4].to_int()
        self.header.clear()
        if ty != 22 {
          let reason = if self.hello.is_empty() {
            NotClientHello
          } else {
            MalformedRecord
          }
          return self.set_terminal(Rejected(reason))
        }
        if version < 0x0300 || version > 0x0303 || len == 0 || len > 16384 {
          return self.set_terminal(Rejected(MalformedRecord))
        }
        self.record_remaining = len
      }
      continue
    }

    if self.hello_size == 0 {
      if self.hello.is_empty() && input[pos] != b'\x01' {
        return self.set_terminal(Rejected(NotClientHello))
      }
      self.hello.write_byte(input[pos])
      pos += 1
      self.record_remaining -= 1
      if self.hello.length() < 4 {
        continue
      }
      let header = self.hello.view()
      let len = (header[1].to_int() << 16) |
        (header[2].to_int() << 8) |
        header[3].to_int()
      if len > MAX_CLIENT_HELLO_BODY_SIZE {
        return self.set_terminal(Rejected(LimitExceeded))
      }
      self.hello_size = len + 4
    }
    // Consume the whole record, retaining only the first handshake message.
    let available = self.record_remaining.min(input.length() - pos)
    let take = available.min(self.hello_size - self.hello.length())
    self.hello.write_bytesview(input[pos:pos + take])
    pos += available
    self.record_remaining -= available
    if self.hello.length() == self.hello_size && self.record_remaining == 0 {
      let body = Bytes::from_array(self.hello.view()[4:])
      let result = try scan_client_hello_body(body[:]) catch {
        _ => Rejected(MalformedHello)
      } noraise {
        Some(value) => Found(value)
        None => Rejected(MalformedHello)
      }
      return self.set_terminal(result)
    }
  }
  NeedMore
}
