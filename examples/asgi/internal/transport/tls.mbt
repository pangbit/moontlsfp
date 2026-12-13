///|
pub fn entropy(size : Int32) -> Bytes {
  guard @env.rand(size) is Some(bytes) else {
    abort("system entropy unavailable")
  }
  bytes
}

///|
/// The socket owner closes TCP. Both loopback peers drive the same TLS pump.
pub(all) struct Tls {
  sock : @socket.Tcp
  conn : @tls.Conn
}

///|
async fn Tls::flush(self : Tls) -> Unit {
  let pending = self.conn.take()
  if !pending.is_empty() {
    self.sock.write(pending[:])
  }
}

///|
/// Return false on EOF before any peer bytes. A partial handshake is an error.
pub async fn Tls::handshake(self : Tls) -> Bool {
  self.flush()
  let mut received = false
  while !self.conn.is_connected() {
    guard self.sock.read() is Some(data) else {
      if received {
        fail("EOF during TLS handshake")
      }
      return false
    }
    received = true
    self.conn.receive(data[:])
    self.flush()
    if self.conn.is_closed() {
      fail("TLS closed during handshake")
    }
  }
  true
}

///|
/// Drain any application bytes coalesced with the last handshake flight first.
pub async fn Tls::read(self : Tls) -> Bytes? {
  for ;; {
    let plain = self.conn.read()
    if !plain.is_empty() {
      return Some(plain)
    }
    if self.conn.is_closed() {
      return None
    }
    guard self.sock.read() is Some(data) else { return None }
    self.conn.receive(data[:])
    self.flush()
  }
}

///|
pub async fn Tls::write(self : Tls, plain : Bytes) -> Unit {
  if !plain.is_empty() {
    self.conn.write(plain[:])
  }
  self.flush()
}

///|
pub async fn Tls::finish(self : Tls) -> Unit {
  if !self.conn.is_closed() {
    self.conn.close()
    self.flush()
  }
}
