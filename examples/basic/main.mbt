///|
async fn serve(sock : @socket.Tcp, config : @tls.Server) -> Unit {
  defer sock.close()
  // 1. Keep TLS and observation separate. Each connection needs its own
  // parser because even a five-byte record header can span multiple reads.
  let conn = @tls.Conn::server(config, rand=entropy)
  let observer = @fp.ClientHelloStream::new()
  let mut result = @fp.NeedMore
  while !conn.is_connected() {
    guard sock.read() is Some(data) else { fail("EOF during TLS handshake") }
    // 2. Start at byte zero, including the record header. Push each new
    // client byte once in order so the observer can follow record lengths.
    if result is NeedMore {
      result = observer.push(data[:])
      match result {
        NeedMore => ()
        Found(f) => {
          // The raw fields show the inputs behind the two fingerprints.
          println("peer=\{sock.remote_addr()}")
          println("ja3_raw=\{f.ja3_raw}")
          println("ja3=\{f.ja3}")
          println("ja4_raw=\{f.ja4_raw}")
          println("ja4=\{f.ja4}")
        }
        Rejected(reason) => println("fingerprint_unavailable=\{Repr(reason)}")
      }
    }
    // 3. Found and Rejected stop only the observer. Give moontls every
    // original read, including the one that completed the ClientHello.
    conn.receive(data[:])
    // 4. Send pending handshake bytes before waiting for another read.
    let reply = conn.take()
    if !reply.is_empty() {
      sock.write(reply[:])
    }
  }
}

///|
async fn main {
  // A printed fingerprint alone would not prove the handshake still works.
  assert_true(run_loopback(serve, alpn=["h2", "http/1.1"]))
}
