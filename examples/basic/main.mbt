///|
async fn serve(sock : @socket.Tcp, config : @tls.Server) -> Unit {
  defer sock.close()
  let conn = @tls.Conn::server(config, rand=@loopback.entropy)
  let observer = @fp.ClientHelloStream::new()
  let mut result = @fp.NeedMore
  while !conn.is_connected() {
    guard sock.read() is Some(data) else { fail("EOF during TLS handshake") }
    if result is NeedMore {
      result = observer.push(data[:])
      match result {
        NeedMore => ()
        Found(f) => {
          println("peer=\{sock.remote_addr()}")
          println("ja3_raw=\{f.ja3_raw}")
          println("ja3=\{f.ja3}")
          println("ja4_raw=\{f.ja4_raw}")
          println("ja4=\{f.ja4}")
        }
        Rejected(reason) => println("fingerprint_unavailable=\{Repr(reason)}")
      }
    }
    // Logging never changes which bytes reach moontls.
    conn.receive(data[:])
    let reply = conn.take()
    if !reply.is_empty() {
      sock.write(reply[:])
    }
  }
}

///|
async fn main {
  assert_true(@loopback.run(serve, alpn=["h2", "http/1.1"]))
}
