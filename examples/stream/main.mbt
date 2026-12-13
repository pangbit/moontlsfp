///|
async fn serve(
  sock : @socket.Tcp,
  config : @tls.Server,
  denied_ja4 : Set[String],
) -> Unit {
  defer sock.close()
  // 1. Delay creating the TLS server connection until policy allows it.
  // The observer alone cannot send a ServerHello or a TLS alert.
  let observer = @fp.ClientHelloStream::new()
  let mut seen = 0
  for ;; {
    // 2. A peek still starts at byte zero. Ask for at least one unseen byte
    // so NeedMore makes progress without consuming any of the socket data.
    let pending = sock.peek_at_least(seen + 1)
    // Feed at most 64 new bytes to exercise fragmentation even on loopback.
    // Replaying the previous prefix would corrupt the TLS record lengths.
    let end = pending.length().min(seen + 64)
    let chunk = pending[seen:end]
    seen += chunk.length()
    // 3. NeedMore means the next chunk belongs to this same observer.
    // A rejected observation or an exact denylist hit closes the socket.
    match observer.push(chunk) {
      NeedMore => continue
      Rejected(reason) => {
        println("action=close fingerprint_unavailable=\{Repr(reason)}")
        return
      }
      Found(f) => {
        if denied_ja4.contains(f.ja4) {
          println("action=block ja4=\{f.ja4}")
          return // defer closes TCP before any ServerHello
        }
        println("action=allow ja4=\{f.ja4}")
        break
      }
    }
  }
  // 4. The first real read still starts at byte zero. Hand each read to
  // moontls unchanged, with no extra copy of the already peeked prefix.
  let conn = @tls.Conn::server(config, rand=entropy)
  while !conn.is_connected() {
    guard sock.read() is Some(data) else { fail("EOF during TLS handshake") }
    conn.receive(data[:])
    let reply = conn.take()
    if !reply.is_empty() {
      sock.write(reply[:])
    }
  }
}

///|
async fn try_client(denied : Set[String], alpn~ : Array[String]) -> Bool {
  run_loopback((sock, config) => serve(sock, config, denied), alpn~)
}

///|
async fn main {
  let denied : Set[String] = Set([])
  // The first client repeats the ALPN offer from basic with moontls 0.10.1.
  // Offering only HTTP/1.1 changes the JA4 and exercises the allowed path.
  denied.insert("t13d0909h2_f91f431d341e_77ae1405c601")
  ignore(try_client(denied, alpn=["h2", "http/1.1"]))
  ignore(try_client(denied, alpn=["http/1.1"]))
}
