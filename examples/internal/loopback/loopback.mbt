///|
pub fn entropy(n : Int32) -> Bytes {
  guard @env.rand(n) is Some(data) else { abort("system entropy unavailable") }
  data
}

///|
async fn handshake(sock : @socket.Tcp, client : @tls.Conn) -> Unit {
  let mut received_reply = false
  for ;; {
    let pending = client.take()
    if !pending.is_empty() {
      sock.write(pending[:])
    }
    if client.is_connected() {
      let alpn = client.alpn().unwrap_or("-")
      println(
        "client=connected tls=\{Repr(client.version().unwrap())} alpn=\{alpn}",
      )
      return
    }
    guard sock.read() is Some(data) else {
      guard !received_reply else { fail("EOF during TLS handshake") }
      println("client=closed_before_server_hello")
      return
    }
    received_reply = true
    client.receive(data[:])
  }
}

///|
/// Give the example a connected socket and server config. Return whether the
/// client completed the handshake. The server handler owns its socket.
pub async fn run(
  serve : async (@socket.Tcp, @tls.Server) -> Unit,
  alpn~ : Array[String],
) -> Bool {
  let now = (@env.now() / 1000).reinterpret_as_int64()
  let seed = entropy(@ed25519.key_size)
  let key = @x509.PrivateKey::Ed25519(@ed25519.PrivateKey::new(seed[:]))
  let cert = @x509.self_signed(
    key~,
    cn="localhost",
    serial=entropy(16),
    not_before=now - 60,
    not_after=now + 600,
    exts={ ..@x509.Exts::empty(), san: [Dns("localhost")], },
  )
  let client = @tls.Conn::client(
    @tls.Client::new(@x509.Roots::new(certs=[cert]), alpn~),
    "localhost",
    rand=entropy,
    now~,
  )
  let server = @tls.Server::new([cert], key, alpn=["h2", "http/1.1"])
  @async.with_timeout(10000, () => {
    let listener = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
    defer listener.close()
    let outgoing = @socket.Tcp::connect(listener.local_addr())
    defer outgoing.close()
    @async.with_task_group(group => {
      group.spawn_bg(() => serve(listener.accept(), server))
      handshake(outgoing, client)
    })
  })
  client.is_connected()
}
