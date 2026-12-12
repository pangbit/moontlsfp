///|
fn entropy(n : Int32) -> Bytes {
  guard @env.rand(n) is Some(data) else { abort("system entropy unavailable") }
  data
}

///|
async fn flush_tls(sock : @socket.Tcp, tls : @tls.Conn) -> Unit {
  let pending = tls.take()
  if !pending.is_empty() {
    @io.Writer::write(sock, pending)
  }
}

///|
/// A one-shot IPv4-loopback sample, not a general HTTP server.
async fn demo(
  cert_path : String,
  key_path : String,
  port_path : String,
  watch : Bool,
) -> Unit {
  let cert = @x509.pem(@fs.read_file(cert_path).text())
  let key = @x509.PrivateKey::pem(@fs.read_file(key_path).text())
  let server = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
  defer server.close()
  @fs.write_file(port_path, server.addr.port().to_string())
  let (sock, _) = server.accept()
  defer sock.close()
  let conn = @tls.Conn::server(
    @tls.Server::new([cert], key, alpn=["http/1.1"]),
    rand=entropy,
  )
  let observer = @fp.ClientHelloStream::new()
  let mut fingerprint : @fp.Fingerprints? = None
  let request : Array[Byte] = []

  while request.length() < 16384 {
    guard @io.Reader::read_some(sock, max_len=if watch { 17 } else { 4096 })
      is Some(data) else {
      abort("client closed before a complete request")
    }
    if watch && fingerprint is None {
      if observer.push(data[:]) is Found(value) {
        fingerprint = Some(value)
      }
    }
    // The TLS stack gets exactly the original bytes regardless of observer state.
    conn.receive(data[:])
    flush_tls(sock, conn)
    for byte in conn.read() {
      request.push(byte)
    }
    if @utf8.decode_lossy(Bytes::from_array(request[:])[:]).contains("\r\n\r\n") {
      conn.write(
        b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nfingerprint\n"[:],
      )
      conn.close()
      flush_tls(sock, conn)
      if fingerprint is Some(f) {
        println("ja3=\{f.ja3}")
        println("ja4=\{f.ja4}")
      }
      return
    }
  }
  abort("demo request too large")
}

///|
async fn main {
  guard @env.args() is [_, cert, key, port, mode] else {
    abort("usage: demo CERT KEY PORT_FILE on|off")
  }
  guard mode == "on" || mode == "off" else { abort("mode must be on or off") }
  @async.with_timeout(10000, () => demo(cert, key, port, mode == "on"))
}
