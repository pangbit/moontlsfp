///|
fn entropy(n : Int32) -> Bytes {
  guard @env.rand(n) is Some(data) else { abort("system entropy unavailable") }
  data
}

///|
async fn flush_tls(sock : @socket.Tcp, tls : @tls.Conn) -> Unit {
  // The caller owns the socket. Move any queued TLS records onto the wire
  // before waiting for more input from the client.
  let pending = tls.take()
  if !pending.is_empty() {
    @io.Writer::write(sock, pending)
  }
}

///|
/// Serve one HTTP/1.1 request on IPv4 loopback for the Python launcher.
async fn demo(
  cert_path : String,
  key_path : String,
  port_path : String,
  watch : Bool,
  hello_path : String?,
) -> Unit {
  // 1. Load the launcher's temporary certificate and key. Publish the
  // OS-assigned port only after the listener is ready for the client.
  let cert = @x509.pem(@fs.read_file(cert_path).text())
  let key = @x509.PrivateKey::pem(@fs.read_file(key_path).text())
  let server = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
  defer server.close()
  @fs.write_file(port_path, server.addr.port().to_string())
  let (sock, _) = server.accept()
  defer sock.close()
  // 2. Keep the same TLS configuration for the baseline and watched runs.
  // Only offer HTTP/1.1 because this sample recognizes a single header block.
  let conn = @tls.Conn::server(
    @tls.Server::new([cert], key, alpn=["http/1.1"]),
    rand=entropy,
  )
  let observer = @fp.ClientHelloStream::new()
  let mut observation = @fp.NeedMore
  let received_hello = Buffer()
  let end_of_headers = 0x0d0a0d0aU // CRLF CRLF
  let mut tail = 0U
  let mut header_size = 0

  while tail != end_of_headers {
    // 3. Force small reads when watching. A ClientHello can span many
    // reads, even when the client sent the entire message in one write.
    guard @io.Reader::read_some(sock, max_len=if watch { 17 } else { 4096 })
      is Some(data) else {
      fail("client closed before a complete request")
    }
    if watch && observation is NeedMore {
      // Only the optional client comparison saves the input. It extracts
      // complete ClientHello records for replay in the PCAP example.
      if hello_path is Some(_) {
        guard received_hello.length() + data.length() <= 131072 else {
          fail("test ClientHello capture exceeded its byte limit")
        }
        received_hello.write_bytesview(data[:])
      }
      // Include the first record header and every subsequent byte once.
      // Found and Rejected both end observation, leaving TLS in charge.
      observation = observer.push(data[:])
    }
    // 4. Always deliver the full, unmodified read, including bytes beyond
    // the ClientHello that the observer may have ignored.
    conn.receive(data[:])
    flush_tls(sock, conn)
    // 5. Only decrypted bytes belong to HTTP. The rolling four-byte
    // window also recognizes a header terminator split across TLS records.
    for byte in conn.read() {
      guard header_size < 16384 else { fail("demo request too large") }
      header_size += 1
      tail = (tail << 8) | byte.to_uint()
      if tail == end_of_headers {
        break
      }
    }
  }
  // 6. Return the same response in both modes. Queue the TLS close alert
  // and flush before the deferred socket close.
  conn.write(
    b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nfingerprint\n"[:],
  )
  conn.close()
  flush_tls(sock, conn)
  // Check the negotiated version separately from the offer encoded in JA4.
  println("tls_version=\{conn.version().unwrap().code()}")
  if observation is Found(f) {
    println("ja3=\{f.ja3}")
    println("ja4=\{f.ja4}")
    if hello_path is Some(path) {
      @fs.write_file(path, received_hello.to_bytes())
      println("ja3_raw=\{f.ja3_raw}")
      println("ja4_raw=\{f.ja4_raw}")
      println("alpn=\{conn.alpn().unwrap_or("")}")
    }
  }
}

///|
async fn main {
  // demo.py compares off and on. check_clients.py uses record to compare
  // the same handshake with MoonCap and optionally TShark.
  let (cert, key, port, watch, hello_path) = match @env.args() {
    [_, cert, key, port, "off"] => (cert, key, port, false, None)
    [_, cert, key, port, "on"] => (cert, key, port, true, None)
    [_, cert, key, port, "record", path] => (cert, key, port, true, Some(path))
    _ => fail("usage: demo CERT KEY PORT_FILE on|off|record [HELLO_FILE]")
  }
  @async.with_timeout(15000, () => demo(cert, key, port, watch, hello_path))
}
