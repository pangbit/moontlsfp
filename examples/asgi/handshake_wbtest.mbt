///|
async fn expect_eof(
  config : @tls.Server,
  policy : @guard.Policy,
  bytes : Bytes,
) -> Unit {
  loopback(config, policy, demo_app, sock => {
    sock.write(bytes[:3])
    @async.sleep(1)
    sock.write(bytes[3:])
    // Even a TLS alert would be a failure. The timeout is shorter than the
    // server's deadline so a stalled handshake cannot masquerade as denial.
    assert_true(@async.with_timeout(1500, () => sock.read()) is None)
  })
}

///|
async test "exact JA4, exact JA3 and JA4 prefix each close TCP before any TLS bytes" {
  let (server, conn) = peers(["h2"])
  let hello = conn.take()
  guard @fp.ClientHelloStream::new().push(hello[:]) is Found(f) else {
    fail("no ClientHello")
  }
  expect_eof(server, @guard.Policy::new(deny_ja4=[f.ja4]), hello)
  expect_eof(server, @guard.Policy::new(deny_ja3=[f.ja3]), hello)
  expect_eof(server, @guard.Policy::new(deny_ja4_prefixes=["t13d"]), hello)
  let policy = @guard.Policy::from_json(
    "{\"deny_ja3\":[\"\{f.ja3}\"],\"fail_closed_on_rejected\":false}",
  )
  expect_eof(server, policy, hello)
}

///|
async test "fail closed on cleartext, malformed TLS framing and malformed ClientHello" {
  let (server, _) = peers([])
  for
    data in [
      b"GET / HTTP/1.1\r\n\r\n", b"\x16\x03\x03\x00\x00", b"\x16\x03\x03\x00\x04\x01\x00\x00\x00",
    ] {
    assert_true(@fp.ClientHelloStream::new().push(data[:]) is Rejected(_))
    expect_eof(server, @guard.Policy::new(), data)
  }
}

///|
async test "early EOF and a peer stalling mid-record release the connection" {
  let (server, _) = peers([])
  let policy = @guard.Policy::new()
  loopback(server, policy, demo_app, sock => sock.write(b"\x16\x03"))
  loopback(
    server,
    policy,
    demo_app,
    sock => {
      sock.write(b"\x16\x03")
      assert_true(@async.with_timeout(1500, () => sock.read()) is None)
    },
    handshake_timeout_ms=50,
  )
}

///|
async test "a fragmented permitted hello still reaches the TLS engine from byte zero" {
  let (server, conn) = peers(["http/1.1"])
  let hello = conn.take()
  loopback(server, @guard.Policy::new(), demo_app, sock => {
    let wire : @transport.Tls = { sock, conn, }
    sock.write(hello[:4])
    @async.sleep(1)
    sock.write(hello[4:35])
    @async.sleep(1)
    sock.write(hello[35:])
    assert_true(wire.handshake())
    assert_true(conn.alpn() == Some("http/1.1"))
    let pages = request_http1(wire, [Probe("/")])
    assert_eq(pages[0].status, 200)
    wire.finish()
  })
}
