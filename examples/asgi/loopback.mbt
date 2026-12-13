///|
/// Mint the certificate in memory and trust only that certificate on the client.
fn peers(alpn : Array[String]) -> (@tls.Server, @tls.Conn) raise {
  // Give each exchange a fresh short-lived key pair and localhost identity.
  // Use the same clock for certificate validity and client verification.
  let now = (@env.now() / 1000).reinterpret_as_int64()
  let seed = @transport.entropy(@ed25519.key_size)
  let key = @x509.PrivateKey::Ed25519(@ed25519.PrivateKey::new(seed[:]))
  let cert = @x509.self_signed(
    key~,
    cn="localhost",
    serial=@transport.entropy(16),
    not_before=now - 60,
    not_after=now + 600,
    exts={ ..@x509.Exts::empty(), san: [Dns("localhost")], },
  )
  // Vary the advertised protocols to exercise different JA4 values.
  // The guard sets the server's ALPN preference after the L4 decision.
  let client = @tls.Conn::client(
    @tls.Client::new(@x509.Roots::new(certs=[cert]), alpn~),
    "localhost",
    rand=@transport.entropy,
    now~,
  )
  (@tls.Server::new([cert], key), client)
}

///|
async fn loopback(
  config : @tls.Server,
  policy : @guard.Policy,
  app : @moonasgi.AsgiApp,
  client : async (@socket.Tcp) -> Unit,
  handshake_timeout_ms~ : Int32 = 5000,
) -> Unit {
  // Bound both peers together. Port zero lets parallel tests use distinct
  // loopback listeners without a separate server process.
  @async.with_timeout(15000, () => {
    let listener = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
    defer listener.close()
    let sock = @socket.Tcp::connect(listener.local_addr())
    @async.with_task_group(group => {
      defer sock.close()
      // The guard owns the accepted socket. The client closes its end
      // when the probe completes so a keep-alive server can also finish.
      group.spawn_bg(() => {
        @guard.serve(
          listener.accept(),
          config,
          policy,
          app,
          handshake_timeout_ms~,
        )
      })
      client(sock)
    })
  })
}

///|
struct Probe {
  path : String
  fields : Array[@header.Header]
  body : Bytes
}

///|
fn Probe::Probe(
  path : String,
  agent~ : String = "loopback",
  extra~ : Array[@header.Header] = [],
  body~ : Bytes = b"",
) -> Probe {
  let fields = [@header.Header::of("user-agent", agent)]
  fields.append(extra)
  { path, fields, body, }
}

///|
#derive(Eq, Debug)
struct ResultPage {
  status : Int32
  body : String
}

///|
async fn request_http1(
  wire : @transport.Tls,
  probes : Array[Probe],
) -> Array[ResultPage] {
  let h1 = @http1.Conn::new(Client)
  let pages = []
  // Reuse one TLS connection. Finish each response before sending the
  // next probe so a 403 can be followed by another request on the same wire.
  for p in probes {
    let req = @http1.Request::of(
      if p.body.is_empty() {
        "GET"
      } else {
        "POST"
      },
      p.path,
      host="localhost",
      fields=p.fields,
      body=Sized(p.body.length()),
    )
    wire.write(h1.send(Request(req)))
    if !p.body.is_empty() {
      wire.write(h1.send(Data(p.body)))
    }
    wire.write(h1.send(End([])))
    let body = Buffer()
    let mut status = 0
    for ;; {
      match h1.next() {
        NeedData => {
          guard wire.read() is Some(bytes) else {
            fail("missing HTTP/1 response")
          }
          h1.receive(bytes[:])
        }
        Response(head) => status = head.status
        Data(part) => body.write_bytesview(part[:])
        End(_) => {
          pages.push({ status, body: @utf8.decode(body.to_bytes()), })
          h1.start_next()
          break
        }
        _ => fail("unexpected HTTP/1 event")
      }
    }
  }
  pages
}

///|
/// Open all streams before waiting for any response. Preserve request order
/// in the returned pages even when the applications complete out of order.
async fn request_http2(
  wire : @transport.Tls,
  probes : Array[Probe],
) -> Array[ResultPage] {
  let h2 = @http2.Conn::new(Client)
  let ids = []
  let statuses : Map[Int32, Int32] = Map([])
  let bodies : Map[Int32, Buffer] = Map([])
  for p in probes {
    // Stream IDs tie interleaved response headers and body chunks back
    // to the original probes.
    let id = h2.next_stream()
    ids.push(id)
    bodies[id] = Buffer()
    let fields = [
      @header.Header::of(
        ":method",
        if p.body.is_empty() {
          "GET"
        } else {
          "POST"
        },
      ),
      @header.Header::of(":scheme", "https"),
      @header.Header::of(":authority", "localhost"),
      @header.Header::of(":path", p.path),
    ]
    fields.append(p.fields)
    h2.headers(id, fields, end=p.body.is_empty())
    if !p.body.is_empty() {
      h2.data(id, p.body[:], end=true)
    }
  }
  let mut ended = 0
  while ended < ids.length() {
    match h2.next() {
      NeedData => {
        wire.write(h2.take())
        guard wire.read() is Some(bytes) else {
          fail("missing HTTP/2 response")
        }
        h2.receive(bytes[:])
      }
      Response(stream~, fields~) =>
        for field in fields {
          if field.name == b":status" {
            statuses[stream] = @string.parse_int(@utf8.decode(field.value))
          }
        }
      Data(stream~, data~) => {
        bodies[stream].write_bytesview(data[:])
        // Return receive credit so large replies can span multiple windows.
        h2.acknowledge(stream, data.length())
      }
      End(..) => ended += 1
      Settings(_) | SettingsAcked(_) | WindowUpdated(..) => ()
      event => fail("unexpected HTTP/2 event \{Repr(event)}")
    }
  }
  wire.write(h2.take())
  ids.map(id => {
    guard statuses.get(id) is Some(status) else { fail("no :status") }
    { status, body: @utf8.decode(bodies[id].to_bytes()), }
  })
}

///|
/// The client independently fingerprints its outgoing bytes for comparison.
/// None means the peer sent zero bytes before EOF.
async fn exchange(
  policy : @guard.Policy,
  alpn : Array[String],
  probes : Array[Probe],
  app~ : @moonasgi.AsgiApp = demo_app,
) -> (@fp.Fingerprints, Array[ResultPage]?) {
  let (config, conn) = peers(alpn)
  // 1. take() drains the client output. Fingerprint this exact buffer
  // locally, then write it once below. No fingerprint is sent as metadata.
  let hello = conn.take()
  guard @fp.ClientHelloStream::new().push(hello[:]) is Found(expected) else {
    fail("missing client fingerprint")
  }
  let mut pages = None
  loopback(config, policy, app, sock => {
    let wire : @transport.Tls = { sock, conn, }
    sock.write(hello[:])
    // 2. An L4 denial leaves pages as None. A partial TLS reply followed
    // by EOF would instead raise an error in the handshake helper.
    if wire.handshake() {
      let expected_alpn = if alpn.contains("h2") {
        Some("h2")
      } else {
        alpn.get(0)
      }
      guard conn.alpn() == expected_alpn else { fail("unexpected ALPN") }
      // 3. Speak the negotiated protocol. Both paths send the same probes
      // so the tests can compare L7 policy results across HTTP versions.
      pages = Some(
        if conn.alpn() == Some("h2") {
          request_http2(wire, probes)
        } else {
          request_http1(wire, probes)
        },
      )
      wire.finish()
    }
  })
  (expected, pages)
}
