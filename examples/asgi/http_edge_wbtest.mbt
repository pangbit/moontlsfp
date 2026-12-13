///|
async test "isolate invalid HTTP/2 application header on one stream" {
  let app : @moonasgi.AsgiApp = (scope, receive, send) => {
    guard scope is Http(http) else { fail("expected http") }
    if http.path == "/bad" {
      send(
        HttpResponseStart(
          status=200,
          headers=[("x-note", "value ")],
          trailers=false,
        ),
      )
      send(HttpResponseBody(body=b"bad", more_body=false))
    } else {
      @async.sleep(30)
      demo_app(scope, receive, send)
    }
  }
  let (f, result) = exchange(
    @guard.Policy::new(),
    ["h2"],
    [Probe("/bad"), Probe("/good")],
    app~,
  )
  guard result is Some(pages) else { fail("no replies") }
  assert_eq(pages, [{ status: 500, body: "Internal Server Error", }, allowed(f)])
}

///|
async fn check_reset_content(proto : String) -> Unit {
  let app : @moonasgi.AsgiApp = (_scope, _receive, send) => {
    send(HttpResponseStart(status=205, headers=[], trailers=false))
    send(HttpResponseBody(body=b"should not be sent", more_body=false))
  }
  let (_, result) = exchange(
    @guard.Policy::new(),
    [proto],
    [Probe("/reset")],
    app~,
  )
  guard result is Some(pages) else { fail("no replies") }
  assert_eq(pages, [{ status: 205, body: "", }])
}

///|
async test "HTTP/1 reset content" {
  check_reset_content("http/1.1")
}

///|
async test "HTTP/2 reset content" {
  check_reset_content("h2")
}

///|
fn h2_request_fields(
  verb : String,
  path~ : String = "/ok",
) -> Array[@header.Header] {
  [
    @header.Header::of(":method", verb),
    @header.Header::of(":scheme", "https"),
    @header.Header::of(":authority", "localhost"),
    @header.Header::of(":path", path),
  ]
}

///|
/// Keep control frames and window updates flowing while waiting for a reply.
async fn next_h2(wire : @transport.Tls, h2 : @http2.Conn) -> @http2.Event {
  for ;; {
    match h2.next() {
      NeedData => {
        wire.write(h2.take())
        guard wire.read() is Some(bytes) else {
          fail("EOF before HTTP/2 reply")
        }
        h2.receive(bytes[:])
      }
      Data(stream~, data~) as event => {
        h2.acknowledge(stream, data.length())
        return event
      }
      event => return event
    }
  }
}

///|
async test "HTTP/2 graceful GOAWAY still allows already accepted requests to complete" {
  let (config, conn) = peers(["h2"])
  let started : @async.Queue[Unit] = @async.Queue(kind=Blocking(1))
  let draining : @async.Queue[Unit] = @async.Queue(kind=Blocking(1))
  let app : @moonasgi.AsgiApp = (_, _, send) => {
    started.put(())
    draining.get()
    send(HttpResponseStart(status=200, headers=[], trailers=false))
    send(HttpResponseBody(body=Bytes::make(150000, b'*'), more_body=false))
  }
  loopback(config, @guard.Policy::new(), app, sock => {
    let wire : @transport.Tls = { sock, conn, }
    assert_true(wire.handshake())
    let h2 = @http2.Conn::new(Client)
    h2.headers(1, h2_request_fields("GET"), end=true)
    wire.write(h2.take())
    started.get()
    h2.goaway()
    let mut received = 0
    for ;; {
      match next_h2(wire, h2) {
        GoAway(code=0, last=1, ..) => draining.put(())
        Data(stream=1, data~) => received += data.length()
        End(stream=1) => break
        _ => ()
      }
    }
    assert_eq(received, 150000)
    // The server closes the transport once the last response is flushed.
    assert_true(wire.read() is None)
  })
}

///|
async fn expect_upload(length : String, expected : Array[String]) -> Unit {
  let (config, conn) = peers(["h2"])
  loopback(config, @guard.Policy::new(), demo_app, sock => {
    let wire : @transport.Tls = { sock, conn, }
    assert_true(wire.handshake())
    let h2 = @http2.Conn::new(Client)
    let fields = h2_request_fields("POST")
    fields.push(@header.Header::of("content-length", length))
    fields.push(@header.Header::of("expect", "100-continue"))
    h2.headers(1, fields, end=false)
    let statuses = []
    @async.with_timeout(2000, () => {
      for ;; {
        match next_h2(wire, h2) {
          Informational(stream=1, fields=out)
          | Response(stream=1, fields=out) =>
            for field in out {
              if field.name == b":status" {
                statuses.push(@utf8.decode(field.value))
                if field.value == b"100" {
                  h2.data(1, b"abc", end=true)
                }
              }
            }
          End(stream=1) => break
          Reset(stream=1, ..) => fail("reset before final response")
          _ => ()
        }
      }
    })
    assert_eq(statuses, expected)
    wire.finish()
  })
}

///|
async test "HTTP/2 Expect 100-continue receives response before sending data" {
  expect_upload("3", ["100", "200"])
}

///|
async test "HTTP/2 rejects an oversized upload before inviting a body" {
  expect_upload("1048577", ["413"])
}

///|
async fn response_headers(
  proto : String,
  verb : String,
  policy : @guard.Policy,
  app : @moonasgi.AsgiApp,
) -> Array[(String, String)] {
  let (config, conn) = peers([proto])
  let mut fields = []
  loopback(config, policy, app, sock => {
    let wire : @transport.Tls = { sock, conn, }
    assert_true(wire.handshake())
    if proto == "http/1.1" {
      wire.write(
        @utf8.encode("\{verb} /ok HTTP/1.1\r\nHost: localhost\r\n\r\n"),
      )
      guard wire.read() is Some(bytes) else { fail("no response to HTTP/1") }
      let (response, end) = @http1.response(bytes[:], verb~)
      if verb == "HEAD" {
        assert_eq(bytes.length(), end)
      }
      fields = response.fields.map(h => h.ascii())
    } else {
      let h2 = @http2.Conn::new(Client)
      h2.headers(1, h2_request_fields(verb), end=true)
      for ;; {
        match next_h2(wire, h2) {
          Response(stream=1, fields=out) => fields = out.map(h => h.ascii())
          Data(..) if verb == "HEAD" => fail("HEAD sent body data")
          End(stream=1) => break
          _ => ()
        }
      }
    }
    wire.finish()
  })
  fields
}

///|
async fn check_head_length(proto : String) -> Unit {
  let app : @moonasgi.AsgiApp = (scope, _, send) => {
    guard scope is Http(http) else { fail("expected http") }
    send(
      HttpResponseStart(
        status=200,
        headers=[("content-length", "5")],
        trailers=false,
      ),
    )
    send(
      HttpResponseBody(
        body=if http.http_method == "HEAD" { b"" } else { b"hello" },
        more_body=false,
      ),
    )
  }
  let policy = @guard.Policy::new()
  let get = response_headers(proto, "GET", policy, app)
  assert_true(get.contains(("content-length", "5")))
  let head = response_headers(proto, "HEAD", policy, app)
  assert_true(head.contains(("content-length", "5")))
  // Some apps return GET bytes on HEAD. Others omit both body and length.
  for body in [b"hello", b""] {
    let headers = response_headers(proto, "HEAD", policy, (_, _, send) => {
      send(HttpResponseStart(status=200, headers=[], trailers=false))
      send(HttpResponseBody(body~, more_body=false))
    })
    if body.is_empty() {
      assert_false(headers.iter().any(h => h.0 == "content-length"))
    } else {
      assert_true(headers.contains(("content-length", "5")))
    }
  }
}

///|
async test "HTTP/1 HEAD metadata should match GET" {
  check_head_length("http/1.1")
}

///|
async test "HTTP/2 HEAD metadata should match GET" {
  check_head_length("h2")
}

///|
async test "HTTP 401 rule needs an authentication challenge" {
  let challenge = "Bearer realm=\"api\""
  let policy = @guard.Policy::new(http_rules=[
    @guard.HttpRule::new(
      ja4_prefix="t13",
      status=401,
      www_authenticate=challenge,
    ),
  ])
  for proto in ["http/1.1", "h2"] {
    let headers = response_headers(proto, "GET", policy, demo_app)
    assert_true(headers.contains(("www-authenticate", challenge)))
  }
}

///|
async test "HTTP/2 reset of a running task leaves other requests active" {
  let (config, conn) = peers(["h2"])
  let started : @async.Queue[Unit] = @async.Queue(kind=Blocking(1))
  let mut cancelled = false
  let app : @moonasgi.AsgiApp = (scope, receive, send) => {
    guard scope is Http(http) else { fail("expected HTTP") }
    if http.path == "/wait" {
      started.put(())
      defer {
        cancelled = @async.is_being_cancelled()
      }
      @async.sleep(3000)
    }
    demo_app(scope, receive, send)
  }
  loopback(config, @guard.Policy::new(), app, sock => {
    let wire : @transport.Tls = { sock, conn, }
    assert_true(wire.handshake())
    let h2 = @http2.Conn::new(Client)
    h2.headers(1, h2_request_fields("GET", path="/wait"), end=true)
    wire.write(h2.take())
    started.get()
    h2.reset(1, code=@http2.error_cancel)
    h2.headers(3, h2_request_fields("GET"), end=true)
    let mut seen = false
    for ;; {
      match next_h2(wire, h2) {
        Response(stream=3, ..) => seen = true
        End(stream=3) => break
        _ => ()
      }
    }
    assert_true(seen)
    assert_true(cancelled)
    wire.finish()
  })
}

///|
async test "HTTP/1 client disconnect is observable by the app during processing" {
  let (config, conn) = peers(["http/1.1"])
  let entered : @async.Queue[Unit] = @async.Queue(kind=Blocking(1))
  let mut disconnected = false
  let app : @moonasgi.AsgiApp = (scope, receive, send) => {
    guard receive() is HttpRequest(..) else { fail("expected request") }
    entered.put(())
    let event = @async.with_timeout_opt(2000, () => receive())
    disconnected = event is Some(HttpDisconnect)
    if !disconnected {
      demo_app(scope, receive, send)
    }
  }
  loopback(config, @guard.Policy::new(), app, sock => {
    let wire : @transport.Tls = { sock, conn, }
    assert_true(wire.handshake())
    wire.write(b"GET /ok HTTP/1.1\r\nHost: localhost\r\n\r\n")
    entered.get()
    wire.finish()
    sock.close()
  })
  assert_true(disconnected)
}

///|
async test "HTTP/1 reading for disconnect preserves the next pipelined request" {
  let (config, conn) = peers(["http/1.1"])
  let started : @async.Queue[Unit] = @async.Queue(kind=Blocking(1))
  let seen = []
  let app : @moonasgi.AsgiApp = (scope, receive, send) => {
    guard scope is Http(http) else { fail("expected HTTP") }
    seen.push(http.path)
    if http.path == "/first" {
      guard receive() is HttpRequest(..) else { fail("expected request") }
      started.put(())
      assert_true(@async.with_timeout_opt(50, () => receive()) is None)
    }
    send(HttpResponseStart(status=200, headers=[], trailers=false))
    send(HttpResponseBody(body=@utf8.encode(http.path), more_body=false))
  }
  loopback(config, @guard.Policy::new(), app, sock => {
    let wire : @transport.Tls = { sock, conn, }
    assert_true(wire.handshake())
    wire.write(b"GET /first HTTP/1.1\r\nHost: localhost\r\n\r\n")
    started.get()
    wire.write(
      b"GET /second HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    let data = Buffer()
    while wire.read() is Some(bytes) {
      data.write_bytesview(bytes[:])
    }
    let responses = @utf8.decode(data.to_bytes())
    assert_true(responses.contains("\r\n\r\n/firstHTTP/1.1 200"))
    assert_true(responses.has_suffix("\r\n\r\n/second"))
  })
  assert_eq(seen, ["/first", "/second"])
}
