///|
fn allowed(f : @fp.Fingerprints) -> ResultPage {
  { status: 200, body: "ja3=\{f.ja3} ja4=\{f.ja4}", }
}

///|
async test "HTTP/1.1 keep-alive, absent ALPN fallback and multiple HTTP/2 streams" {
  for alpn in [["http/1.1"], [], ["h2"], ["h2", "http/1.1"]] {
    let (f, result) = exchange(@guard.Policy::new(), alpn, [
      Probe("/one"),
      Probe("/two"),
      Probe("/three"),
    ])
    guard result is Some(pages) else { fail("unexpected denial") }
    assert_eq(pages, [allowed(f), allowed(f), allowed(f)])
  }
}

///|
async test "example JSON denies before TLS and enforces path and browser rules on both protocols" {
  let policy = @guard.load_policy_file("policy.example.json")
  let (_, blocked) = exchange(policy, [], [Probe("/public")])
  assert_true(blocked is None)
  for alpn in [["http/1.1"], ["h2"]] {
    let (f, result) = exchange(policy, alpn, [
      Probe("/public?next=/admin"),
      Probe("/admin"),
      Probe("/%61dmin/report?q=1"),
      Probe("/public", agent="Mozilla/5.0 Chrome/123"),
      Probe("/public", agent="loopback"),
    ])
    guard result is Some(pages) else { fail("unexpected denial") }
    assert_eq(pages, [
      allowed(f),
      { status: 403, body: "Restricted route", },
      { status: 403, body: "Restricted route", },
      { status: 403, body: "User-Agent mismatch", },
      allowed(f),
    ])
  }
}

///|
async test "verified extension survives spoofing and is fresh per request on both protocols" {
  for alpn in [["http/1.1"], ["h2"]] {
    let fake = [
      @header.Header::of("x-tls-ja3", "forged"),
      @header.Header::of("x-tls-ja4", "forged"),
      @header.Header::of("x-tls-ja4", "duplicate"),
      @header.Header::of("x-tls-ja3-raw", "forged"),
      @header.Header::of("x-tls-ja3n", "forged"),
      @header.Header::of("x-tls-ja3n-raw", "forged"),
      @header.Header::of("x-tls-ja4-raw", "forged"),
      @header.Header::of("x-tls-ja4-o", "forged"),
      @header.Header::of("x-tls-ja4-ro", "forged"),
    ]
    if alpn == ["http/1.1"] {
      // Uppercase names are a protocol error on HTTP/2.
      fake.push(@header.Header::of("X-TLS-JA4", "forged"))
      fake.push(@header.Header::of("X-Tls-Ja3-Raw", "forged"))
    }
    let seen : Array[@guard.TlsFingerprint] = []
    let app : @moonasgi.AsgiApp = (scope, receive, send) => {
      guard scope is Http(http) && @guard.fingerprint(http) is Some(f) else {
        fail("missing extension")
      }
      assert_false(
        http.headers.iter().any(h => h.0.to_lower().has_prefix("x-tls-")),
      )
      assert_eq(http.http_version, if alpn == ["h2"] { "2" } else { "1.1" })
      assert_eq(http.scheme, "https")
      assert_eq(http.path, "/public")
      assert_true(http.raw_path == Some(b"/p%75blic"))
      assert_true(http.query_string == b"param=a%20b")
      seen.push(f)
      demo_app(scope, receive, send)
      http.extensions.custom.clear()
    }
    let policy = @guard.Policy::new(http_rules=[
      @guard.HttpRule::new(path_prefix="/admin", ja4_prefix="t13"),
      @guard.HttpRule::new(ua_contains="Chrome/", ja4_prefix="t13"),
    ])
    let public = Probe("/p%75blic?param=a%20b", extra=fake)
    let (f, result) = exchange(
      policy,
      alpn,
      [
        public,
        Probe("/admin", extra=fake),
        Probe("/public", extra=[@header.Header::of("user-agent", "Chrome/123")]),
        public,
      ],
      app~,
    )
    guard result is Some(pages) else { fail("unexpected denial") }
    assert_eq(seen.length(), 2)
    for item in seen {
      assert_eq(item.ja3, f.ja3)
      assert_eq(item.ja3_raw, f.ja3_raw)
      assert_eq(item.ja3n, f.ja3n)
      assert_eq(item.ja3n_raw, f.ja3n_raw)
      assert_eq(item.ja4, f.ja4)
      assert_eq(item.ja4_raw, f.ja4_raw)
      assert_eq(item.ja4_o, f.ja4_o)
      assert_eq(item.ja4_ro, f.ja4_ro)
    }
    let forbidden : ResultPage = { status: 403, body: "Forbidden", }
    assert_eq(pages, [allowed(f), forbidden, forbidden, allowed(f)])
  }
}

///|
async test "exact JA3 and JA4 selectors, AND conditions and rule priority" {
  for alpn in [["http/1.1"], ["h2"]] {
    let (_, conn) = peers(alpn)
    guard @fp.ClientHelloStream::new().push(conn.take()[:]) is Found(f) else {
      fail("missing fingerprint")
    }
    let text =
      $|{"http_rules":[
      $|  {"path_prefix":"/api","ja4":"\{f.ja4}","ua_contains":"bot","status":429,"reason":"Slow down"},
      $|  {"path_prefix":"/api","ja3":"\{f.ja3}","status":401,"www_authenticate":"Bearer","reason":"Denied"}
      $|]}
    let policy = @guard.Policy::from_json(text)
    let (_, result) = exchange(policy, alpn, [
      Probe("/api", agent="bot"),
      Probe("/api"),
      Probe("/", agent="bot"),
    ])
    guard result is Some(pages) else { fail("unexpected denial") }
    assert_eq(pages, [
      { status: 429, body: "Slow down", },
      { status: 401, body: "Denied", },
      allowed(f),
    ])
  }
}

///|
async test "ASGI request bodies and multi-event responses are isolated per exchange" {
  let echo : @moonasgi.AsgiApp = (scope, receive, send) => {
    guard scope is Http(http) &&
      http.http_method == "POST" &&
      receive() is HttpRequest(body~, more_body=false) else {
      fail("missing POST body")
    }
    send(
      HttpResponseStart(
        status=201,
        headers=[("content-type", "text/plain")],
        trailers=false,
      ),
    )
    send(HttpResponseBody(body=@utf8.encode(http.path), more_body=true))
    send(HttpResponseBody(body~, more_body=false))
    assert_true(receive() is HttpDisconnect)
  }
  for alpn in [["http/1.1"], ["h2"]] {
    let (_, result) = exchange(
      @guard.Policy::new(),
      alpn,
      [Probe("/a", body=b"one"), Probe("/b", body=b"two")],
      app=echo,
    )
    guard result is Some(pages) else { fail("unexpected denial") }
    assert_eq(pages, [
      { status: 201, body: "/aone", },
      { status: 201, body: "/btwo", },
    ])
  }
}

///|
async test "HTTP/2 streams can finish out of order across multiple flow control windows" {
  let wake = @async.Cond()
  let mut started = false
  let app : @moonasgi.AsgiApp = (scope, _receive, send) => {
    guard scope is Http(http) else { fail("expected HTTP") }
    if http.path == "/wait" {
      while !started {
        wake.wait()
      }
    } else {
      started = true
      wake.broadcast()
    }
    send(HttpResponseStart(status=200, headers=[], trailers=false))
    send(
      HttpResponseBody(
        body=if http.path == "/wait" {
          Bytes::make(150000, b'*')
        } else {
          b"ready"
        },
        more_body=false,
      ),
    )
  }
  let (_, result) = exchange(
    @guard.Policy::new(),
    ["h2"],
    [Probe("/wait"), Probe("/notify")],
    app~,
  )
  guard result is Some([first, second]) else { fail("missing pages") }
  assert_true(first.status == 200 && first.body == "*".repeat(150000))
  assert_eq(second, { status: 200, body: "ready", })
}

///|
async test "invalid ASGI output cannot corrupt another HTTP request or stream" {
  let app : @moonasgi.AsgiApp = (scope, receive, send) => {
    guard scope is Http(http) else { fail("expected HTTP") }
    match http.path {
      "/unfinished" =>
        send(HttpResponseStart(status=200, headers=[], trailers=false))
      "/unsafe" => {
        send(
          HttpResponseStart(
            status=200,
            headers=[("x-test", "value\r\ninjected: value")],
            trailers=false,
          ),
        )
        send(HttpResponseBody(body=b"invalid", more_body=false))
      }
      "/oversized" => {
        send(HttpResponseStart(status=200, headers=[], trailers=false))
        send(HttpResponseBody(body=Bytes::make(1048577, b'a'), more_body=false))
      }
      _ => demo_app(scope, receive, send)
    }
  }
  let error : ResultPage = { status: 500, body: "Internal Server Error", }
  for alpn in [["http/1.1"], ["h2"]] {
    let (f, result) = exchange(
      @guard.Policy::new(),
      alpn,
      [
        Probe("/unfinished"),
        Probe("/unsafe"),
        Probe("/oversized"),
        Probe("/public"),
      ],
      app~,
    )
    guard result is Some(pages) else { fail("unexpected denial") }
    assert_eq(pages, [error, error, error, allowed(f)])
  }
}

///|
async test "HTTP/1.1 rejects an oversized declared body before 100 Continue" {
  let (config, conn) = peers(["http/1.1"])
  loopback(config, @guard.Policy::new(), demo_app, sock => {
    let wire : @transport.Tls = { sock, conn, }
    assert_true(wire.handshake())
    wire.write(
      b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1048577\r\nExpect: 100-continue\r\n\r\n",
    )
    guard wire.read() is Some(data) else { fail("missing rejection") }
    let (reply, _) = @http1.response(data[:])
    assert_eq(reply.status, 413)
    assert_false(reply.keep_alive)
    assert_true(wire.read() is None)
  })
}
