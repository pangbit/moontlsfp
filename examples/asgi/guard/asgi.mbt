///|
/// The custom extension belongs to this request alone. Never reuse its mutable
/// JSON map across keep-alive requests or concurrent streams.
fn extensions(observed : @fp.Fingerprints?) -> @moonasgi.Extensions {
  let ext = @moonasgi.Extensions::none()
  guard observed is Some(f) else { return ext }
  ext.enable("tls.fingerprint", value={
    "ja3": f.ja3,
    "ja4": f.ja4,
    "ja3_raw": f.ja3_raw,
    "ja4_raw": f.ja4_raw,
  })
}

///|
/// Read server observations only. A fail-open connection can have no extension.
pub fn fingerprint(scope : @moonasgi.HttpScope) -> @fp.Fingerprints? {
  match scope.extensions.get("tls.fingerprint") {
    Some(
      {
        "ja3": String(ja3),
        "ja4": String(ja4),
        "ja3_raw": String(ja3_raw),
        "ja4_raw": String(ja4_raw),
        ..
      },
    ) => Some({ ja3, ja4, ja3_raw, ja4_raw, })
    _ => None
  }
}

///|
fn Policy::middleware(
  self : Policy,
  inner : @moonasgi.AsgiApp,
) -> @moonasgi.AsgiApp {
  async fn(scope, receive, send) {
    // L7 runs once per request. A matching rule completes the ASGI response
    // here, so the application never handles that request.
    if scope is Http(http) && fingerprint(http) is Some(f) {
      for rule in self.http_rules {
        if rule.matches(http, f) {
          send(
            HttpResponseStart(
              status=rule.status,
              headers=[("content-type", "text/plain; charset=utf-8")],
              trailers=false,
            ),
          )
          send(
            HttpResponseBody(body=@utf8.encode(rule.reason), more_body=false),
          )
          return
        }
      }
    }
    // With no extension, no fingerprint selector can match. This is also
    // the path for an allowed request on a fingerprinted connection.
    inner(scope, receive, send)
  }
}

///|
fn request_headers(fields : Array[@header.Header]) -> Array[(String, String)] {
  // Both HTTP adapters call this before constructing their scopes. Drop
  // every occurrence, including duplicates and mixed-case HTTP/1 names,
  // so a client cannot supply a second source of fingerprint data.
  let headers = []
  for field in fields {
    let (name, value) = field.ascii()
    match name.to_lower() {
      "x-tls-ja3" | "x-tls-ja4" | "x-tls-ja3-raw" | "x-tls-ja4-raw" => continue
      key => headers.push((key, value))
    }
  }
  headers
}

///|
let max_body : Int32 = 1024 * 1024

///|
priv struct Reply {
  status : Int32
  fields : Array[@header.Header]
  body : Bytes
}

///|
/// Framing is the transport's responsibility. Reject invalid response fields
/// before writing any part of the response.
fn response_fields(
  headers : Array[(String, String)],
) -> Array[@header.Header] raise {
  let fields = []
  let mut size = 0
  for (name, value) in headers {
    guard !name.is_empty() &&
      name
      .iter()
      .all(c => {
        c is ('a'..<='z' | '0'..<='9') ||
        "!#$%&'*+-.^_\u0060|~".contains(c.to_string())
      }) &&
      !value.iter().any(c => (c < ' ' && c != '\t') || c == '\u007f') else {
      fail("invalid ASGI response header")
    }
    if name
      is ("connection"
      | "keep-alive"
      | "proxy-connection"
      | "upgrade"
      | "content-length"
      | "transfer-encoding"
      | "trailer") {
      continue
    }
    let field : @header.Header = {
      name: @utf8.encode(name),
      value: @moonasgi.latin1_encode(value),
    }
    size += field.cost()
    guard size <= 65536 else { fail("ASGI response headers too large") }
    fields.push(field)
  }
  fields
}

///|
/// One buffered request event, and a validated start/body sequence. No bytes
/// leave the server until the app has finished its final body event.
async fn Session::dispatch(
  self : Session,
  request : @moonasgi.HttpScope,
  body : Bytes,
) -> Reply {
  // 1. Derive addresses and the tls.fingerprint extension from the accepted
  // connection. Keep request-specific metadata from the HTTP adapter.
  let remote = self.wire.sock.remote_addr()
  let server = self.wire.sock.local_addr()
  let scope = {
    ..request,
    client: Some((remote.ip.to_string(), remote.port.to_int())),
    server: Some((server.ip.to_string(), Some(server.port.to_int()))),
    extensions: extensions(self.fingerprint),
  }
  let mut delivered = false
  let mut start = None
  let mut complete = false
  let done = @async.Cond()
  let response = Buffer()
  // 2. The adapter already collected this request. Deliver it once and
  // wake further receive calls when the response is complete.
  async fn receive() -> @moonasgi.Event {
    if !delivered && !complete {
      delivered = true
      return HttpRequest(body~, more_body=false)
    }
    while !complete {
      done.wait()
    }
    HttpDisconnect
  }
  // 3. Validate start/body order and the size bound before either HTTP
  // adapter writes a response. This also applies to middleware denials.
  let send : @moonasgi.Send = event => {
    guard !complete else { raise @spec.Closed("response already completed") }
    match event {
      HttpResponseStart(status~, headers~, trailers=false) if start is None &&
        status is (200..<=599) =>
        start = Some((status, response_fields(headers)))
      HttpResponseBody(body=part, more_body~) if start is Some(_) => {
        guard part.length() <= max_body - response.length() else {
          fail("ASGI response too large")
        }
        response.write_bytesview(part[:])
        if !more_body {
          complete = true
          done.broadcast()
        }
      }
      _ => fail("unsupported or out-of-order ASGI event")
    }
  }
  // 4. Run the policy-wrapped app. The HTTP adapter frames the final reply.
  (self.app)(Http(scope), receive, send)
  guard start is Some((status, fields)) && complete else {
    fail("incomplete ASGI response")
  }
  let body = if status is (204 | 304) { b"" } else { response.to_bytes() }
  { status, fields, body, }
}

///|
async fn Session::respond(
  self : Session,
  request : @moonasgi.HttpScope,
  body : Bytes,
) -> Reply {
  self.dispatch(request, body) catch {
    err => {
      if @async.is_being_cancelled() {
        raise err
      }
      { status: 500, fields: [], body: b"Internal Server Error", }
    }
  }
}
