///|
/// Connection fingerprint read from the server's `tls.fingerprint` ASGI scope
/// extension.
#derive(Eq, Debug)
pub struct TlsFingerprint {
  ja3 : String
  ja3_raw : String
  ja3n : String
  ja3n_raw : String
  ja4 : String
  ja4_raw : String
  ja4_o : String
  ja4_ro : String
}

///|
/// The custom extension belongs to this request alone. Never reuse its mutable
/// JSON map across keep-alive requests or concurrent streams.
fn extensions(observed : @fp.Fingerprints?) -> @moonasgi.Extensions {
  let ext = @moonasgi.Extensions::none()
  guard observed is Some(f) else { return ext }
  ext.enable("tls.fingerprint", value={
    "ja3": f.ja3,
    "ja3_raw": f.ja3_raw,
    "ja3n": f.ja3n,
    "ja3n_raw": f.ja3n_raw,
    "ja4": f.ja4,
    "ja4_raw": f.ja4_raw,
    "ja4_o": f.ja4_o,
    "ja4_ro": f.ja4_ro,
  })
}

///|
/// Read server observations only. A fail-open connection can have no extension.
pub fn fingerprint(scope : @moonasgi.HttpScope) -> TlsFingerprint? {
  match scope.extensions.get("tls.fingerprint") {
    Some(
      {
        "ja3": String(ja3),
        "ja3_raw": String(ja3_raw),
        "ja3n": String(ja3n),
        "ja3n_raw": String(ja3n_raw),
        "ja4": String(ja4),
        "ja4_raw": String(ja4_raw),
        "ja4_o": String(ja4_o),
        "ja4_ro": String(ja4_ro),
        ..
      },
    ) => Some({ ja3, ja3_raw, ja3n, ja3n_raw, ja4, ja4_raw, ja4_o, ja4_ro, })
    _ => None
  }
}

///|
fn denial_headers(challenge : String?) -> Array[(String, String)] {
  let headers = [("content-type", "text/plain; charset=utf-8")]
  if challenge is Some(value) {
    headers.push(("www-authenticate", value))
  }
  headers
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
              headers=denial_headers(rule.www_authenticate),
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
      "x-tls-ja3"
      | "x-tls-ja3-raw"
      | "x-tls-ja3n"
      | "x-tls-ja3n-raw"
      | "x-tls-ja4"
      | "x-tls-ja4-raw"
      | "x-tls-ja4-o"
      | "x-tls-ja4-ro" => continue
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
  content_length : Int32?
}

///|
/// RFC 9110 §§8.6, 15.3.6. HEAD describes the GET representation even
/// when the app has already suppressed its body. Never invent a zero size.
fn Reply::new(
  status : Int32,
  fields : Array[@header.Header],
  body : Bytes,
  head~ : Bool = false,
  declared? : Int32,
) -> Reply {
  let content_length = match status {
    204 | 304 => None
    205 => Some(0)
    _ if head && body.is_empty() => declared
    _ => Some(body.length())
  }
  let body = if head || status is (204 | 205 | 304) { b"" } else { body }
  { status, fields, body, content_length, }
}

///|
/// The HTTP/1 reader can report EOF while the application is still running.
priv struct Disconnect {
  mut closed : Bool
  changed : @async.Cond
}

///|
fn Disconnect::Disconnect() -> Disconnect {
  { closed: false, changed: @async.Cond(), }
}

///|
/// RFC 9110 §5.6.2. Field names and authentication schemes are tokens.
fn is_token_char(c : Char) -> Bool {
  c is ('a'..<='z' | 'A'..<='Z' | '0'..<='9') ||
  "!#$%&'*+-.^_\u0060|~".contains(c.to_string())
}

///|
/// Framing is the transport's responsibility. Reject invalid response fields
/// before writing any part of the response.
fn response_fields(
  headers : Array[(String, String)],
  head~ : Bool,
) -> (Array[@header.Header], Int32?) raise {
  let fields = []
  let mut declared = None
  let mut size = 0
  for (name, value) in headers {
    // Enforce RFC 9113 §8.2.1 while an invalid reply can still become a
    // stream-local 500, before the HTTP/2 connection loop encodes it.
    guard !name.is_empty() &&
      name.iter().all(c => is_token_char(c) && !(c is ('A'..<='Z'))) &&
      value.trim(chars=" \t") == value[:] &&
      !value.iter().any(c => (c < ' ' && c != '\t') || c == '\u007f') else {
      fail("invalid ASGI response header")
    }
    if head && name == "content-length" {
      guard declared is None &&
        !value.is_empty() &&
        value.iter().all(c => c is ('0'..<='9')) else {
        fail("invalid HEAD Content-Length")
      }
      declared = Some(@string.parse_int(value, radix=10))
    }
    if name
      is ("connection"
      | "keep-alive"
      | "proxy-connection"
      | "upgrade"
      | "content-length"
      | "te"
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
  (fields, declared)
}

///|
/// One buffered request event, and a validated start/body sequence. No bytes
/// leave the server until the app has finished its final body event.
async fn Session::dispatch(
  self : Session,
  request : @moonasgi.HttpScope,
  body : Bytes,
  disconnect : Disconnect,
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
  let response = Buffer()
  let head = scope.http_method == "HEAD"
  // 2. The adapter already collected this request. Deliver it once and
  // wake further receive calls on response completion or peer EOF.
  async fn receive() -> @moonasgi.Event {
    if !delivered && !complete && !disconnect.closed {
      delivered = true
      return HttpRequest(body~, more_body=false)
    }
    while !complete && !disconnect.closed {
      disconnect.changed.wait()
    }
    HttpDisconnect
  }
  // 3. Validate start/body order and the size bound before either HTTP
  // adapter writes a response. This also applies to middleware denials.
  let send : @moonasgi.Send = event => {
    guard !complete && !disconnect.closed else {
      raise @spec.Closed("response completed or peer disconnected")
    }
    match event {
      HttpResponseStart(status~, headers~, trailers=false) if start is None &&
        status is (200..<=599) =>
        start = Some((status, response_fields(headers, head~)))
      HttpResponseBody(body=part, more_body~) if start is Some(_) => {
        guard part.length() <= max_body - response.length() else {
          fail("ASGI response too large")
        }
        response.write_bytesview(part[:])
        if !more_body {
          complete = true
          disconnect.changed.broadcast()
        }
      }
      _ => fail("unsupported or out-of-order ASGI event")
    }
  }
  // 4. Run the policy-wrapped app. The HTTP adapter frames the final reply.
  (self.app)(Http(scope), receive, send)
  guard start is Some((status, (fields, declared))) && complete else {
    fail("incomplete ASGI response")
  }
  Reply::new(status, fields, response.to_bytes(), head~, declared?)
}

///|
async fn Session::respond(
  self : Session,
  request : @moonasgi.HttpScope,
  body : Bytes,
  disconnect~ : Disconnect = Disconnect(),
) -> Reply {
  self.dispatch(request, body, disconnect) catch {
    err => {
      if @async.is_being_cancelled() {
        raise err
      }
      Reply::new(
        500,
        [],
        b"Internal Server Error",
        head=request.http_method == "HEAD",
      )
    }
  }
}
