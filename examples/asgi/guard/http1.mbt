///|
fn http1_scope(req : @http1.Request) -> @moonasgi.HttpScope {
  // Match path rules on the decoded path alone. Keep the raw path and
  // query separately for ASGI and filter client-supplied fingerprint fields.
  let (path, query) = @spec.split_target(req.target)
  @moonasgi.HttpScope::new(
    http_method=req.verb,
    http_version=if req.version == "HTTP/1.0" { "1.0" } else { "1.1" },
    scheme="https",
    path=@utf8.decode_lossy(@moonasgi.percent_decode(path)),
    raw_path=@moonasgi.latin1_encode(path),
    query_string=@moonasgi.latin1_encode(query),
    headers=request_headers(req.fields),
  )
}

///|
fn response_bytes(
  h1 : @http1.Conn,
  reply : Reply,
  keep_alive~ : Bool = true,
) -> Bytes raise {
  let head = @http1.Response::of(
    reply.status,
    fields=reply.fields,
    keep_alive~,
    body=if reply.status is (204 | 304) {
      Empty
    } else {
      Sized(reply.body.length())
    },
  )
  let out = Buffer()
  out.write_bytesview(h1.send(Response(head))[:])
  if !reply.body.is_empty() {
    out.write_bytesview(h1.send(Data(reply.body))[:])
  }
  out.write_bytesview(h1.send(End([]))[:])
  out.to_bytes()
}

///|
async fn Session::http1(self : Session) -> Unit {
  let h1 = @http1.Conn::new(Server)
  let mut request : @moonasgi.HttpScope? = None
  let body = Buffer()
  async fn reject(status : Int32) -> Unit {
    self.wire.write(
      response_bytes(h1, { status, fields: [], body: b"", }, keep_alive=false),
    )
  }
  for ;; {
    let event = h1.next() catch { err => return reject(err.status()) }
    match event {
      NeedData => {
        guard self.wire.read() is Some(bytes) else { return }
        h1.receive(bytes[:])
      }
      Request(req) => {
        guard req.target.has_prefix("/") ||
          (req.verb == "OPTIONS" && req.target == "*") else {
          return reject(400)
        }
        // Reject an oversized declared body before inviting the client
        // to send it. Check actual chunks too when the length is unknown.
        if req.body is Sized(n) && n > max_body {
          return reject(413)
        }
        if req.expects {
          self.wire.write(h1.send(Informational(@http1.Response::of(100))))
        }
        request = Some(http1_scope(req))
      }
      Data(bytes) => {
        if bytes.length() > max_body - body.length() {
          return reject(413)
        }
        body.write_bytesview(bytes[:])
      }
      End(_) => {
        guard request is Some(scope) else { fail("missing HTTP/1 request") }
        // Dispatch one complete request through the common ASGI middleware.
        // A policy response uses the same HTTP framing as an app response.
        let reply = self.respond(scope, body.to_bytes())
        self.wire.write(response_bytes(h1, reply))
        // Keep the TLS session and its fingerprint. Reset only the HTTP
        // message state when both peers can start the next request.
        guard h1.ours() is Done && h1.theirs() is Done else { return }
        h1.start_next()
        request = None
        body.reset()
      }
      _ => return
    }
  }
}
