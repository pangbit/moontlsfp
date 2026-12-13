///|
priv struct Session {
  wire : @transport.Tls
  fingerprint : @fp.Fingerprints?
  app : @moonasgi.AsgiApp
}

///|
/// Bound record framing as well as the observer's 256 KiB handshake body.
async fn observe(sock : @socket.Tcp) -> @fp.Observation {
  // A ClientHello may span records. Count the headers too, since the
  // socket has to retain the entire prefix until we decide to accept it.
  let limit = 320 * 1024
  let observer = @fp.ClientHelloStream::new()
  for seen = 0; seen < limit; {
    // Peeking leaves byte zero in the socket. Wait for at least one new
    // byte, then push only the unseen suffix in wire order.
    let pending = sock.peek_at_least(seen + 1) catch {
      UnexpectedEof => return observer.finish()
      err => raise err
    }
    let end = pending.length().min(limit)
    guard end > seen else { return observer.finish() }
    match observer.push(pending[seen:end]) {
      NeedMore => continue end
      result => return result
    }
  } nobreak {
    Rejected(LimitExceeded)
  }
}

///|
async fn negotiate(
  sock : @socket.Tcp,
  config : @tls.Server,
  policy : Policy,
  app : @moonasgi.AsgiApp,
) -> Session? {
  // L4 decision. Returning None ends the connection before any TLS reply.
  // A permitted observation failure leaves only the fingerprint absent.
  // Truncation always ends the connection, even with fail-open enabled.
  let fingerprint = match observe(sock) {
    Found(f) if !policy.denies(f) => Some(f)
    Rejected(Truncated) => return None
    Rejected(_) if !policy.fail_closed_on_rejected => None
    _ => return None
  }
  // No TLS state or output before the decision. read() still sees byte zero.
  let conn = @tls.Conn::server(
    { ..config, alpn: ["h2", "http/1.1"], },
    rand=@transport.entropy,
  )
  let wire : @transport.Tls = { sock, conn, }
  guard wire.handshake() else { return None }
  // One fingerprint belongs to the connection. The wrapped app evaluates
  // the HTTP policy again for each request or HTTP/2 stream.
  Some({ wire, fingerprint, app: policy.middleware(app), })
}

///|
/// Own one accepted TCP socket. A single deadline covers both the peek and TLS.
/// Return normally on early EOF, policy denial or timeout. I/O and TLS errors
/// propagate to the acceptor after the socket has been closed.
pub async fn serve(
  sock : @socket.Tcp,
  config : @tls.Server,
  policy : Policy,
  app : @moonasgi.AsgiApp,
  handshake_timeout_ms~ : Int32 = 5000,
) -> Unit {
  defer sock.close()
  // The outer option represents the deadline, the inner one admission.
  // Either failure runs the same deferred close.
  guard @async.with_timeout_opt(handshake_timeout_ms, () => {
      negotiate(sock, config, policy, app)
    })
    is Some(Some(session)) else {
    return
  }
  // Only after TLS succeeds can ALPN select an HTTP parser. The HTTP
  // deadline covers all requests on this connection.
  ignore(
    @async.with_timeout_opt(30000, () => {
      match session.wire.conn.alpn() {
        Some("h2") => session.http2()
        Some("http/1.1") | None => session.http1()
        _ => fail("unsupported ALPN")
      }
      session.wire.finish()
    }),
  )
}
