///|
async fn demo_app(
  scope : @moonasgi.Scope,
  _receive : @moonasgi.Receive,
  send : @moonasgi.Send,
) -> Unit {
  guard scope is Http(http) else { fail("HTTP only") }
  // Only requests that pass middleware reach this app. Read the server's
  // per-request extension, even if the client supplied lookalike headers.
  let text = match @guard.fingerprint(http) {
    Some(f) => "ja3=\{f.ja3} ja4=\{f.ja4}"
    None => "fingerprint unavailable"
  }
  send(
    HttpResponseStart(
      status=200,
      headers=[("content-type", "text/plain")],
      trailers=false,
    ),
  )
  send(HttpResponseBody(body=@utf8.encode(text), more_body=false))
}

///|
async fn main {
  // 1. Validate the whole policy once, before opening a listener. A bad
  // ruleset must never silently turn into an empty denylist.
  let path = match @env.args() {
    [_] => "policy.example.json"
    [_, "--policy", file] => file
    _ => fail("usage: moon run . [-- --policy FILE]")
  }
  let policy = @guard.load_policy_file(path) catch {
    @guard.InvalidPolicy(message) => {
      println("Invalid policy: \{message}")
      @env.exit(2)
    }
    err => raise err
  }
  // 2. Keep the TLS connection the same while changing one HTTP input at
  // a time. The second probe changes the path, the third the User-Agent.
  let probes = [
    Probe("/public"),
    Probe("/admin"),
    Probe("/public", agent="Mozilla/5.0 Chrome/123"),
  ]
  // 3. Each ALPN offer starts a new connection. The sample rules block the
  // first at L4 and evaluate all three requests on each allowed connection.
  for alpn in [[], ["http/1.1"], ["h2"]] {
    let (f, pages) = exchange(policy, alpn, probes)
    let protocol = alpn.get(0).unwrap_or("no-ALPN")
    // 4. On early EOF only the client's own copy of the hello is available.
    // HTTP status codes, including policy denials, require a completed TLS session.
    match pages {
      None => println("\{protocol} EOF before ServerHello ja4=\{f.ja4}")
      Some(pages) =>
        for i, page in pages {
          println("\{protocol} \{probes[i].path} \{page.status} \{page.body}")
        }
    }
  }
}
