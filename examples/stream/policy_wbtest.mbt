///|
async test "only a matching JA4 closes the connection before ServerHello" {
  let denied : Set[String] = Set([])
  let alpn = ["h2", "http/1.1"]
  // 1. Establish that this exact offer can complete TLS without the rule.
  assert_true(try_client(denied, alpn~))
  // 2. Change only the policy. The loopback helper treats a partial TLS
  // reply followed by EOF as an error, so it cannot count as a clean block.
  denied.insert("t13d0909h2_f91f431d341e_77ae1405c601")
  assert_false(try_client(denied, alpn~))
  // 3. Keep the rule and change the offer. A complete handshake proves the
  // peek left the entire ClientHello available to the TLS server.
  assert_true(try_client(denied, alpn=["http/1.1"]))
}
