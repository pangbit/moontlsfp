///|
async test "only a matching JA4 closes the connection before ServerHello" {
  let denied : Set[String] = Set([])
  let alpn = ["h2", "http/1.1"]
  assert_true(try_client(denied, alpn~))
  denied.insert("t13d0909h2_f91f431d341e_77ae1405c601")
  assert_false(try_client(denied, alpn~))
  assert_true(try_client(denied, alpn=["http/1.1"]))
}
