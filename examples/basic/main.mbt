///|
fn main {
  let hello : @msg.Hello = {
    version: 0x0303,
    random: b"",
    session_id: b"",
    cookie: b"",
    suites: [0x1301],
    compression: b"\x00",
    extensions: [],
  }
  let result = try! @fp.fingerprint(hello)
  println(result.ja3)
  println(result.ja4)
}
