///|
fn bench_ext(code : Int32, data : Bytes) -> @ext.Ext {
  { kind: @ext.Kind::of(code), data, }
}

///|
let bench_hello : @msg.Hello = {
  version: 0x0303,
  random: Bytes::make(32, b'\x00'),
  session_id: b"",
  cookie: b"",
  suites: [
    0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
    0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
  ],
  compression: b"\x00",
  extensions: [
    bench_ext(0x001b, b""),
    bench_ext(0, b"\x00\x0e\x00\x00\x0bexample.com"),
    bench_ext(0x0033, b""),
    bench_ext(16, b"\x00\x03\x02h2"),
    bench_ext(0x4469, b""),
    bench_ext(0x0017, b""),
    bench_ext(0x002d, b""),
    bench_ext(
      13, b"\x00\x10\x04\x03\x08\x04\x04\x01\x05\x03\x08\x05\x05\x01\x08\x06\x06\x01",
    ),
    bench_ext(5, b""),
    bench_ext(0x0023, b""),
    bench_ext(0x0012, b""),
    bench_ext(43, b"\x02\x03\x04"),
    bench_ext(0xff01, b""),
    bench_ext(11, b"\x01\x00"),
    bench_ext(10, b"\x00\x02\x00\x1d"),
    bench_ext(0x0015, b""),
  ],
}

///|
let bench_frame : Bytes = @msg.hello(bench_hello)

///|
let bench_body : Bytes = bench_frame[4:].to_owned()

///|
let bench_record : Bytes = {
  let len = bench_frame.length()
  b"\x16\x03\x01" +
  Bytes::from_array([((len >> 8) & 0xff).to_byte(), (len & 0xff).to_byte()]) +
  bench_frame
}

///|
let bench_http : Bytes = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"

///|
test "bench fingerprint TLS 1.3" (it : @bench.T) {
  it.bench(name="fingerprint", fn() {
    let out = @moontlsfp.fingerprint(bench_hello).ja4 catch { _ => "" }
    it.keep(out)
  })
}

///|
test "bench scan_client_hello_body TLS 1.3" (it : @bench.T) {
  it.bench(name="scan_body", fn() {
    let out = @moontlsfp.scan_client_hello_body(bench_body[:]) catch {
      _ => None
    }
    it.keep(out)
  })
}

///|
test "bench stream single record TLS 1.3" (it : @bench.T) {
  it.bench(name="stream_single", fn() {
    let stream = @moontlsfp.ClientHelloStream::new()
    it.keep(stream.push(bench_record[:]))
  })
}

///|
test "bench stream fragmented 17B chunks TLS 1.3" (it : @bench.T) {
  it.bench(name="stream_frag_17b", fn() {
    let stream = @moontlsfp.ClientHelloStream::new()
    let mut pos = 0
    while pos < bench_record.length() {
      let end = (pos + 17).min(bench_record.length())
      ignore(stream.push(bench_record[pos:end]))
      pos = end
    }
    it.keep(stream.finish())
  })
}

///|
test "bench stream reject plaintext HTTP" (it : @bench.T) {
  it.bench(name="stream_reject_http", fn() {
    let stream = @moontlsfp.ClientHelloStream::new()
    it.keep(stream.push(bench_http[:]))
  })
}

///|
test "bench server_name TLS 1.3" (it : @bench.T) {
  it.bench(name="server_name", fn() {
    it.keep(@moontlsfp.server_name(bench_hello))
  })
}
