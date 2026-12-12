///|
fn extension(code : Int32, data : Bytes) -> @ext.Ext {
  { kind: @ext.Kind::of(code), data, }
}

///|
fn hello(suites : Array[Int32], extensions : Array[@ext.Ext]) -> @msg.Hello {
  {
    version: 0x0303,
    random: b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    session_id: b"",
    cookie: b"",
    suites,
    compression: b"\x00",
    extensions,
  }
}

///|
test "JA3 retains wire order and omits GREASE" {
  let h = hello([0x1301, 0x1a1a, 0x1302], [
    extension(10, b"\x00\x06\x00\x1d\x2a\x2a\x00\x17"),
    extension(0x0a0a, b""),
    extension(11, b"\x01\x00"),
  ])
  let f = @moontlsfp.fingerprint(h)
  assert_eq(f.ja3_raw, "771,4865-4866,10-11,29-23,0")
  assert_eq(f.ja3, "8150a3a1f3293b354572405efc20ad75")
}

///|
test "published FoxIO JA4 worked example" {
  let h = hello(
    [
      0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
      0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
    ],
    [
      extension(0x001b, b""),
      extension(0, b""),
      extension(0x0033, b""),
      extension(16, b"\x00\x03\x02h2"),
      extension(0x4469, b""),
      extension(0x0017, b""),
      extension(0x002d, b""),
      extension(
        13, b"\x00\x10\x04\x03\x08\x04\x04\x01\x05\x03\x08\x05\x05\x01\x08\x06\x06\x01",
      ),
      extension(5, b""),
      extension(0x0023, b""),
      extension(0x0012, b""),
      extension(43, b"\x02\x03\x04"),
      extension(0xff01, b""),
      extension(11, b"\x01\x00"),
      extension(10, b"\x00\x02\x00\x1d"),
      extension(0x0015, b""),
    ],
  )
  let direct = @moontlsfp.fingerprint(h)
  assert_eq(direct.ja4, "t13d1516h2_8daaf6152771_e5627efa2ab1")
  assert_true(direct.ja4_raw.contains("0005,000a,000b,000d"))
}

///|
test "byte and typed entry points agree on a complete synthetic handshake" {
  let h = hello([0x1301], [])
  let framed = @msg.hello(h)
  let body = @msg.unframe(framed[:]).unwrap().1
  assert_eq(
    @moontlsfp.scan_client_hello_body(body[:]),
    Some(@moontlsfp.fingerprint(h)),
  )
}

///|
// Deliberately synthetic. Without supported_versions, JA4 uses the legacy
// version even when the only cipher suite is from TLS 1.3.
test "synthetic Hello without extensions uses its legacy version" {
  let f = @moontlsfp.fingerprint(hello([0x1301], []))
  assert_eq(f.ja3, "ea1e247991e541e39bf918cb7cfa5139")
  assert_eq(f.ja4, "t12i010000_0f2cb44170f4_000000000000")
}

///|
test "truncated ClientHello has no result" {
  assert_eq(@moontlsfp.scan_client_hello_body(b"\x03\x03"[:]), None)
}

///|
test "malformed relevant extension fails without a fingerprint" {
  let h = hello([0x1301], [extension(10, b"\x00\x04\x00\x1d")])
  let rejected = try {
    ignore(@moontlsfp.fingerprint(h))
    false
  } catch {
    InvalidExtension(10) => true
    _ => false
  }
  assert_true(rejected)
}

///|
fn record(body : BytesView) -> Bytes {
  let out : Array[Byte] = [
    b'\x16',
    b'\x03',
    b'\x01',
    (body.length() >> 8).to_byte(),
    (body.length() & 255).to_byte(),
  ]
  for byte in body {
    out.push(byte)
  }
  Bytes::from_array(out[:])
}

///|
test "all split positions of the same TLS record are equivalent" {
  let h = hello([0x1301], [])
  let wire = record(@msg.hello(h)[:])
  let expected = @moontlsfp.Found(@moontlsfp.fingerprint(h))
  for i = 0; i < wire.length(); i = i + 1 {
    let stream = @moontlsfp.ClientHelloStream::new()
    assert_eq(stream.push(wire[:i]), @moontlsfp.NeedMore)
    assert_eq(stream.push(wire[i:]), expected)
    assert_eq(stream.finish(), expected)
  }
}

///|
test "handshake header and body can cross different TLS records" {
  let h = hello([0x1301, 0x1302], [extension(16, b"\x00\x03\x02h2")])
  let frame = @msg.hello(h)
  let stream = @moontlsfp.ClientHelloStream::new()
  assert_eq(stream.push(record(frame[:2])[:]), @moontlsfp.NeedMore)
  assert_eq(stream.push(record(frame[2:9])[:]), @moontlsfp.NeedMore)
  assert_eq(
    stream.push(record(frame[9:])[:]),
    @moontlsfp.Found(@moontlsfp.fingerprint(h)),
  )
}

///|
test "truncated terminal TLS record does not emit a fingerprint" {
  let h = hello([0x1301], [])
  let frame = @msg.hello(h) + b"\x01"
  let wire = record(frame[:])
  let stream = @moontlsfp.ClientHelloStream::new()
  assert_eq(stream.push(wire[:wire.length() - 1]), @moontlsfp.NeedMore)
  assert_eq(stream.finish(), @moontlsfp.Rejected(@moontlsfp.Truncated))
  assert_eq(stream.push(b"\x01"[:]), @moontlsfp.Rejected(@moontlsfp.Truncated))
}

///|
test "only the first ClientHello is reported" {
  let first = hello([0x1301], [])
  let second = hello([0x1302], [])
  let stream = @moontlsfp.ClientHelloStream::new()
  let expected = @moontlsfp.Found(@moontlsfp.fingerprint(first))
  assert_eq(stream.push(record(@msg.hello(first)[:])[:]), expected)
  assert_eq(stream.push(record(@msg.hello(second)[:])[:]), expected)
}

///|
test "refuse oversized handshake before allocating its declared body" {
  let stream = @moontlsfp.ClientHelloStream::new()
  assert_eq(
    stream.push(record(b"\x01\x04\x00\x01"[:])[:]),
    @moontlsfp.Rejected(@moontlsfp.LimitExceeded),
  )
}

///|
test "refuse unexpected or oversized record headers" {
  let s1 = @moontlsfp.ClientHelloStream::new()
  assert_eq(
    s1.push(b"\x17\x03\x03\x00\x01"[:]),
    @moontlsfp.Rejected(@moontlsfp.NotClientHello),
  )
  let s2 = @moontlsfp.ClientHelloStream::new()
  assert_eq(
    s2.push(b"\x16\x03\x03\x40\x01"[:]),
    @moontlsfp.Rejected(@moontlsfp.MalformedRecord),
  )
}

///|
test "JA4 omits GREASE signatures without sorting the remaining IDs" {
  let without = @moontlsfp.fingerprint(
    hello([0x1301], [extension(13, b"\x00\x06\x04\x03\x08\x04\x04\x01")]),
  )
  let with_grease = @moontlsfp.fingerprint(
    hello([0x1301], [extension(13, b"\x00\x08\x04\x03\x0a\x0a\x08\x04\x04\x01")]),
  )
  assert_eq(with_grease, without)
  assert_true(with_grease.ja4_raw.has_suffix("_0403,0804,0401"))
}

///|
test "JA4 uses hexadecimal endpoint digits when ALPN starts with a space" {
  let f = @moontlsfp.fingerprint(
    hello([0x1301], [extension(16, b"\x00\x03\x02 a")]),
  )
  assert_true(f.ja4_raw.has_prefix("t12i010121_"))
  assert_true(f.ja4.has_prefix("t12i010121_"))
}
