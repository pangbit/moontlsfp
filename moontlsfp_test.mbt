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
  assert_eq(
    direct.ja4_raw,
    "t13d1516h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01_0403,0804,0401,0503,0805,0501,0806,0601",
  )
  assert_eq(direct.ja4_o, "t13d1516h2_acb858a92679_18f69afefd3d")
  assert_eq(
    direct.ja4_ro,
    "t13d1516h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_001b,0000,0033,0010,4469,0017,002d,000d,0005,0023,0012,002b,ff01,000b,000a,0015_0403,0804,0401,0503,0805,0501,0806,0601",
  )
  assert_eq(
    direct.ja3n_raw,
    "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,0-5-10-11-13-16-18-21-23-27-35-43-45-51-17513-65281,29,0",
  )
  assert_eq(direct.ja3n, "7a76de4472cb10972bf632e8feabb8a1")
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
fn check_invalid_extension(code : Int32, data : Bytes) -> Unit raise {
  let h = hello([0x1301], [extension(code, data)])
  let expected = try @moontlsfp.fingerprint(h) catch {
    InvalidExtension(id) as err => {
      assert_eq(id, code)
      err
    }
    _ => fail("expected InvalidExtension")
  } noraise {
    _ => fail("accepted malformed extension \{code}")
  }
  let message = @msg.hello(h)
  try @moontlsfp.scan_client_hello_body(message[4:]) catch {
    err => assert_eq(err, expected)
  } noraise {
    _ => fail("expected InvalidExtension from the body decoder")
  }
  let stream = @moontlsfp.ClientHelloStream::new()
  let rejected = @moontlsfp.Rejected(@moontlsfp.MalformedHello)
  assert_eq(stream.push(record(message[:])[:]), rejected)
  assert_eq(stream.finish(), rejected)
}

///|
test "duplicate extension types produce no fingerprint on any input path" {
  for code in [43, 0x1234, 0xaaaa] {
    let h = hello([0x1301], [
      extension(code, b"\x02\x03\x04"),
      extension(11, b"\x01\x00"),
      extension(code, b"\x02\x03\x03"),
    ])
    try @moontlsfp.fingerprint(h) catch {
      InvalidExtension(id) => assert_eq(id, code)
      _ => fail("expected InvalidExtension")
    } noraise {
      _ => fail("accepted duplicate extension \{code}")
    }
    let message = @msg.hello(h)
    assert_eq(@moontlsfp.scan_client_hello_body(message[4:]), None)
    assert_eq(
      @moontlsfp.ClientHelloStream::new().push(record(message[:])[:]),
      @moontlsfp.Rejected(@moontlsfp.MalformedHello),
    )
  }
}

///|
test "typed TLS identifiers must fit the two bytes used on the wire" {
  let base = hello([0, 0xffff], [extension(0xffff, b"")])
  assert_eq(@moontlsfp.fingerprint(base).ja4_raw, "t12i020100_0000,ffff_ffff")
  for code in [-1, 0x10000, 0x11301] {
    try @moontlsfp.fingerprint(hello([0x1301, code], [])) catch {
      InvalidCipherSuite(id) => assert_eq(id, code)
      _ => fail("expected InvalidCipherSuite")
    } noraise {
      _ => fail("accepted invalid suite \{code}")
    }
    try @moontlsfp.fingerprint({ ..base, version: code, }) catch {
      InvalidVersion(id) => assert_eq(id, code)
      _ => fail("expected InvalidVersion")
    } noraise {
      _ => fail("accepted invalid version \{code}")
    }
    try @moontlsfp.fingerprint(hello([0x1301], [extension(code, b"")])) catch {
      InvalidExtension(id) => assert_eq(id, code)
      _ => fail("expected InvalidExtension")
    } noraise {
      _ => fail("accepted invalid extension \{code}")
    }
  }
}

///|
test "extension vectors must contain at least one complete code" {
  check_invalid_extension(10, b"\x00")
  check_invalid_extension(10, b"\x00\x04\x00\x1d")
  check_invalid_extension(10, b"\x00\x00")
  check_invalid_extension(11, b"\x00")
  check_invalid_extension(13, b"\x00\x00")
  check_invalid_extension(43, b"\x00")
  check_invalid_extension(43, b"\x01\x03")
}

///|
test "ALPN checks the entire list for malformed names" {
  check_invalid_extension(16, b"\x00\x03\x01x")
  check_invalid_extension(16, b"\x00\x05\x02h2\x02x")
  check_invalid_extension(16, b"\x00\x04\x02h2\x00")
  check_invalid_extension(16, b"\x00\x02\x00\x01")
  check_invalid_extension(16, b"\x00\x02\x02h")
}

///|
test "JA4 uses only the first ALPN name and preserves the empty fallback" {
  for
    (data, suffix) in [
      (b"\x00\x00", "00"),
      (b"\x00\x04\x00\x02h2", "00"),
      (b"\x00\x05\x01x\x02h2", "xx"),
      (b"\x00\x0c\x02h2\x08http/1.1", "h2"),
    ] {
    let f = @moontlsfp.fingerprint(hello([0x1301], [extension(16, data)]))
    assert_eq(f.ja4_raw, "t12i0101\{suffix}_1301_")
  }
}

///|
test "JA4 sorting leaves caller arrays and JA3 wire order intact" {
  let h = hello([0x1302, 0x1301], [
    extension(43, b"\x06\x03\x03\xfa\xfa\x03\x04"),
    extension(11, b"\x01\x00"),
  ])
  let f = @moontlsfp.fingerprint(h)
  assert_eq(f.ja3_raw, "771,4866-4865,43-11,,0")
  assert_eq(f.ja3n_raw, "771,4866-4865,11-43,,0")
  assert_eq(f.ja4_raw, "t13i020200_1301,1302_000b,002b")
  assert_eq(f.ja4_ro, "t13i020200_1302,1301_002b,000b")
  assert_eq(@moontlsfp.fingerprint(h), f)
  assert_eq(h.suites, [0x1302, 0x1301])
}

///|
test "JA4 legacy and unknown versions use the specified two-character codes" {
  let base = hello([0x009c], [])
  for
    (version, name) in [
      (0x0002, "s2"),
      (0x0300, "s3"),
      (0x0301, "10"),
      (0x0302, "11"),
      (0x0303, "12"),
      (0x1234, "00"),
    ] {
    let f = @moontlsfp.fingerprint({ ..base, version, })
    assert_eq(f.ja4_raw, "t\{name}i010000_009c_")
  }
}

///|
test "JA4 maps the highest non-GREASE supported version even when unknown" {
  for
    (data, name) in [
      (b"\x04\x03\x04\x7f\x1c", "00"),
      (b"\x04\x7f\x1c\x03\x04", "00"),
      (b"\x04\x03\x05\x03\x04", "00"),
      (b"\x04\x01\x01\x03\x04", "13"),
      (b"\x04\xfa\xfa\x03\x04", "13"),
      (b"\x02\xfa\xfa", "00"),
      (b"\x02\x00\x00", "00"),
    ] {
    let f = @moontlsfp.fingerprint(hello([0x1301], [extension(43, data)]))
    assert_eq(f.ja4_raw, "t\{name}i010100_1301_002b")
    assert_eq(f.ja4, "t\{name}i010100_0f2cb44170f4_b9a491fefe05")
  }
}

///|
test "JA4 caps counts without truncating the list and omits GREASE-only lists" {
  let suites = Array::makei(100, i => i)
  let many = @moontlsfp.fingerprint(
    hello(suites, [extension(43, b"\x02\x03\x02")]),
  )
  assert_true(many.ja4_raw.has_prefix("t11i990100_0000,0001,"))
  assert_true(many.ja4_raw.has_suffix(",0063_002b"))
  let grease = @moontlsfp.fingerprint(
    hello([0xaaaa], [extension(43, b"\x02\xfa\xfa")]),
  )
  assert_eq(grease.ja4_raw, "t00i000100__002b")
  assert_true(grease.ja4.has_prefix("t00i000100_000000000000_"))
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
  for i in 0..<wire.length() {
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
test "an alert interrupting a ClientHello is a malformed record sequence" {
  let alert = b"\x15\x03\x03\x00\x02\x02\x28"
  assert_eq(
    @moontlsfp.ClientHelloStream::new().push(alert[:]),
    @moontlsfp.Rejected(@moontlsfp.NotClientHello),
  )
  let frame = @msg.hello(hello([0x1301], []))
  let rejected = @moontlsfp.Rejected(@moontlsfp.MalformedRecord)
  for split in [1, 4, 9] {
    let stream = @moontlsfp.ClientHelloStream::new()
    assert_eq(stream.push(record(frame[:split])[:]), @moontlsfp.NeedMore)
    assert_eq(stream.push(alert[:4]), @moontlsfp.NeedMore)
    assert_eq(stream.push(alert[4:]), rejected)
    assert_eq(stream.finish(), rejected)
  }
}

///|
test "fragmented handshake ignores trailing messages but waits for its last record" {
  let h = hello([0x1301], [extension(21, Bytes::make(17000, b'\x00'))])
  let frame = @msg.hello(h)
  let wire = record(frame[:1]) +
    record(frame[1:4]) +
    record(frame[4:16388]) +
    record((frame[16388:].to_owned() + @msg.hello(hello([0x1302], [])))[:])
  let expected = @moontlsfp.Found(@moontlsfp.fingerprint(h))
  let stream = @moontlsfp.ClientHelloStream::new()
  assert_eq(stream.push(wire[:]), expected)
  let split = @moontlsfp.ClientHelloStream::new()
  let last = wire.length() - 1
  for i in 0..<last {
    assert_eq(split.push(wire[i:i + 1]), @moontlsfp.NeedMore)
  }
  assert_eq(split.push(wire[last:]), expected)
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
test "the 256 KiB limit applies to the declared body without its handshake header" {
  let at_limit = @moontlsfp.ClientHelloStream::new()
  assert_eq(
    at_limit.push(record(b"\x01\x04\x00\x00"[:])[:]),
    @moontlsfp.NeedMore,
  )
  assert_eq(at_limit.finish(), @moontlsfp.Rejected(@moontlsfp.Truncated))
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
test "distinguish a different handshake from a malformed ClientHello body" {
  let other = @moontlsfp.ClientHelloStream::new()
  assert_eq(
    other.push(record(b"\x02\x00\x00\x00"[:])[:]),
    @moontlsfp.Rejected(@moontlsfp.NotClientHello),
  )
  let malformed = @moontlsfp.ClientHelloStream::new()
  assert_eq(
    malformed.push(record(b"\x01\x00\x00\x00"[:])[:]),
    @moontlsfp.Rejected(@moontlsfp.MalformedHello),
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

///|
fn sni(entries : Array[(Int32, Bytes)]) -> @ext.Ext {
  let list : Array[Byte] = []
  for entry in entries {
    let (kind, name) = entry
    list.push(kind.to_byte())
    list.push((name.length() >> 8).to_byte())
    list.push((name.length() & 255).to_byte())
    for byte in name {
      list.push(byte)
    }
  }
  let data : Array[Byte] = [
    (list.length() >> 8).to_byte(),
    (list.length() & 255).to_byte(),
  ]
  data.append(list)
  extension(0, Bytes::from_array(data[:]))
}

///|
test "the stream exposes the decoded ClientHello only after Found" {
  let h = hello([0x1301, 0x1302], [
    sni([(0, b"example.com")]),
    extension(16, b"\x00\x0c\x02h2\x08http/1.1"),
  ])
  let wire = record(@msg.hello(h)[:])
  let stream = @moontlsfp.ClientHelloStream::new()
  assert_eq(stream.hello(), None)
  assert_eq(stream.push(wire[:10]), @moontlsfp.NeedMore)
  assert_eq(stream.hello(), None)
  assert_eq(stream.push(wire[10:]), @moontlsfp.Found(@moontlsfp.fingerprint(h)))
  assert_eq(stream.hello(), Some(h))
  assert_eq(stream.hello().bind(@moontlsfp.server_name), Some("example.com"))
  let alpn = stream
    .hello()
    .bind(v => @ext.find(v.extensions, Alpn))
    .bind(e => @ext.read_protocols(e.data[:]))
  assert_eq(alpn, Some(["h2", "http/1.1"]))
  // Later messages and finish() keep the first result and its Hello.
  assert_eq(stream.push(wire[:]), @moontlsfp.Found(@moontlsfp.fingerprint(h)))
  assert_eq(stream.finish(), @moontlsfp.Found(@moontlsfp.fingerprint(h)))
  assert_eq(stream.hello(), Some(h))
}

///|
test "rejected streams expose no ClientHello" {
  let bad = hello([0x1301], [extension(10, b"\x00\x00")])
  let malformed = @moontlsfp.ClientHelloStream::new()
  assert_eq(
    malformed.push(record(@msg.hello(bad)[:])[:]),
    @moontlsfp.Rejected(@moontlsfp.MalformedHello),
  )
  assert_eq(malformed.hello(), None)
  let truncated = @moontlsfp.ClientHelloStream::new()
  let wire = record(@msg.hello(hello([0x1301], []))[:])
  assert_eq(truncated.push(wire[:wire.length() - 1]), @moontlsfp.NeedMore)
  assert_eq(truncated.finish(), @moontlsfp.Rejected(@moontlsfp.Truncated))
  assert_eq(truncated.hello(), None)
}

///|
test "server_name returns the single host_name entry" {
  assert_eq(@moontlsfp.server_name(hello([0x1301], [])), None)
  assert_eq(
    @moontlsfp.server_name(hello([0x1301], [sni([(0, b"Example.COM")])])),
    Some("Example.COM"),
  )
  // Unknown name types are skipped, before or after the host name.
  assert_eq(
    @moontlsfp.server_name(
      hello([0x1301], [sni([(7, b"\xff\x00"), (0, b"a.test"), (9, b"x")])]),
    ),
    Some("a.test"),
  )
  assert_eq(
    @moontlsfp.server_name(hello([0x1301], [sni([(7, b"other")])])),
    None,
  )
}

///|
test "server_name rejects malformed or ambiguous host names" {
  let cases : Array[Bytes] = [
    b"", // no list length
     b"\x00", // short list length
     b"\x00\x00", // empty list
     b"\x00\x05\x00\x00\x03ab", // name overruns the list
     b"\x00\x05\x00\x00\x01a", // list length exceeds the data
     b"\x00\x02\x00\x00", // truncated entry header
     b"\x00\x03\x00\x00\x00", // empty name
     b"\x00\x04\x00\x00\x01a\x00", // trailing byte beyond list length
     b"\x00\x06\x00\x00\x01a\x07\x00", // valid host_name followed by truncated entry
  ]
  for data in cases {
    assert_eq(
      @moontlsfp.server_name(hello([0x1301], [extension(0, data)])),
      None,
    )
  }
  for name in [b"a b", b"caf\xc3\xa9", b"a\x00", b"\x7f"] {
    assert_eq(@moontlsfp.server_name(hello([0x1301], [sni([(0, name)])])), None)
  }
  assert_eq(
    @moontlsfp.server_name(
      hello([0x1301], [sni([(0, b"a.test"), (0, b"b.test")])]),
    ),
    None,
  )
  assert_eq(
    @moontlsfp.server_name(
      hello([0x1301], [sni([(0, b"a.test")]), sni([(0, b"b.test")])]),
    ),
    None,
  )
}

///|
test "a custom body limit applies to the declared length" {
  let at_limit = @moontlsfp.ClientHelloStream::new(max_body_size=64)
  assert_eq(
    at_limit.push(record(b"\x01\x00\x00\x40"[:])[:]),
    @moontlsfp.NeedMore,
  )
  let over = @moontlsfp.ClientHelloStream::new(max_body_size=64)
  assert_eq(
    over.push(record(b"\x01\x00\x00\x41"[:])[:]),
    @moontlsfp.Rejected(@moontlsfp.LimitExceeded),
  )
  assert_eq(over.hello(), None)
  // A raised limit accepts declarations above the 256 KiB default.
  let raised = @moontlsfp.ClientHelloStream::new(max_body_size=512 * 1024)
  assert_eq(raised.push(record(b"\x01\x04\x00\x01"[:])[:]), @moontlsfp.NeedMore)
  // A real ClientHello is rejected when it exceeds a small limit.
  let h = hello([0x1301], [sni([(0, b"example.com")])])
  let frame = @msg.hello(h)
  let size = frame.length() - 4
  let exact = @moontlsfp.ClientHelloStream::new(max_body_size=size)
  assert_eq(
    exact.push(record(frame[:])[:]),
    @moontlsfp.Found(@moontlsfp.fingerprint(h)),
  )
  let short = @moontlsfp.ClientHelloStream::new(max_body_size=size - 1)
  assert_eq(
    short.push(record(frame[:])[:]),
    @moontlsfp.Rejected(@moontlsfp.LimitExceeded),
  )
  let zero_ok = @moontlsfp.ClientHelloStream::new(max_body_size=0)
  assert_eq(
    zero_ok.push(record(b"\x01\x00\x00\x00"[:])[:]),
    @moontlsfp.Rejected(@moontlsfp.MalformedHello),
  )
  let zero_over = @moontlsfp.ClientHelloStream::new(max_body_size=0)
  assert_eq(
    zero_over.push(record(b"\x01\x00\x00\x01"[:])[:]),
    @moontlsfp.Rejected(@moontlsfp.LimitExceeded),
  )
}

///|
test "panic a negative body limit aborts" {
  ignore(@moontlsfp.ClientHelloStream::new(max_body_size=-1))
}

///|
test "JA3N sorts extensions numerically while keeping other fields in wire order" {
  let h1 = hello([0x1301, 0x1a1a, 0x1302], [
    extension(51, b""),
    extension(10, b"\x00\x04\x00\x1d\x00\x17"),
    extension(0x0a0a, b""),
    extension(5, b""),
    extension(65281, b""),
    extension(0, b""),
    extension(16, b"\x00\x03\x02h2"),
  ])
  let f1 = @moontlsfp.fingerprint(h1)
  assert_eq(f1.ja3n_raw, "771,4865-4866,0-5-10-16-51-65281,29-23,")
  assert_eq(f1.ja3n, "1855cd564a04c597af3236d67cfd7b27")
  let h2 = hello([0x1301, 0x1302], [
    extension(0, b""),
    extension(5, b""),
    extension(10, b"\x00\x04\x00\x1d\x00\x17"),
    extension(16, b"\x00\x03\x02h2"),
    extension(51, b""),
    extension(65281, b""),
  ])
  let f2 = @moontlsfp.fingerprint(h2)
  assert_not_eq(f2.ja3, f1.ja3)
  assert_eq(f2.ja3n, f1.ja3n)
  assert_eq(f2.ja3n_raw, f1.ja3n_raw)
  assert_eq(f2.ja3n, f2.ja3)
  assert_eq(f2.ja3n_raw, f2.ja3_raw)
  let h3 = hello([0x1302, 0x1301], h1.extensions)
  let f3 = @moontlsfp.fingerprint(h3)
  assert_not_eq(f3.ja3n, f1.ja3n)
  assert_eq(f3.ja4, f1.ja4)
  let h4 = hello([0x1301, 0x1302], [
    extension(51, b""),
    extension(10, b"\x00\x04\x00\x17\x00\x1d"),
    extension(5, b""),
    extension(65281, b""),
    extension(0, b""),
    extension(16, b"\x00\x03\x02h2"),
  ])
  assert_not_eq(@moontlsfp.fingerprint(h4).ja3n, f1.ja3n)
  let empty = @moontlsfp.fingerprint(hello([0x1301], []))
  assert_eq(empty.ja3n, empty.ja3)
  assert_eq(empty.ja3n_raw, empty.ja3_raw)
}

///|
test "JA4_o and JA4_ro retain wire order including SNI and ALPN" {
  let h1 = hello([0x1302, 0x2a2a, 0x1301], [
    extension(0x0a0a, b""),
    extension(0, b""),
    extension(16, b"\x00\x03\x02h2"),
  ])
  let f1 = @moontlsfp.fingerprint(h1)
  assert_eq(f1.ja4, "t12d0202h2_62ed6f6ca7ad_000000000000")
  assert_eq(f1.ja4_raw, "t12d0202h2_1301,1302_")
  assert_eq(f1.ja4_o, "t12d0202h2_dab8922e3c39_a2cf1a00988d")
  assert_eq(f1.ja4_ro, "t12d0202h2_1302,1301_0000,0010")
  let h2 = hello([0x1302, 0x1301], [
    extension(16, b"\x00\x03\x02h2"),
    extension(0, b""),
  ])
  let f2 = @moontlsfp.fingerprint(h2)
  assert_eq(f2.ja4, f1.ja4)
  assert_eq(f2.ja4_raw, f1.ja4_raw)
  assert_eq(f2.ja4_o, "t12d0202h2_dab8922e3c39_3a8af68509fa")
  assert_eq(f2.ja4_ro, "t12d0202h2_1302,1301_0010,0000")
  let grease = @moontlsfp.fingerprint(hello([0x1a1a], [extension(0x0a0a, b"")]))
  assert_eq(grease.ja4, "t12i000000_000000000000_000000000000")
  assert_eq(grease.ja4_o, grease.ja4)
  assert_eq(grease.ja4_ro, grease.ja4_raw)
  let grease_sig = @moontlsfp.fingerprint(
    hello([0x1301], [extension(13, b"\x00\x02\x0a\x0a")]),
  )
  assert_eq(grease_sig.ja4_raw, "t12i010100_1301_000d")
  assert_eq(grease_sig.ja4_ro, "t12i010100_1301_000d")
}
