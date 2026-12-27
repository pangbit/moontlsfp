///|
/// Invalid TLS identifiers or malformed fingerprint-relevant extension data.
#derive(Eq, Debug)
pub suberror FingerprintError {
  /// An extension type is out of range, repeated, or has malformed data.
  InvalidExtension(Int32)
  /// A cipher suite ID is outside the unsigned 16-bit range.
  InvalidCipherSuite(Int32)
  /// The ClientHello legacy version is outside the unsigned 16-bit range.
  InvalidVersion(Int32)
}

///|
/// Client-side TLS-over-TCP fingerprints and their canonical inputs.
#derive(Eq, Debug)
pub struct Fingerprints {
  /// Lowercase hexadecimal MD5 digest of `ja3_raw`.
  ja3 : String
  /// JA3 input with identifiers in wire order.
  ja3_raw : String
  /// Lowercase hexadecimal MD5 digest of `ja3n_raw`.
  ja3n : String
  /// JA3N input with non-GREASE extension IDs sorted numerically.
  ja3n_raw : String
  /// JA4 prefix and the two truncated hash fields (sorted ciphers and extensions).
  ja4 : String
  /// JA4_r: JA4 prefix and the unhashed sorted cipher and extension inputs.
  ja4_raw : String
  /// JA4_o: JA4 prefix and the two truncated hash fields in original wire order.
  ja4_o : String
  /// JA4_ro: JA4 prefix and the unhashed original-order cipher and extension
  /// inputs, including SNI (`0000`) and ALPN (`0010`).
  ja4_ro : String
}

///|
fn grease(value : Int32) -> Bool {
  let low = value & 0xff
  value >> 8 == low && (low & 15) == 10
}

///|
fn kept(values : Array[Int32]) -> Array[Int32] {
  values.filter(value => !grease(value))
}

///|
fn hex_digit(value : Int32) -> Char {
  (if value < 10 { 48 + value } else { 87 + value }).unsafe_to_char()
}

///|
fn hex_codes(values : Array[Int32]) -> String {
  let b = StringBuilder(capacity=values.length() * 5)
  for i, value in values {
    if i > 0 {
      b.write_char(',')
    }
    for shift = 12; shift >= 0; shift = shift - 4 {
      b.write_char(hex_digit((value >> shift) & 15))
    }
  }
  b.to_string()
}

///|
fn hex_bytes(value : Bytes, count : Int32) -> String {
  let b = StringBuilder(capacity=count * 2)
  for i in 0..<count {
    let n = value[i].to_int()
    b.write_char(hex_digit(n >> 4))
    b.write_char(hex_digit(n & 15))
  }
  b.to_string()
}

///|
fn write_dec_codes(b : StringBuilder, values : Array[Int32]) -> Unit {
  for i, value in values {
    if i > 0 {
      b.write_char('-')
    }
    b.write_object(value)
  }
}

///|
fn build_ja3_raw(
  ver_prefix : String,
  ext_ids : Array[Int32],
  suffix : String,
) -> String {
  let b = StringBuilder(
    capacity=ver_prefix.length() + ext_ids.length() * 4 + suffix.length(),
  )
  b.write_string(ver_prefix)
  write_dec_codes(b, ext_ids)
  b.write_string(suffix)
  b.to_string()
}

///|
fn short_sha(value : String) -> String {
  if value == "" {
    "000000000000"
  } else {
    hex_bytes(@sha2.hash(@utf8.encode(value)[:]), 6)
  }
}

///|
fn u16_at(bytes : Bytes, i : Int32) -> Int32 {
  (bytes[i].to_int() << 8) | bytes[i + 1].to_int()
}

///|
fn codes(
  extensions : Map[Int32, Bytes],
  code : Int32,
  prefix : Int32,
  width : Int32,
) -> Array[Int32] raise FingerprintError {
  guard extensions.get(code) is Some(bytes) else { return [] }
  if bytes.length() < prefix {
    raise InvalidExtension(code)
  }
  let n = if prefix == 1 { bytes[0].to_int() } else { u16_at(bytes, 0) }
  if n == 0 || n != bytes.length() - prefix || n % width != 0 {
    raise InvalidExtension(code)
  }
  let out : Array[Int32] = []
  for i = prefix; i < bytes.length(); i = i + width {
    out.push(if width == 1 { bytes[i].to_int() } else { u16_at(bytes, i) })
  }
  out
}

///|
fn ascii_alnum(n : Int32) -> Bool {
  (n >= 48 && n <= 57) || (n >= 65 && n <= 90) || (n >= 97 && n <= 122)
}

///|
fn alpn_first(data : Bytes?) -> String raise FingerprintError {
  guard data is Some(bytes) else { return "00" }
  if bytes.length() < 2 || u16_at(bytes, 0) != bytes.length() - 2 {
    raise InvalidExtension(16)
  }
  // Check every length before applying JA4's empty-list/empty-first fallback.
  for i = 2; i < bytes.length(); {
    let size = bytes[i].to_int()
    let next = i + 1 + size
    if next > bytes.length() || (i > 2 && size == 0) {
      raise InvalidExtension(16)
    }
    continue next
  }
  if bytes.length() == 2 || bytes[2].to_int() == 0 {
    return "00"
  }
  let end = 3 + bytes[2].to_int()
  let first = bytes[3].to_int()
  let last = bytes[end - 1].to_int()
  let out = StringBuilder()
  if ascii_alnum(first) && ascii_alnum(last) {
    out.write_char(first.unsafe_to_char())
    out.write_char(last.unsafe_to_char())
  } else {
    out.write_char(hex_digit(first >> 4))
    out.write_char(hex_digit(last & 15))
  }
  out.to_string()
}

///|
fn version_name(value : Int32) -> String {
  match value {
    0x0304 => "13"
    0x0303 => "12"
    0x0302 => "11"
    0x0301 => "10"
    0x0300 => "s3"
    0x0002 => "s2"
    _ => "00"
  }
}

///|
fn count2(count : Int32) -> String {
  if count >= 99 {
    "99"
  } else if count < 10 {
    "0\{count}"
  } else {
    count.to_string()
  }
}

///|
/// Compute the TCP-client profile from a parsed moontls ClientHello.
/// A fingerprint alone cannot establish client identity.
/// Manually supplied identifiers must fit in 16 bits and extension types must be unique.
/// JA4 uses the highest non-GREASE value in `supported_versions`. An unknown
/// maximum or a GREASE-only list yields `00`. Only an absent extension falls
/// back to `hello.version`.
///
/// ```mbt check
/// test {
///   let hello : @msg.Hello = {
///     version: 0x0303,
///     random: Bytes::make(32, b'\x00'),
///     session_id: b"",
///     cookie: b"",
///     suites: [0x009c],
///     compression: b"\x00",
///     extensions: [],
///   }
///   assert_eq(@moontlsfp.fingerprint(hello).ja4_raw, "t12i010000_009c_")
/// }
/// ```
pub fn fingerprint(hello : @msg.Hello) -> Fingerprints raise FingerprintError {
  guard hello.version is (0..<=0xffff) else {
    raise InvalidVersion(hello.version)
  }
  let suite_ids = hello.suites.filter(code => {
    guard code is (0..<=0xffff) else { raise InvalidCipherSuite(code) }
    !grease(code)
  })
  let extensions : Map[Int32, Bytes] = Map([])
  let extension_ids : Array[Int32] = []
  for ext in hello.extensions {
    let code = ext.kind.code()
    guard code is (0..<=0xffff) && !extensions.contains(code) else {
      raise InvalidExtension(code)
    }
    extensions[code] = ext.data
    if !grease(code) {
      extension_ids.push(code)
    }
  }
  let groups = kept(codes(extensions, 10, 2, 2))
  let points = codes(extensions, 11, 1, 1)
  let pre_buf = StringBuilder(capacity=16 + suite_ids.length() * 6)
  pre_buf.write_object(hello.version)
  pre_buf.write_char(',')
  write_dec_codes(pre_buf, suite_ids)
  pre_buf.write_char(',')
  let ver_prefix = pre_buf.to_string()
  let suf_buf = StringBuilder(
    capacity=groups.length() * 4 + points.length() * 3,
  )
  suf_buf.write_char(',')
  write_dec_codes(suf_buf, groups)
  suf_buf.write_char(',')
  write_dec_codes(suf_buf, points)
  let suffix = suf_buf.to_string()
  let ja3_raw = build_ja3_raw(ver_prefix, extension_ids, suffix)
  let versions = codes(extensions, 43, 1, 2)
  let mut version = if versions.is_empty() { hello.version } else { 0 }
  for item in versions {
    if !grease(item) && item > version {
      version = item
    }
  }
  let sni = if extensions.contains(0) { "d" } else { "i" }
  let alpn = alpn_first(extensions.get(16))
  let prefix = "t\{version_name(version)}\{sni}\{count2(suite_ids.length())}\{count2(extension_ids.length())}\{alpn}"
  let sig_raw = hex_codes(kept(codes(extensions, 13, 2, 2)))
  let suite_orig_raw = hex_codes(suite_ids)
  let ext_orig_raw = hex_codes(extension_ids)
  let orig_hash_input = if sig_raw == "" {
    ext_orig_raw
  } else {
    ext_orig_raw + "_" + sig_raw
  }
  extension_ids.sort()
  let ja3n_raw = build_ja3_raw(ver_prefix, extension_ids, suffix)
  suite_ids.sort()
  extension_ids.retain(code => code != 0 && code != 16)
  let suite_raw = hex_codes(suite_ids)
  let ext_raw = hex_codes(extension_ids)
  let hash_input = if sig_raw == "" { ext_raw } else { ext_raw + "_" + sig_raw }
  let ja3 = hex_bytes(@md5.hash(@utf8.encode(ja3_raw)[:]), 16)
  let ja3n = if ja3n_raw == ja3_raw {
    ja3
  } else {
    hex_bytes(@md5.hash(@utf8.encode(ja3n_raw)[:]), 16)
  }
  let suite_hash = short_sha(suite_raw)
  let ext_hash = short_sha(hash_input)
  let suite_orig_hash = if suite_orig_raw == suite_raw {
    suite_hash
  } else {
    short_sha(suite_orig_raw)
  }
  let ext_orig_hash = if orig_hash_input == hash_input {
    ext_hash
  } else {
    short_sha(orig_hash_input)
  }
  {
    ja3,
    ja3_raw,
    ja3n,
    ja3n_raw,
    ja4: prefix + "_" + suite_hash + "_" + ext_hash,
    ja4_raw: prefix + "_" + suite_raw + "_" + hash_input,
    ja4_o: prefix + "_" + suite_orig_hash + "_" + ext_orig_hash,
    ja4_ro: prefix + "_" + suite_orig_raw + "_" + orig_hash_input,
  }
}

///|
/// Return the DNS host name from the `server_name` extension (SNI).
/// The name is returned exactly as sent; compare it case-insensitively.
///
/// Return `None` if the extension is absent, repeated, has no `host_name` entry,
/// or is malformed. Malformed means a length that does not match the data, an
/// empty list or name, more than one `host_name` entry, or a byte outside
/// visible ASCII (0x21 to 0x7e, RFC 6066 §3). Entries of other name types are
/// skipped.
/// Check for extension code 0 in `hello.extensions` to tell an absent
/// extension from an unusable one.
///
/// ```mbt check
/// test {
///   let hello : @msg.Hello = {
///     version: 0x0303,
///     random: Bytes::make(32, b'\x00'),
///     session_id: b"",
///     cookie: b"",
///     suites: [0x1301],
///     compression: b"\x00",
///     extensions: [
///       { kind: ServerName, data: b"\x00\x0e\x00\x00\x0bexample.com", },
///     ],
///   }
///   assert_eq(@moontlsfp.server_name(hello), Some("example.com"))
///   assert_eq(@moontlsfp.server_name({ ..hello, extensions: [], }), None)
/// }
/// ```
pub fn server_name(hello : @msg.Hello) -> String? {
  let mut found : Bytes? = None
  for ext in hello.extensions {
    if ext.kind.code() == 0 {
      if found is Some(_) {
        return None
      }
      found = Some(ext.data)
    }
  }
  guard found is Some(data) else { return None }
  if data.length() < 2 || u16_at(data, 0) != data.length() - 2 {
    return None
  }
  let mut name : String? = None
  for i = 2; i < data.length(); {
    if i + 3 > data.length() {
      return None
    }
    let size = u16_at(data, i + 1)
    let start = i + 3
    let end = start + size
    if size == 0 || end > data.length() {
      return None
    }
    if data[i] == b'\x00' {
      if name is Some(_) {
        return None
      }
      let b = StringBuilder(capacity=size)
      for j in start..<end {
        let c = data[j].to_int()
        if c < 0x21 || c > 0x7e {
          return None
        }
        b.write_char(c.unsafe_to_char())
      }
      name = Some(b.to_string())
    }
    continue end
  }
  name
}

///|
/// Decode a complete TLS ClientHello handshake body, without record or
/// handshake headers. Return `None` if moontls cannot decode the body.
/// Fingerprint validation errors propagate as `FingerprintError`.
///
/// ```mbt check
/// test {
///   let body = b"\x03\x03" +
///     Bytes::make(32, b'\x00') +
///     b"\x00\x00\x02\x00\x9c\x01\x00\x00\x00"
///   let result = @moontlsfp.scan_client_hello_body(body[:])
///   assert_eq(result.map(f => f.ja3_raw), Some("771,156,,,"))
///   assert_eq(@moontlsfp.scan_client_hello_body(body[:2]), None)
/// }
/// ```
pub fn scan_client_hello_body(
  body : BytesView,
) -> Fingerprints? raise FingerprintError {
  match @msg.read_hello(body) {
    Some(hello) => Some(fingerprint(hello))
    None => None
  }
}
