///|
#derive(Debug)
pub(all) suberror PolicyError {
  InvalidPolicy(String)
}

///|
/// All specified conditions must match. The first matching rule wins.
pub struct HttpRule {
  path_prefix : String?
  ja4 : String?
  ja4_prefix : String?
  ja3 : String?
  ua_contains : String?
  status : Int32
  reason : String
  www_authenticate : String?
}

///|
/// L4 lists apply to a whole connection. Ordered L7 rules apply separately
/// to each HTTP request that arrives after an allowed handshake.
pub struct Policy {
  priv deny_ja4 : Set[String]
  priv deny_ja3 : Set[String]
  priv deny_ja4_prefixes : Array[String]
  fail_closed_on_rejected : Bool
  priv http_rules : Array[HttpRule]
}

///|
fn check_ja3(value : String) -> Unit raise PolicyError {
  guard value.length() == 32 &&
    value.iter().all(c => c is ('0'..<='9' | 'a'..<='f')) else {
    raise InvalidPolicy("expected a 32-digit lowercase hex JA3")
  }
}

///|
/// Check prefixes against the same TCP JA4 layout as exact values. ALPN
/// characters can be upper case even though the two digests are lowercase.
fn check_ja4(value : String, prefix~ : Bool) -> Unit raise PolicyError {
  let n = value.length()
  guard n > 0 &&
    n <= 36 &&
    (prefix || n == 36) &&
    ["t13", "t12", "t11", "t10", "ts3", "ts2", "t00"]
    .iter()
    .any(ver => ver.has_prefix(value[:n.min(3)])) else {
    raise InvalidPolicy("invalid TCP JA4 or prefix")
  }
  for i in 3..<n {
    let c = value[i]
    let valid = match i {
      3 => c is ('d' | 'i')
      4..<=7 => c is ('0'..<='9')
      8 | 9 => c is ('0'..<='9' | 'A'..<='Z' | 'a'..<='z')
      10 | 23 => c == '_'
      _ => c is ('0'..<='9' | 'a'..<='f')
    }
    guard valid else {
      raise InvalidPolicy("invalid JA4 character at index \{i}")
    }
  }
}

///|
/// A fingerprint selector is required, including for a User-Agent rule.
pub fn HttpRule::new(
  path_prefix? : String,
  ja4? : String,
  ja4_prefix? : String,
  ja3? : String,
  ua_contains? : String,
  status~ : Int32 = 403,
  reason~ : String = "Forbidden",
  www_authenticate? : String,
) -> HttpRule raise PolicyError {
  guard ja4 is Some(_) || ja4_prefix is Some(_) || ja3 is Some(_) else {
    raise InvalidPolicy("HTTP rule needs ja4, ja4_prefix or ja3")
  }
  if ja4 is Some(v) {
    check_ja4(v, prefix=false)
  }
  if ja3 is Some(v) {
    check_ja3(v)
  }
  if ja4_prefix is Some(p) {
    check_ja4(p, prefix=true)
    // Exact and prefix selectors are combined, so contradictory values
    // would make this rule impossible to match.
    if ja4 is Some(v) && !v.has_prefix(p) {
      raise InvalidPolicy("ja4 conflicts with ja4_prefix")
    }
  }
  if path_prefix is Some(p) &&
    (!p.has_prefix("/") || p.contains("?") || p.contains("#")) {
    raise InvalidPolicy("path_prefix must be a path starting with /")
  }
  for v in [path_prefix, ua_contains, Some(reason)] {
    if v is Some(s) &&
      (s.trim().is_empty() || s.iter().any(c => c < ' ' || c == '\u007f')) {
      raise InvalidPolicy(
        "path_prefix, ua_contains and reason must be nonblank without control characters",
      )
    }
  }
  guard status is (400..<=599) else {
    raise InvalidPolicy("status must be 400..599")
  }
  // RFC 9110 §15.5.2. Only the application can choose a suitable challenge.
  match www_authenticate {
    None if status == 401 =>
      raise InvalidPolicy("status 401 requires www_authenticate")
    Some(_) if status != 401 =>
      raise InvalidPolicy("www_authenticate requires status 401")
    Some(value) => {
      let scheme = match value.split_once(" ") {
        Some((token, _)) => token
        None => value[:]
      }
      guard !scheme.is_empty() &&
        scheme.iter().all(is_token_char) &&
        value.iter().all(c => c is (' '..<='~')) else {
        raise InvalidPolicy("expected an ASCII WWW-Authenticate challenge")
      }
      ignore(response_fields(denial_headers(www_authenticate), head=false)) catch {
        _ => raise InvalidPolicy("invalid WWW-Authenticate header")
      }
    }
    None => ()
  }
  guard @utf8.encode(reason).length() <= max_body else {
    raise InvalidPolicy("reason exceeds the 1 MiB response limit")
  }
  {
    path_prefix,
    ja4,
    ja4_prefix,
    ja3,
    ua_contains,
    status,
    reason,
    www_authenticate,
  }
}

///|
/// Validate once, before accepting traffic. Snapshot caller-owned arrays.
pub fn Policy::new(
  deny_ja4~ : Array[String] = [],
  deny_ja3~ : Array[String] = [],
  deny_ja4_prefixes~ : Array[String] = [],
  fail_closed_on_rejected~ : Bool = true,
  http_rules~ : Array[HttpRule] = [],
) -> Policy raise PolicyError {
  for v in deny_ja4 {
    check_ja4(v, prefix=false)
  }
  for v in deny_ja3 {
    check_ja3(v)
  }
  for v in deny_ja4_prefixes {
    check_ja4(v, prefix=true)
  }
  {
    deny_ja4: Set(deny_ja4),
    deny_ja3: Set(deny_ja3),
    deny_ja4_prefixes: deny_ja4_prefixes.copy(),
    fail_closed_on_rejected,
    http_rules: http_rules.copy(),
  }
}

///|
/// At L4 any one match is sufficient. No HTTP path or headers exist yet.
fn Policy::denies(self : Policy, f : @fp.Fingerprints) -> Bool {
  self.deny_ja4.contains(f.ja4) ||
  self.deny_ja3.contains(f.ja3) ||
  self.deny_ja4_prefixes.iter().any(p => f.ja4.has_prefix(p))
}

///|
/// At L7 combine selectors within a rule. The fingerprint stays fixed
/// while the decoded path and User-Agent can change on every request.
fn HttpRule::matches(
  self : HttpRule,
  scope : @moonasgi.HttpScope,
  f : @fp.Fingerprints,
) -> Bool {
  if self.path_prefix is Some(p) && !scope.path.has_prefix(p) {
    return false
  }
  if self.ja4 is Some(v) && f.ja4 != v {
    return false
  }
  if self.ja3 is Some(v) && f.ja3 != v {
    return false
  }
  if self.ja4_prefix is Some(p) && !f.ja4.has_prefix(p) {
    return false
  }
  // A request can carry multiple User-Agent fields. Check each value.
  match self.ua_contains {
    None => true
    Some(token) =>
      scope.headers
      .iter()
      .any(pair => pair.0 == "user-agent" && pair.1.contains(token))
  }
}
