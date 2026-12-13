///|
/// Check keys at both levels so a mistyped selector cannot disappear
/// into the default value for an omitted field.
fn ruleset_fields(
  value : Json,
  keys : Array[String],
) -> Map[String, Json] raise PolicyError {
  guard value is Object(obj) && !obj.is_empty() else {
    raise InvalidPolicy("expected a nonempty object")
  }
  for key in obj.keys() {
    if !keys.contains(key) {
      raise InvalidPolicy("unknown field '\{key}'")
    }
  }
  obj
}

///|
/// An absent key uses its default. Explicit null is always a type error.
fn[T : @json.FromJson] field(
  obj : Map[String, Json],
  key : String,
) -> T? raise PolicyError {
  guard obj.get(key) is Some(value) else { return None }
  Some(
    @json.from_json(value) catch {
      err => raise InvalidPolicy("\{key}: \{err}")
    },
  )
}

///|
fn parse_rule(value : Json) -> HttpRule raise PolicyError {
  let obj = ruleset_fields(value, [
    "path_prefix", "ja4", "ja4_prefix", "ja3", "ua_contains", "status", "reason",
    "www_authenticate",
  ])
  // Reuse the typed constructor so file-based and in-code rules accept
  // the same fingerprint formats and combinations of conditions.
  HttpRule::new(
    path_prefix?=field(obj, "path_prefix"),
    ja4?=field(obj, "ja4"),
    ja4_prefix?=field(obj, "ja4_prefix"),
    ja3?=field(obj, "ja3"),
    ua_contains?=field(obj, "ua_contains"),
    status?=field(obj, "status"),
    reason?=field(obj, "reason"),
    www_authenticate?=field(obj, "www_authenticate"),
  )
}

///|
/// Parse strict JSON including rejection of duplicate object members.
pub fn Policy::from_json(text : String) -> Policy raise PolicyError {
  // Reject duplicates during parsing, before conversion to a map could
  // hide an earlier definition of the same setting.
  let value = @moonjson.loads(
    text,
    @moonjson.Flavor::new(duplicates=Reject, depth=8),
  ) catch {
    err => raise InvalidPolicy(err.message())
  }
  let obj = ruleset_fields(value, [
    "deny_ja4", "deny_ja3", "deny_ja4_prefixes", "fail_closed_on_rejected", "http_rules",
  ])
  let rules : Array[Json] = field(obj, "http_rules").unwrap_or([])
  let http_rules = []
  // Preserve array order for first-match evaluation. Include the index in
  // validation errors so the caller can find the failing rule.
  for i, rule in rules {
    http_rules.push(
      parse_rule(rule) catch {
        InvalidPolicy(message) =>
          raise InvalidPolicy("http_rules[\{i}]: \{message}")
      },
    )
  }
  Policy::new(
    deny_ja4?=field(obj, "deny_ja4"),
    deny_ja3?=field(obj, "deny_ja3"),
    deny_ja4_prefixes?=field(obj, "deny_ja4_prefixes"),
    fail_closed_on_rejected?=field(obj, "fail_closed_on_rejected"),
    http_rules~,
  )
}

///|
pub async fn load_policy_file(path : String) -> Policy {
  let text = @utf8.decode(@fs.read_binary(path)) catch {
    err => raise InvalidPolicy("cannot read UTF-8 ruleset \{path}: \{err}")
  }
  Policy::from_json(text)
}
