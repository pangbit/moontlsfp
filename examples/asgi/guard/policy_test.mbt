///|
test "strict rulesets reject malformed syntax, duplicates, bad types and inert rules" {
  for
    text in [
      "{", "{}", "[]", "null", "{\"http_rules\":[],}", "{\"deny_ja4\":[],\"deny_ja4\":[]}",
      "{\"deny_ja5\":[]}", "{\"deny_ja4\":null}", "{\"deny_ja4\":[\"\"]}", "{\"deny_ja4\":[\"t13d0909h2_bad_bad\"]}",
      "{\"deny_ja4_prefixes\":[\"t14\"]}", "{\"deny_ja4_prefixes\":[\"t13x\"]}",
      "{\"deny_ja4_prefixes\":[\"\"]}", "{\"deny_ja3\":[123]}", "{\"deny_ja3\":[\"not-a-hash\"]}",
      "{\"fail_closed_on_rejected\":\"false\"}", "{\"http_rules\":{}}", "{\"http_rules\":[{}]}",
      "{\"http_rules\":[null]}",
    ] {
    try @guard.Policy::from_json(text) catch {
      @guard.InvalidPolicy(message) => assert_false(message.is_empty())
    } noraise {
      _ => fail("accepted \{text}")
    }
  }
  for
    rule in [
      "{\"path_prefix\":\"/\"}", "{\"ua_contains\":\"Chrome/\"}", "{\"ja4_prefix\":\"t12\",\"extra\":true}",
      "{\"ja4_prefix\":\"t12\",\"ja3\":false}", "{\"ja4_prefix\":\"t12\",\"ja3\":null}",
      "{\"ja4_prefix\":\"t12\",\"status\":403.5}", "{\"ja4_prefix\":\"t12\",\"status\":200}",
      "{\"ja4_prefix\":\"t12\",\"status\":600}", "{\"ja4_prefix\":\"t12\",\"status\":\"403\"}",
      "{\"ja4_prefix\":\"t12\",\"status\":401}", "{\"ja4_prefix\":\"t12\",\"status\":401,\"www_authenticate\":\" \"}",
      "{\"ja4_prefix\":\"t12\",\"status\":401,\"www_authenticate\":\"realm=api\"}",
      "{\"ja4_prefix\":\"t12\",\"status\":401,\"www_authenticate\":\"Bearer \"}",
      "{\"ja4_prefix\":\"t12\",\"status\":401,\"www_authenticate\":\"Bearer\\ninvalid\"}",
      "{\"ja4_prefix\":\"t12\",\"www_authenticate\":\"Bearer\"}", "{\"ja4_prefix\":\"t12\",\"path_prefix\":\"admin\"}",
      "{\"ja4_prefix\":\"t12\",\"path_prefix\":\"/a?b\"}", "{\"ja4_prefix\":\"t12\",\"ua_contains\":\"\"}",
      "{\"ja4_prefix\":\"t12\",\"reason\":\" \"}", "{\"ja4_prefix\":\"t12\",\"reason\":\"bad\\nreason\"}",
      "{\"ja4_prefix\":\"t12\",\"ja4\":\"t13d0909h2_f91f431d341e_77ae1405c601\"}",
    ] {
    try @guard.Policy::from_json("{\"http_rules\":[\{rule}]}") catch {
      @guard.InvalidPolicy(message) =>
        assert_true(message.has_prefix("http_rules[0]"))
    } noraise {
      _ => fail("accepted \{rule}")
    }
  }
}

///|
test "typed policy and JSON share validation and fail closed by default" {
  assert_true(@guard.Policy::new().fail_closed_on_rejected)
  assert_true(
    @guard.Policy::from_json("{\"deny_ja4_prefixes\":[\"t12i\"]}").fail_closed_on_rejected,
  )
  assert_false(
    @guard.Policy::from_json("{\"fail_closed_on_rejected\":false}").fail_closed_on_rejected,
  )
  try @guard.HttpRule::new(ja4_prefix="", status=403) catch {
    @guard.InvalidPolicy(_) => ()
  } noraise {
    _ => fail("accepted empty fingerprint prefix")
  }
  try
    @guard.HttpRule::new(ja4_prefix="t13", reason="界".repeat(350000))
  catch {
    @guard.InvalidPolicy(_) => ()
  } noraise {
    _ => fail("accepted a reason that would exceed the response limit")
  }
}

///|
async test "missing policy file fails with a typed error" {
  try @guard.load_policy_file("nonexistent-policy.json") catch {
    @guard.InvalidPolicy(_) => ()
    err => raise err
  } noraise {
    _ => fail("missing file accepted")
  }
}
