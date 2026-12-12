name = "pangbit/moontlsfp"

version = "0.1.0"

readme = "README.md"

repository = "https://github.com/pangbit/moontlsfp"

license = "Apache-2.0"

keywords = [ "tls", "ja3", "ja4", "fingerprint" ]

preferred_target = "native"

description = "TLS ClientHello fingerprints for MoonBit, with native moontls integration"

import {
  "moonbitstack/moontls@0.10.1",
  "moonbitstack/mooncrypt@0.5.2",
}
