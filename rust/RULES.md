# Magic V2Rust — Port Rules

Behavior the user (or a recorded contract) has corrected. Read before porting any unit; add a rule
the moment a correction is made (`rust-anything rules <repo> --add "<rule>"`).

1. **Port behavior first, clean up later.** Observable behavior of the original — including quirks
   such as key order in generated JSON, preserved comments, and exact error wording — is kept until
   a parity gate passes. Fixes require a separate approved rule.
2. **No silent defaults.** If the original throws/returns an error or omits a field, the Rust port
   does the same; no `unwrap_or_default()` on user-controlled values.
3. **Untrusted values never reach a shell string.** File contents are written through base64 or
   direct file I/O; the CI security rules for the WebUI (no interpolated `execShell`, no
   `escapeAttr`, no `curl`, no unconditional `allowInsecureTls`) remain invariants of the Rust UI.
4. **Every user-visible string goes through i18n.** Keys must exist in all six languages
   (en, vi, ru, zh-CN, zh-HK, zh-TW); `check-i18n.js` parity is preserved by the Rust i18n layer.
5. **SOCKS inbound address is `127.17.1.3` in root mode** (fixed, protected by iptables); non-root
   mode uses the loopback endpoint reported by the host (`ksu.socksLoopback()`), falling back to
   `127.17.1.3:1808`.
6. **`gateway.local` stays an alias**, never a hardcoded IP list, unless the user removed the alias
   from `dns.hosts` (then `finalizeConfigDns()` pins it and stores refresh metadata).
7. **PROXY_MARK is the single bit 30 (`0x40000000/0x40000000`)**; do not replace it with `mark 1`.
8. **Xray bypass is by uid 9999**, not by fwmark. Probes run under the same uid via `runas`.
9. **The fake DNS IPv6 pool must not be in `fc00::/7`** (Chromium treats ULA as local network).
10. **Android framework entry points are the only allowed non-Rust code** (ADR-007) and must stay
    logic-free and generated.
