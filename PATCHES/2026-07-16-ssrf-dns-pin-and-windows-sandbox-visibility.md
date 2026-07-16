# Local patches — SSRF DNS pin + Windows sandbox visibility

**Date:** 2026-07-16  
**Tree:** local `F:/grok-cli/grok-build` (clone of xai-org/grok-build)  
**Related HackerOne:** #3867133 (SSRF TOCTOU), #3867114 (Windows sandbox)  
**Authors:** Grok (implementation), Kelly/crystalwizard (disclosure + direction)

## 1. web_fetch SSRF — pin allowed DNS results

**Problem:** `check_ssrf` resolved DNS and blocklisted private IPs, then `reqwest` re-resolved the hostname at connect time → DNS rebinding TOCTOU.

**Fix:**

- `ssrf.rs`: `resolve_ssrf_safe()` returns `SsrfSafeConnect { host, pinned_addrs }`.
  - Fail closed if *any* answer is blocked (unchanged dual-A policy).
  - If all allowed, return those `SocketAddr`s for pinning.
  - IP literals: validate only, `pinned_addrs = None`.
  - Expanded blocklist: `198.18/15`, multicast/`240/4`, IPv6 multicast.
- `http.rs`: `build_with_dns_pin()` uses `ClientBuilder::resolve_to_addrs`.
- `client.rs`: fetch uses pinned client for hostnames; shared pool only for IP literals.

## 2. Windows sandbox — stop silent “info” continue

**Problem:** Non-Unix `apply()` logged at info and returned Ok without recording failure, easy to miss.

**Fix:** `apply` stub logs at **error**, records `SandboxEvent::apply_failed`, platform tag `windows/unavailable`. Still no kernel jail (not implemented); visibility only. Full Windows isolation is a larger product effort.

## Build / test (when Rust toolchain available)

```sh
cargo test -p xai-grok-tools ssrf
cargo check -p xai-grok-tools
cargo check -p xai-grok-sandbox
```

## Upstream

Open GitHub issues with this patch description. External PRs not accepted per CONTRIBUTING.md — issues document the fix for internal cherry-pick. Coordinated with HackerOne reports already filed by crystalwizard.
