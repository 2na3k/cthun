# cthun threat model and security report

cthun is a hobby user-space OS written in Blood 0.0.19. This document is the threat model used
before attacking it, the log of what the attack harness found, and what remains out of scope.
It is not a claim of production security.

## System in one paragraph

A single Blood binary (`cthun`) boots a user-space unikernel-style OS: an in-memory virtual
filesystem (VFS), a cooperative process table, an 80x24 ASCII screen, a built-in shell/terminal,
and an HTTP server. The human UI is `GET /`. Agents use `POST /api/agent` with a bearer token and
a small JSON envelope. State lives in one `Shared<Mutex<OsState>>`; everything is volatile.

## Assets

1. **OS availability** — the single cthun process (and its terminal/screen/VFS state).
2. **Agent token** — `CTHUN_TOKEN` (or the generated 48-hex-character token printed at boot).
3. **VFS contents and terminal transcript** — readable only through the authenticated screen/agent
   API (the public HTML shell does not embed state or the token).
4. **Host boundary** — cthun's own code never touches host files or spawns host processes; it uses
   only the HTTP listener, clock, random bytes, env and stdio. The `pkg/http` dependency is granted
   its declared capability set (`.Clock .Fs .Net .Process .Random .Scheduler`) even though cthun
   uses only the HTTP server path and not its TLS/FS/process helpers; `pkg/http` is part of the TCB.

## Trust boundaries and assumptions

| Boundary | Who crosses it | Enforcement |
|---|---|---|
| Network -> public routes | Anyone | Only `/`, `/healthz`, `/api/protocol` are unauthenticated. Everything else requires `Authorization: Bearer <token>`. |
| Network -> control routes | Token holder (human UI or agent) | Constant-time token compare (`std.crypto.ct_eq`), body cap 32 KiB, path/limit validation. |
| Control -> OS state | Authenticated requests | Method whitelist; no eval; no host FS/process calls; bounded VFS/process/transcript. |
| OS -> host | cthun runtime | Listens on loopback by default (`CTHUN_BIND=0.0.0.0` only for containers); Docker image runs as UID 65534. |
| Dependencies | Compiler/std/http | Out of scope; Blood pre-alpha, its crypto/TLS is unaudited and cthun does not enable TLS. |

Assumptions: the token is secret; if it leaks, the holder has full single-user control of the OS
(by design, there are no separate user accounts). Deploy behind a TLS reverse proxy if exposed
beyond localhost. The container is the blast-radius boundary.

## Threat model (STRIDE-style) and attacks tried

All attacks live in `tests/attack.py`; each line below maps to checks in that harness.

| Threat | Attack | Mitigation | Verified by |
|---|---|---|---|
| Spoofing | Missing, wrong, truncated, prefixed, empty or `Basic` token; token in query string; `X-HTTP-Method-Override` | Bearer-only auth on `/api/screen` and `/api/agent`; reverse-proxy-style overrides ignored | auth checks, method override check |
| Information disclosure | Token in public HTML/manifest/health/boot log; host paths in errors; screen read without auth | Static public pages; env-provided token never echoed; error messages are fixed strings; screen requires auth | leak checks; boot-log check |
| Tampering | `..` traversal, absolute/backslash/NUL/control/percent-encoded paths, overlong segments, >16 components; malformed JSON/type confusion | `normalize_path` rejects above-root `..`, `\`, `%`, control bytes, >128 B paths, >16 parts, >64 B segments; VFS is virtual with no host mapping; JSON decode failures become 400 | traversal block, malformed JSON block |
| Elevation of privilege | Kill PID 1/2, remove protected dirs (`/`, `/bin`, `/etc`), host command execution | PID <= 2 and protected dirs return 403; shell has only built-in commands; no host process/filesystem capability is used | protected PID/dir checks |
| Denial of service | Body > 32 KiB (Content-Length and chunked), deeply nested JSON, huge file/proc counts, terminal spam, huge `term.read`, integer overflow in `sleep`, slow partial sockets, concurrent load | HTTP `Config.max_body=32768` -> 413; JSON depth/parse errors -> 400; VFS caps (128 entries, 16 KiB/file, 256 KiB total); 64 procs; 300-line transcript, 120 output lines/cmd; sleep capped at 86400 s with checked wake addition; `max_conns=128` plus pkg/http default timeouts (idle 60 s, write 30 s); state behind a mutex | overflow/chunked/limits/soak checks |
| XSS / content injection | Store `<script>`/`<img onerror>` and ANSI escape bytes, then render screen | Screen output is sanitized to printable ASCII 32..126, wrapped/clamped to 80x24; UI writes with `textContent`; strict CSP (`default-src 'none'`, `frame-ancestors 'none'`) + `X-Frame-Options: DENY`; API uses JSON encoding | screen sanitize, stored-payload, CSP checks |
| Repudiation | No audit trail | Out of scope for a single-user hobby OS; the terminal transcript is bounded and volatile | n/a |

## Findings and fixes

### VULN-001 (High, fixed): `proc.spawn` sleep integer overflow kills the OS

- **Found by:** `tests/attack.py` run 1 — `proc.spawn {"name":"sleeper","sleep":18446744073709551615}`
  disconnected the client and the cthun process died (overflow trap; Blood keeps overflow checks
  in release builds and a trap aborts the process).
- **Root cause:** `sleep_secs * TICK_NS` and `now_ns + ...` in `src/core.blood` were unchecked.
- **Fix:** `MAX_SLEEP_SECS = 86400`; `proc_spawn` returns `too_big` above it and uses a checked
  `now_ns + delta` that saturates at `u64::MAX`. Regression tests: `src/core_tests.blood` and the
  `sleep overflow` / `absurd sleep` checks in `tests/attack.py`.
- **Verified:** attack run 2 returns 413 and the server stays alive.

### VULN-002 (Low, hardening, fixed): percent-encoded traversal names were accepted as literal VFS names

- **Found by:** `tests/attack.py` run 1 — `fs.write` with `/%2e%2e%2fetc%2fpasswd` created a file
  literally named `/%2e%2e%2fetc%2fpasswd` at the VFS root. It could not escape the in-memory VFS
  (no host filesystem access), but it violated the path policy and could confuse downstream
  URL/log decoders.
- **Fix:** reject `%` in VFS paths with `bad_path` (defense in depth); added a unit test.
- **Verified:** attack run 2 rejects all hostile paths and leaves the root directory unchanged.

### Attacks that found no vulnerability

Deeply nested JSON (400, server alive), oversized Content-Length and chunked bodies (413),
malformed JSON and wrong field types (400), protected PIDs (403), oversized file content (413),
terminal control-byte injection and oversized lines (rejected as error output; screen stays 24x80
printable ASCII), stored XSS payloads (never injected into the HTML shell), security headers on
200/401/404/405 (nosniff, no-referrer, no-store, no CORS wildcard), 16 concurrent requests, four
slow partial clients alongside a legitimate request, route normalization bypass attempts, and
file/process count limits.

## Residual risks and out of scope

- **No TLS.** Blood's crypto/TLS is explicitly pre-alpha and unaudited; cthun serves plain HTTP and
  defaults to 127.0.0.1. Put a TLS proxy in front of it if exposing the port.
- **Single-user bearer token.** A leaked token grants full OS control; no per-agent identity,
  revocation or audit log. `CTHUN_TOKEN` shorter than 16 characters is accepted with a boot
  warning only (operator risk, covered by the threat test); the generated default is 48 hex
  characters. Use a strong token, or leave the env unset and read the generated one from boot logs.
- **Token comparison timing.** `std.crypto.ct_eq` avoids content-dependent early exit but iterates
  over the supplied (untrusted) length; this can hint at token length, not its content.
- **Web UI token storage.** The token is kept in `sessionStorage` and sent via `Authorization`;
  the CSP allows inline script/style only because the page is one static hand-written file, and
  the script uses `textContent` for all server data. A compromise of the served page itself is
  outside the model.
- **No per-token rate limiting.** Brute force is infeasible against a strong token; HTTP
  connection caps and timeouts bound slow-client abuse. A weak `CTHUN_TOKEN` is the operator's risk.
- **Dependency and build trust.** `pkg/http`, `std`, and the Blood compiler are part of the TCB
  and not audited here; HTTP framing/smuggling edge cases are delegated to `pkg/http`. The
  `dist/cthun-linux-*` static binaries are prebuilt with `scripts/build-linux.sh` (Blood + Zig)
  and checked into the repo for the `FROM scratch` image; `dist/SHA256SUMS` is verified in CI, and
  you should rebuild them yourself if you do not trust checked-in binaries. The GHCR workflow pins
  third-party actions to full commit SHAs (`actions/checkout`, `docker/setup-buildx-action`,
  `docker/login-action`, `docker/build-push-action`), which remains a CI supply-chain trust point.
- **Volatile state.** Nothing persists across restarts; VFS is not a host filesystem and cannot
  read or write host files.
- **Not a ring-0 OS.** No drivers, interrupts, virtual memory or real preemption; processes are a
  cooperative table and the shell is built-in.

## Reproduce

```sh
blood build --release -o cthun
python3 tests/e2e.py
python3 tests/attack.py
```

Both harnesses boot their own server on a free port with a fixed internal test token and exit
non-zero on any failed expectation. The current results are **34 passed, 0 failed** (e2e) and
**49 passed, 0 failed** (attack).
