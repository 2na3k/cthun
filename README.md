# cthun

**A small OS written in [Blood](https://github.com/anomalyco/blood).** One Blood binary boots an
in-memory virtual filesystem, a cooperative process table, a built-in shell/terminal, an 80x24
screen, and an HTTP control plane for agents. It runs as a normal user-space process (and as the
PID 1 process in Docker) — a unikernel-style hobby OS, not a ring-0 kernel.

```
cthun 0.1.0 (Blood unikernel, single-address-space)
boot: vfs ok, scheduler ok, screen 80x24 ok
type 'help' for commands
cthun>
```

## Run it

Needs Blood 0.0.19 (`~/.blood/bin/blood`) and Clang 16+ (Xcode command line tools on macOS).

```sh
blood build --release -o cthun
CTHUN_PORT=8080 CTHUN_TOKEN=change-me-please-123 ./cthun
# open http://127.0.0.1:8080/ and enter the token
```

No `CTHUN_TOKEN`? cthun generates a random 48-hex-character token and prints it to stderr at boot.

### Docker

The image is `FROM scratch` with a static Linux binary and runs as UID 65534. Prebuilt static
binaries for `linux/arm64` and `linux/amd64` are in `dist/` (rebuild them with
`./scripts/build-linux.sh`, which needs Blood 0.0.19 and Zig):

```sh
docker build -t cthun .            # uses your host arch; add --platform linux/amd64 on arm64
docker run --rm -p 8080:8080 -e CTHUN_TOKEN=change-me-please-123 cthun
```

Published multi-arch image (built by `.github/workflows/publish.yml`):

```sh
docker run --rm -p 8080:8080 -e CTHUN_TOKEN=change-me-please-123 ghcr.io/2na3k/cthun:latest
```

Environment variables:

| Variable | Default | Meaning |
|---|---|---|
| `CTHUN_PORT` | `8080` | HTTP listen port (1..65535) |
| `CTHUN_BIND` | `127.0.0.1` | Use `0.0.0.0` to listen on all interfaces (Docker sets this) |
| `CTHUN_TOKEN` | random, printed once | Bearer token for all control/screen API calls |

## Using the screen

`GET /` serves a single static terminal page (80x24 grid, input box, status bar, last-output
line). Enter the agent token to connect; it is kept in `sessionStorage` and sent only as
`Authorization: Bearer ...`. Everything from the OS is rendered with `textContent`, never HTML.

### Built-in shell

| Command | What it does |
|---|---|
| `help`, `uname`, `whoami`, `stat`, `echo` | basics |
| `ls [path]`, `pwd`, `cd [path]` | walk the VFS |
| `cat <path>`, `write <path> <text...>`, `append <path> <text...>` | read/write files |
| `mkdir <path>`, `rm <path>` | directories (must be empty to remove) |
| `ps`, `spawn <name> [secs]`, `kill <pid>` | cooperative process table |
| `clear` | clear the terminal transcript |

Seeded VFS: `/bin`, `/etc`, `/home`, `/var`, `/etc/motd`, `/etc/hostname`, `/bin/README`,
`/home/README`, `/var/log/boot.log`.

## Agent protocol

Full manifest: `GET /api/protocol` (public). Transport is HTTP/1.1 JSON. Every `/api/*` call
except `/api/protocol` requires `Authorization: Bearer <CTHUN_TOKEN>`.

```sh
TOKEN=change-me-please-123
curl -s http://127.0.0.1:8080/api/protocol
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/api/screen
curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"method":"term.exec","params":{"line":"help"}}' http://127.0.0.1:8080/api/agent
```

Envelope: `{"method": "...", "params": {...}}`; success is `200` with `{"ok":true, ...}`;
errors are `{"ok":false,"error":{"code":"...","message":"..."}}` with `401` (auth), `400` (bad
JSON/params), `403` (protected), `404` (missing/unknown method), `409` (exists), `413` (too
large).

| Method | Params | Result |
|---|---|---|
| `sys.info` | `{}` | version, uptime_ms, counts, cwd |
| `screen.read` | `{}` | 80x24 ASCII `lines` + metadata |
| `screen.clear` | `{}` | clears terminal transcript |
| `term.exec` | `{"line": str}` | runs a shell line, returns `output` |
| `term.read` | `{"limit"?: u64}` | recent transcript lines (<= 300) |
| `fs.list` | `{"path"?: str}` | directory entries |
| `fs.read` | `{"path": str}` | file content (<= 16 KiB) |
| `fs.write` | `{"path": str, "content": str}` | create/replace a file |
| `fs.mkdir` | `{"path": str}` | create a directory |
| `fs.remove` | `{"path": str}` | remove a file or empty directory |
| `proc.list` | `{}` | processes (pid, name, state, ticks) |
| `proc.spawn` | `{"name": str, "sleep"?: u64}` | start a process (sleep seconds capped at 86400) |
| `proc.kill` | `{"pid": u64}` | end a process with pid > 2 |

Other routes: `GET /` (web screen), `GET /healthz`, `GET /api/protocol`,
`GET /api/screen` (auth), `POST /api/agent` (auth). Sanitized 24-row frames are also available as
plain text from the `lines` array.

## Security

Read [docs/SECURITY.md](docs/SECURITY.md) for the threat model, the attack matrix, findings and
residual risks. In short:

- The default bind is `127.0.0.1`; use a TLS reverse proxy if exposed. Blood's crypto/TLS is
  unaudited and cthun does not use it.
- VFS is in-memory and virtual: `cthun` never reads or writes host files or spawns host commands.
- Hard limits: 32 KiB request body, 128 VFS entries, 16 KiB/file, 256 KiB total, 64 processes,
  300 transcript lines, 512-byte commands, 80x24 printable-ASCII screen.
- Every control response carries `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
  `Cache-Control: no-store`; the HTML page adds a strict CSP and `X-Frame-Options: DENY`.

```sh
python3 tests/e2e.py     # functional end-to-end (34 checks)
python3 tests/attack.py  # security attack harness (49 checks)
```

## Architecture

| File | Role |
|---|---|
| `src/core.blood` | `OsState`, path normalization, bounded VFS, process table, scheduler ticks, shell, 80x24 screen renderer |
| `src/server.blood` | `CthunApp` HTTP layer, auth, JSON protocol structs, method dispatch, security headers |
| `src/screen.blood` | Static single-file screen UI (HTML/CSS/JS) |
| `src/main.blood` | Boot: env/config, token, state, `http.serve_with` |
| `src/core_tests.blood` | Unit tests for paths, VFS, shell, processes, screen |
| `src/server_tests.blood` | In-memory HTTP app tests |
| `tests/e2e.py` | Boots the real binary and exercises screen + protocol |
| `tests/attack.py` | Boots the real binary and runs the security attacks |

State is one `Shared<Mutex<OsState>>`; every handler locks it, ticks the process table and
mutates the VFS/screen. The process table is cooperative (ticks advance with wall time; sleeping
jobs wake when due) rather than preemptive. Everything is volatile by design.

## Limits (honest version)

- Not a hardware kernel: no bootloader, drivers, interrupts, MMU or preemption. It is a single
  user-space binary that presents an OS-shaped machine.
- No persistent disk and no host command execution; the VFS is volatile and isolated.
- Single-user bearer token, no TLS, no audit log, no per-token rate limiting.
- ASCII terminal only; no raw ANSI/VT emulation, no job control signals, no pipes/redirection.
- Blood 0.0.19 is pre-alpha; `pkg/http` and the compiler are trusted dependencies.

MIT licensed. Built for fun with [Blood](https://github.com/anomalyco/blood).
