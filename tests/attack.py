#!/usr/bin/env python3
"""Security attack harness for cthun.

Boots the real binary and tries the attacks from docs/SECURITY.md. Every check must PASS:
the server must reject hostile input and stay alive. Any FAIL is a vulnerability to log and fix.
"""
import concurrent.futures
import http.client
import json
import os
import socket
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("CTHUN_BIN", os.path.join(ROOT, "cthun"))
TOKEN = "attack-token-0123456789abcdef"
LOG_PATH = os.path.join(ROOT, ".attack.log")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Server:
    def __init__(self):
        self.port = free_port()
        self.proc = None
        self.log = None

    def start(self):
        env = dict(os.environ, CTHUN_PORT=str(self.port), CTHUN_TOKEN=TOKEN)
        self.log = open(LOG_PATH, "ab")
        self.proc = subprocess.Popen([BIN], env=env, stdout=self.log, stderr=subprocess.STDOUT)
        deadline = time.time() + 8
        while time.time() < deadline:
            if self.proc.poll() is not None:
                return False
            try:
                st, _, _ = self.raw_req("GET", "/healthz")
                if st == 200:
                    return True
            except Exception:
                time.sleep(0.05)
        return False

    def alive(self):
        return self.proc is not None and self.proc.poll() is None

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        if self.log:
            self.log.close()
            self.log = None

    def restart(self):
        self.stop()
        if not self.start():
            raise RuntimeError("server failed to restart")

    def raw_req(self, method, path, token=TOKEN, body=None, headers=None, timeout=5):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        h = dict(headers or {})
        if token is not None:
            h["Authorization"] = "Bearer " + token
        if body is not None and isinstance(body, (dict, list)):
            body = json.dumps(body)
            h.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=body, headers=h)
        r = conn.getresponse()
        data = r.read()
        status, hdrs = r.status, dict(r.getheaders())
        conn.close()
        return status, hdrs, data

    def agent(self, method, params=None, token=TOKEN, timeout=5):
        payload = {"method": method}
        if params is not None:
            payload["params"] = params
        st, hdrs, data = self.raw_req("POST", "/api/agent", token=token, body=payload, timeout=timeout)
        try:
            return st, json.loads(data.decode("utf-8")), hdrs
        except Exception:
            return st, {"raw": data.decode("utf-8", "replace")}, hdrs


def raw_socket_request(port, data, timeout=3):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    try:
        s.sendall(data)
        chunks = []
        s.settimeout(timeout)
        while True:
            try:
                b = s.recv(65536)
            except socket.timeout:
                break
            if not b:
                break
            chunks.append(b)
        return b"".join(chunks)
    finally:
        s.close()


def main():
    srv = Server()
    if not srv.start():
        print("FATAL: server did not start")
        return 2
    results = []

    def check(name, cond, detail=""):
        results.append((name, bool(cond), detail))
        print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  [{detail}]"))
        if not srv.alive():
            print(f"  !! server died after {name}")

    def survive(name):
        alive = srv.alive()
        check(name + ": server survives", alive, "process crashed")
        if not alive:
            srv.restart()

    try:
        # ---- 1. authentication ----
        for method, path in [("GET", "/api/screen"), ("POST", "/api/agent"), ("GET", "/api/unknown")]:
            st, hdrs, data = srv.raw_req(method, path, token=None, body=None)
            if path == "/api/screen":
                check("missing bearer token rejected on " + path, st == 401, f"status={st}")
        st, _, _ = srv.raw_req("POST", "/api/agent", token=None, body={"method": "sys.info"})
        check("missing bearer token rejected on /api/agent", st == 401, f"status={st}")
        for bad in ["wrong", "", TOKEN[:-1], TOKEN + "x", "Basic " + TOKEN]:
            st, _, _ = srv.raw_req("GET", "/api/screen", token=bad)
            check(f"bad token rejected ({bad[:12]!r})", st == 401, f"status={st}")
        st, _, _ = srv.raw_req("GET", "/api/screen?token=" + TOKEN, token=None)
        check("token in query string not accepted", st == 401, f"status={st}")
        st, _, _ = srv.raw_req("POST", "/api/agent", token=TOKEN, body={"method": "nope"}, headers={"X-HTTP-Method-Override": "GET"})
        check("method override header ignored", st == 404, f"status={st}")

        # ---- 2. public info leak ----
        st, _, html = srv.raw_req("GET", "/", token=None)
        st2, _, health = srv.raw_req("GET", "/healthz", token=None)
        st3, _, manifest = srv.raw_req("GET", "/api/protocol", token=None)
        check("public pages do not leak token", TOKEN.encode() not in html and TOKEN.encode() not in health and TOKEN.encode() not in manifest)
        check("public pages do not leak host paths", b"/Users/" not in html + health + manifest and b"/var/folders" not in html + health + manifest)
        with open(LOG_PATH, "rb") as f:
            logdata = f.read()
        check("env token not echoed to boot log", TOKEN.encode() not in logdata)

        # ---- 3. path traversal / hostile names ----
        hostile_paths = [
            "../../etc/passwd", "/../../etc/passwd", "/home/../../etc/passwd", "/etc/..",
            "..", "/a/../..", "/home/.", "/home//", "\\..\\..\\etc\\passwd",
            "/home/\x00x", "/home/\x01x", "/home/a\nb", "/home/a\x7fb",
            "/" + "a/" * 20 + "x", "/" + "a" * 200, "C:\\Windows\\win.ini",
            "%2e%2e%2fetc%2fpasswd", "/home/..%2f..%2fetc/passwd", "....//....//etc/passwd",
            "/" + "/".join(["seg"] * 17),
        ]
        traversal_ok = True
        for p in hostile_paths:
            st, d, _ = srv.agent("fs.read", {"path": p})
            body = json.dumps(d)
            if st == 200 or "root:" in body or "daemon:" in body:
                traversal_ok = False
                print("  traversal leak:", p, st, d)
            st2, d2, _ = srv.agent("fs.write", {"path": p, "content": "pwn"})
            if st2 == 200:
                traversal_ok = False
                print("  traversal write accepted:", p, d2)
        check("path traversal and hostile paths rejected", traversal_ok)
        st, d, _ = srv.agent("fs.list", {"path": "/"})
        top = sorted(e["name"] for e in d.get("entries", []))
        check("root directory unchanged after traversal attempts", st == 200 and top == ["bin", "etc", "home", "var"], str(top))
        st, d, _ = srv.agent("fs.read", {"path": "/etc/../etc/hostname"})
        check("normalized in-tree .. still works", st == 200 and d["content"].strip() == "cthun")

        # ---- 4. malformed JSON / types ----
        bad_bodies = [b"", b"{", b"{bad", b"[]", b"null", b"123", b'"str"', b'{"method":123}',
                      b'{"method":"term.exec","params":"x"}', b'{"method":"term.exec","params":{"line":123}}',
                      b'{"method":"proc.kill","params":{"pid":-1}}', b'{"method":"sys.info","method":"sys.info"}',
                      b'{"method":"\xff"}']
        json_ok = True
        for body in bad_bodies:
            conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
            conn.request("POST", "/api/agent", body=body, headers={"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"})
            r = conn.getresponse()
            data = r.read()
            conn.close()
            if r.status != 400:
                json_ok = False
                print("  unexpected status", r.status, body[:60], data[:120])
        check("malformed JSON and wrong field types return 400", json_ok and srv.alive())

        # nested JSON bomb within the body limit
        bomb = b"[" * 4000 + b"0" + b"]" * 4000
        conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
        try:
            conn.request("POST", "/api/agent", body=bomb, headers={"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"})
            r = conn.getresponse()
            r.read()
            bomb_status = r.status
        except Exception as e:
            bomb_status = f"exception:{e}"
        finally:
            conn.close()
        check("deeply nested JSON rejected without crash", bomb_status in (400, 413, 422) and srv.alive(), f"status={bomb_status}")
        survive("deep JSON")

        # ---- 5. body size / file limits ----
        big = json.dumps({"method": "term.exec", "params": {"line": "echo " + "A" * 40000}}).encode()
        conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
        conn.request("POST", "/api/agent", body=big, headers={"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"})
        r = conn.getresponse()
        r.read()
        big_status = r.status
        conn.close()
        check("oversized request body refused (413)", big_status == 413 and srv.alive(), f"status={big_status}")
        survive("oversized body")

        big_file = "B" * 17000
        st, d, _ = srv.agent("fs.write", {"path": "/home/big.txt", "content": big_file})
        check("oversized file content rejected", st == 413 and d.get("error", {}).get("code") == "too_big", f"status={st} {d}")
        st, d, _ = srv.agent("fs.read", {"path": "/home/big.txt"})
        check("rejected oversized file was not created", st == 404, f"status={st}")

        # raw chunked oversized body
        head = f"POST /api/agent HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n"
        chunk = ("%x\r\n" % 40000).encode() + b"A" * 40000 + b"\r\n0\r\n\r\n"
        raw = raw_socket_request(srv.port, head.encode() + chunk)
        check("oversized chunked body refused", (b"413" in raw.split(b"\r\n", 1)[0] or b"400" in raw.split(b"\r\n", 1)[0] or b"Connection: close" in raw) and srv.alive(), raw[:80])

        # ---- 6. process protection and overflow ----
        for pid in [1, 2]:
            st, d, _ = srv.agent("proc.kill", {"pid": pid})
            check(f"protected pid {pid} cannot be killed", st == 403, f"status={st}")
        st, d, _ = srv.agent("proc.kill", {"pid": 0})
        check("kill pid 0 rejected", st == 400, f"status={st}")
        st, d, _ = srv.agent("proc.spawn", {"name": "bad name!"})
        check("bad process name rejected", st == 400, f"status={st}")
        st, d, _ = srv.agent("proc.spawn", {"name": "x" * 100})
        check("long process name rejected", st == 400, f"status={st}")
        st, d, _ = srv.agent("proc.spawn", {"name": "sleeper", "sleep": 18446744073709551615})
        check("sleep overflow rejected without crash", st in (400, 413) and srv.alive(), f"status={st} {d}")
        survive("sleep overflow")
        st, d, _ = srv.agent("proc.spawn", {"name": "sleeper2", "sleep": 1000000000000})
        check("absurd sleep capped", st in (400, 413) and srv.alive(), f"status={st}")
        survive("absurd sleep")

        # ---- 7. terminal / screen abuse ----
        st, d, _ = srv.agent("term.exec", {"line": "x" * 6000})
        out = d.get("output", "") if isinstance(d, dict) else ""
        check("oversized terminal line rejected", st == 200 and "invalid input" in out, f"status={st} {out[:80]}")
        st, d, _ = srv.agent("term.exec", {"line": "echo a\x1b[2Jb\x00c\nd"})
        out = d.get("output", "")
        check("terminal control bytes rejected", st == 200 and "invalid input" in out, f"status={st} {out[:80]}")
        st, d, _ = srv.agent("term.exec", {"line": "cat /etc/motd"})
        st, _, data = srv.raw_req("GET", "/api/screen", token=TOKEN)
        scr = json.loads(data)
        printable = all(len(x) == 80 and all(32 <= ord(c) < 127 for c in x) for x in scr["lines"])
        check("screen stays exactly 24x80 printable ASCII", printable and len(scr["lines"]) == 24, str(len(scr["lines"])))
        st, root_hdrs, root_html = srv.raw_req("GET", "/", token=None)
        root_lower = {k.lower(): v for k, v in root_hdrs.items()}
        csp = root_lower.get("content-security-policy", "")
        check("screen page CSP blocks framing and default network access", "frame-ancestors 'none'" in csp and "default-src 'none'" in csp and root_lower.get("x-frame-options") == "DENY")
        st, d, _ = srv.agent("term.read", {"limit": 18446744073709551615})
        check("term.read huge limit clamped", st == 200 and len(d.get("lines", [])) <= 300, str(len(d.get("lines", []))))
        st, d, _ = srv.agent("term.exec", {"line": "clear"})
        for i in range(150):
            srv.agent("term.exec", {"line": f"echo line{i}"})
        st, d, _ = srv.agent("term.read", {"limit": 0})
        check("terminal transcript bounded under spam", st == 200 and len(d["lines"]) <= 300, str(len(d.get("lines", []))))

        # stored XSS payload is not reflected into the HTML shell and screen remains plain text
        payload = "<script>alert(1)</script><img src=x onerror=alert(2)>"
        srv.agent("fs.write", {"path": "/home/xss.txt", "content": payload})
        srv.agent("term.exec", {"line": "cat /home/xss.txt"})
        st, _, html = srv.raw_req("GET", "/", token=None)
        check("stored payload not injected into HTML shell", payload.encode() not in html and b"alert(1)" not in html)
        st, _, data = srv.raw_req("GET", "/api/screen", token=TOKEN)
        scr = json.loads(data)
        check("screen JSON remains valid 80x24 grid", len(scr["lines"]) == 24 and all(len(x) == 80 for x in scr["lines"]))

        # ---- 8. headers / methods ----
        header_ok = True
        for method, path, token, body in [("GET", "/", None, None), ("GET", "/api/screen", None, None),
                                           ("GET", "/nope", None, None), ("GET", "/api/agent", TOKEN, None),
                                           ("POST", "/api/agent", TOKEN, b"{}")]:
            st, hdrs, data = srv.raw_req(method, path, token=token, body=body)
            lower = {k.lower(): v for k, v in hdrs.items()}
            if lower.get("x-content-type-options") != "nosniff" or lower.get("referrer-policy") != "no-referrer" or lower.get("cache-control") != "no-store":
                header_ok = False
                print("  missing headers on", method, path, st, hdrs)
            if "access-control-allow-origin" in lower:
                header_ok = False
        check("security headers on every response and no CORS wildcard", header_ok)
        st, hdrs, _ = srv.raw_req("GET", "/api/agent")
        check("wrong method on /api/agent is 405 (not executed)", st == 405, f"status={st}")

        # ---- 9. concurrency / slow clients ----
        def one(i):
            st, d, _ = srv.agent("term.exec", {"line": f"echo c{i}"})
            return st == 200 and d.get("ok")
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
            ok_count = sum(1 for r in ex.map(one, range(16)) if r)
        check("16 concurrent requests all answered", ok_count == 16, str(ok_count))

        slow = []
        for _ in range(4):
            s = socket.create_connection(("127.0.0.1", srv.port), timeout=3)
            s.sendall(b"POST /api/agent HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n{\"method\":")
            slow.append(s)
        try:
            st, d, _ = srv.agent("sys.info")
            check("slow partial clients do not block legitimate request", st == 200 and d.get("ok"), f"status={st}")
        finally:
            for s in slow:
                s.close()

        # ---- 10. route/auth bypass attempts ----
        bypass_ok = True
        for method, path in [("GET", "/api/screen/"), ("GET", "//api/screen"), ("GET", "/API/screen"),
                             ("GET", "/api/agent/../screen"), ("GET", "/api/%73creen"),
                             ("GET", "/api/agent?x=1"), ("POST", "/api/agent/")]:
            try:
                st, _, data = srv.raw_req(method, path, token=None, body=b"{}" if method == "POST" else None)
            except Exception:
                continue
            if st == 200 and b'"lines"' in data:
                bypass_ok = False
                print("  auth bypass:", method, path, st)
        check("path/route normalization does not bypass auth", bypass_ok)

        # ---- 11. resource limits (destructive; run last) ----
        srv.restart()
        created = 0
        hit_limit = False
        for i in range(150):
            st, d, _ = srv.agent("fs.write", {"path": f"/home/f{i}.txt", "content": "x"})
            if st == 200:
                created += 1
            elif st == 400 and d.get("error", {}).get("code") == "too_many":
                hit_limit = True
                break
            else:
                print("  unexpected fs.write status", st, d)
                break
        check("file count limit enforced", hit_limit and created <= 120, f"created={created} hit_limit={hit_limit}")

        spawned = 0
        hit_proc_limit = False
        for i in range(100):
            st, d, _ = srv.agent("proc.spawn", {"name": f"p{i}"})
            if st == 200:
                spawned += 1
            elif st == 400 and d.get("error", {}).get("code") == "too_many":
                hit_proc_limit = True
                break
            else:
                print("  unexpected proc.spawn status", st, d)
                break
        check("process count limit enforced", hit_proc_limit and spawned <= 64, f"spawned={spawned} hit={hit_proc_limit}")
        survive("limits")

        # auth still works after all attacks
        st, _, data = srv.raw_req("GET", "/api/screen", token=TOKEN)
        check("OS still healthy after all attacks", st == 200 and json.loads(data)["ok"] and srv.alive())
    finally:
        srv.stop()

    failed = [r for r in results if not r[1]]
    print(f"attack: {len(results) - len(failed)} passed, {len(failed)} failed")
    for name, _, detail in failed:
        print("  FAILED:", name, detail)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
