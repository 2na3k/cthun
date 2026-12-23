#!/usr/bin/env python3
"""End-to-end test: boots the cthun binary and exercises the screen + agent protocol."""
import http.client
import json
import os
import socket
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("CTHUN_BIN", os.path.join(ROOT, "cthun"))
TOKEN = "e2e-token-0123456789abcdef"


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def req(port, method, path, token=None, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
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


def agent(port, method, params=None, token=TOKEN):
    payload = {"method": method}
    if params is not None:
        payload["params"] = params
    st, hdrs, data = req(port, "POST", "/api/agent", token=token, body=payload)
    try:
        return st, json.loads(data.decode("utf-8")), hdrs
    except Exception:
        return st, {"raw": data.decode("utf-8", "replace")}, hdrs


def main():
    port = free_port()
    env = dict(os.environ, CTHUN_PORT=str(port), CTHUN_TOKEN=TOKEN)
    log = open(os.path.join(ROOT, ".e2e.log"), "w+")
    proc = subprocess.Popen([BIN], env=env, stdout=log, stderr=subprocess.STDOUT)
    passed = 0
    failed = 0

    def check(name, cond, detail=""):
        nonlocal passed, failed
        if cond:
            passed += 1
            print("PASS", name)
        else:
            failed += 1
            print("FAIL", name, detail)

    try:
        deadline = time.time() + 8
        while time.time() < deadline:
            try:
                st, _, _ = req(port, "GET", "/healthz")
                if st == 200:
                    break
            except Exception:
                time.sleep(0.05)
        else:
            raise RuntimeError("server did not start")

        st, hdrs, data = req(port, "GET", "/")
        html = data.decode("utf-8", "replace")
        check("GET / serves screen html", st == 200 and "cthun" in html and "<pre id=\"screen\"" in html)
        check("GET / has CSP and nosniff", "Content-Security-Policy" in hdrs and hdrs.get("X-Content-Type-Options") == "nosniff")
        check("GET / does not leak token", TOKEN not in html)

        st, hdrs, data = req(port, "GET", "/healthz")
        check("GET /healthz", st == 200 and json.loads(data) == {"ok": True, "os": "cthun", "version": "0.1.0"})

        st, _, data = req(port, "GET", "/api/protocol")
        manifest = json.loads(data)
        names = {m["name"] for m in manifest["methods"]}
        check("GET /api/protocol lists methods", st == 200 and {"term.exec", "fs.write", "proc.spawn", "screen.read"} <= names)
        check("protocol manifest does not leak token", TOKEN not in data.decode())

        st, _, _ = req(port, "GET", "/api/screen")
        check("screen requires auth", st == 401)
        st, _, _ = req(port, "GET", "/api/screen", token="wrong")
        check("screen rejects wrong token", st == 401)

        st, hdrs, data = req(port, "GET", "/api/screen", token=TOKEN)
        scr = json.loads(data)
        check("screen 80x24", st == 200 and scr["width"] == 80 and scr["height"] == 24 and len(scr["lines"]) == 24 and all(len(x) == 80 for x in scr["lines"]))
        check("screen has prompt and no raw control bytes", any(x.startswith("cthun> ") for x in scr["lines"]) and not any(ord(c) < 32 or ord(c) > 126 for x in scr["lines"] for c in x))

        st, d, _ = agent(port, "term.exec", {"line": "help"})
        check("term.exec help", st == 200 and d["ok"] and "commands:" in d["output"])
        st, d, _ = agent(port, "term.exec", {"line": "write /home/hello.txt hello from e2e"})
        check("term.exec write", st == 200 and d["output"] == "wrote 14 bytes to /home/hello.txt", d)
        st, d, _ = agent(port, "term.exec", {"line": "cat /home/hello.txt"})
        check("term.exec cat", st == 200 and d["output"] == "hello from e2e")
        st, d, _ = agent(port, "term.exec", {"line": "ls /home"})
        check("term.exec ls", st == 200 and "hello.txt" in d["output"] and "README" in d["output"])
        st, d, _ = agent(port, "term.exec", {"line": "mkdir /home/sub"})
        check("term.exec mkdir", st == 200 and d["output"] == "")
        st, d, _ = agent(port, "term.exec", {"line": "rm /home/sub"})
        check("term.exec rm", st == 200 and d["output"] == "")

        st, d, _ = agent(port, "fs.write", {"path": "/home/api.txt", "content": "api content"})
        check("fs.write", st == 200 and d["ok"] and d["size"] == 11, d)
        st, d, _ = agent(port, "fs.read", {"path": "/home/api.txt"})
        check("fs.read", st == 200 and d["content"] == "api content")
        st, d, _ = agent(port, "fs.list", {"path": "/home"})
        check("fs.list", st == 200 and any(e["name"] == "api.txt" and e["kind"] == "file" for e in d["entries"]))
        st, d, _ = agent(port, "fs.mkdir", {"path": "/home/dir"})
        check("fs.mkdir", st == 200 and d["ok"])
        st, d, _ = agent(port, "fs.remove", {"path": "/home/dir"})
        check("fs.remove", st == 200 and d["ok"])

        st, d, _ = agent(port, "proc.spawn", {"name": "worker"})
        pid = d.get("pid")
        check("proc.spawn", st == 200 and d["ok"] and pid == 3, d)
        st, d, _ = agent(port, "proc.list")
        check("proc.list", st == 200 and any(p["name"] == "worker" for p in d["procs"]))
        st, d, _ = agent(port, "proc.kill", {"pid": pid})
        check("proc.kill", st == 200 and d["ok"])
        st, d, _ = agent(port, "proc.kill", {"pid": 1})
        check("proc.kill protects init", st == 403 and d["error"]["code"] == "protected")

        st, d, _ = agent(port, "sys.info")
        check("sys.info", st == 200 and d["os"] == "cthun" and d["version"] == "0.1.0" and d["procs"] >= 2)

        st, d, _ = agent(port, "term.exec", {"line": "spawn job 1"})
        check("sleeping job spawns", st == 200 and "spawned pid" in d["output"])

        agent(port, "fs.write", {"path": "/home/evil.txt", "content": "red \x1b[31m <b>x</b>"})
        st, d, _ = agent(port, "term.exec", {"line": "cat /home/evil.txt"})
        st, _, data = req(port, "GET", "/api/screen", token=TOKEN)
        scr = json.loads(data)
        joined = "\n".join(scr["lines"])
        check("screen sanitizes escape bytes", "?[31m" in joined and "\x1b" not in joined and all(len(x) == 80 for x in scr["lines"]))

        st, d, _ = agent(port, "screen.clear")
        check("screen.clear", st == 200 and d["ok"])
        st, d, _ = agent(port, "screen.read")
        check("screen.read after clear", st == 200 and any(x.startswith("cthun> ") for x in d["lines"]))
        st, d, _ = agent(port, "term.read", {"limit": 2})
        check("term.read", st == 200 and isinstance(d["lines"], list))

        st, d, _ = agent(port, "nope")
        check("unknown method 404", st == 404 and d["error"]["code"] == "unknown_method")
        st, d, _ = agent(port, "fs.read", {"path": "../../etc/passwd"})
        check("traversal rejected", st == 400 and d["error"]["code"] == "bad_path")

        log.seek(0)
        log_text = log.read()
        check("boot log hides env token", TOKEN not in log_text and "boot ok" in log_text)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
        log.close()
    print(f"e2e: {passed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
