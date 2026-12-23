#!/usr/bin/env python3
"""SplashOS diagnostics: receives splash-report's problem reports and shows
them to the developers (https://diagnostics.splashos.com).

    POST /report        a report (JSON, schema 1: SplashReport src/report.rs)
    GET  /              problems, grouped, most frequent first   (password)
    GET  /problem/<id>  one problem: where it happens, its latest details
    GET  /report/<id>   one report as received (JSON)
    GET  /health        "ok"

Standard library only. Environment:
    DIAG_DB        SQLite file              (default /data/diagnostics.db)
    DIAG_PASSWORD  dashboard password; the user name is "splash". No
                   password: no dashboard, reports are still accepted.
    DIAG_PORT      port                     (default 8080)
    DIAG_PER_HOUR  reports per address per hour (default 60)
    DIAG_KEEP_DAYS reports older than this are deleted (default 180)

Behind a TLS proxy (compose.yaml: Caddy). The sender's address is only
used, as a salted hash that changes daily, for the rate limit; it is not
stored with the report.
"""

import base64
import gzip
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BYTES = 600 * 1024  # the client sends at most 512 KiB
MAX_PROBLEMS = 100
KINDS = ("crash", "service", "kernel", "update")
SCHEMA = """
CREATE TABLE IF NOT EXISTS report (
    id INTEGER PRIMARY KEY,
    received INTEGER NOT NULL,
    machine TEXT NOT NULL,
    os TEXT, version_id TEXT, image_version TEXT, variant TEXT,
    kernel TEXT, cpu TEXT, memory_mib INTEGER, vendor TEXT, product TEXT,
    raw BLOB NOT NULL,
    app TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS problem (
    id INTEGER PRIMARY KEY,
    report INTEGER NOT NULL REFERENCES report(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    signature TEXT NOT NULL,
    detail TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS problem_signature ON problem(signature);
CREATE INDEX IF NOT EXISTS problem_report ON problem(report);
CREATE INDEX IF NOT EXISTS report_received ON report(received);
"""


def signature(kind, title):
    """Problems that are the same thing: numbers (pids, addresses, test
    binary hashes) do not make them different."""
    t = re.sub(r"[0-9a-f]{8,}", "#", title.lower())
    t = re.sub(r"\d+", "#", t)
    return hashlib.sha256(f"{kind}\0{t}".encode()).hexdigest()[:16]


def validate(r):
    """The report if it is one (schema 1), else None."""
    if not isinstance(r, dict) or r.get("schema") != 1:
        return None
    m = r.get("machine")
    p = r.get("problems")
    if not isinstance(m, str) or not re.fullmatch(r"[0-9a-f]{32}", m):
        return None
    if not isinstance(p, list) or not 0 < len(p) <= MAX_PROBLEMS:
        return None
    for x in p:
        if not isinstance(x, dict) or x.get("kind") not in KINDS:
            return None
        if not isinstance(x.get("title"), str) or not isinstance(x.get("detail"), str):
            return None
    # app: a program outside SplashOS that reports by itself (name, version)
    for k in ("os", "hardware", "app"):
        if not isinstance(r.get(k, {}), dict):
            return None
    return r


class Store:
    def __init__(self, path, keep_days=180):
        if path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("PRAGMA foreign_keys = ON")
        self.db.execute("PRAGMA journal_mode = WAL")
        self.db.executescript(SCHEMA)
        # a database from before programs reported by themselves
        if "app" not in [c[1] for c in self.db.execute("PRAGMA table_info(report)")]:
            self.db.execute("ALTER TABLE report ADD COLUMN app TEXT NOT NULL DEFAULT ''")
        self.lock = threading.Lock()
        self.keep = keep_days * 86400

    def add(self, r, now=None):
        now = int(time.time() if now is None else now)
        o, h, a = r.get("os", {}), r.get("hardware", {}), r.get("app", {})
        s = lambda d, k: str(d.get(k, ""))[:200]
        with self.lock, self.db:
            cur = self.db.execute(
                "INSERT INTO report (received, machine, os, version_id, image_version, variant, kernel,"
                " cpu, memory_mib, vendor, product, raw, app) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (now, r["machine"], s(o, "name"), s(o, "version_id"), s(o, "image_version"), s(o, "variant"),
                 str(r.get("kernel", ""))[:100], s(h, "cpu"), h["memory_mib"] if isinstance(h.get("memory_mib"), int) else 0,
                 s(h, "vendor"), s(h, "product"), gzip.compress(json.dumps(r).encode()),
                 f"{s(a, 'name')} {s(a, 'version')}".strip()),
            )
            rid = cur.lastrowid
            self.db.executemany(
                "INSERT INTO problem (report, kind, title, signature, detail) VALUES (?,?,?,?,?)",
                [(rid, p["kind"], p["title"][:300], signature(p["kind"], p["title"]), p["detail"]) for p in r["problems"]],
            )
            self.db.execute("DELETE FROM report WHERE received < ?", (now - self.keep,))
        return rid

    def groups(self, since=0):
        with self.lock:
            return self.db.execute(
                "SELECT p.signature, p.kind, MAX(p.title), COUNT(*), COUNT(DISTINCT r.machine), MAX(r.received),"
                " MAX(p.id), GROUP_CONCAT(DISTINCT COALESCE(NULLIF(r.app, ''), NULLIF(r.image_version, '')))"
                " FROM problem p JOIN report r ON r.id = p.report WHERE r.received >= ?"
                " GROUP BY p.signature ORDER BY COUNT(DISTINCT r.machine) DESC, COUNT(*) DESC LIMIT 500",
                (since,),
            ).fetchall()

    def problem(self, pid):
        with self.lock:
            row = self.db.execute(
                "SELECT p.kind, p.title, p.signature, p.detail, r.id, r.received, r.os, r.image_version, r.kernel,"
                " r.cpu, r.memory_mib, r.vendor, r.product, r.app FROM problem p JOIN report r ON r.id = p.report WHERE p.id = ?",
                (pid,),
            ).fetchone()
            if not row:
                return None, []
            others = self.db.execute(
                "SELECT p.id, r.received, COALESCE(NULLIF(r.app, ''), r.image_version), r.kernel, r.product FROM problem p JOIN report r ON r.id = p.report"
                " WHERE p.signature = ? ORDER BY r.received DESC LIMIT 50",
                (row[2],),
            ).fetchall()
            return row, others

    def raw(self, rid):
        with self.lock:
            row = self.db.execute("SELECT raw FROM report WHERE id = ?", (rid,)).fetchone()
        return gzip.decompress(row[0]) if row else None


class Limiter:
    """Reports per address per hour; addresses only as a daily-salted hash."""

    def __init__(self, per_hour):
        self.per_hour = per_hour
        self.counts = {}
        self.salt = (None, b"")
        self.lock = threading.Lock()

    def allow(self, addr, now=None):
        now = time.time() if now is None else now
        day, hour = int(now // 86400), int(now // 3600)
        with self.lock:
            if self.salt[0] != day:
                self.salt = (day, secrets.token_bytes(16))
                self.counts.clear()
            key = (hashlib.sha256(self.salt[1] + addr.encode()).hexdigest()[:24], hour)
            self.counts = {k: v for k, v in self.counts.items() if k[1] >= hour - 1}
            n = self.counts.get(key, 0)
            if n >= self.per_hour:
                return False
            self.counts[key] = n + 1
            return True


def when(ts):
    return time.strftime("%Y-%m-%d %H:%M", time.gmtime(ts))


PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{title} · SplashOS diagnostics</title>
<style>
body{{font:15px/1.45 system-ui,sans-serif;margin:0;background:#fafafa;color:#222}}
header{{background:#1c71d8;color:#fff;padding:14px 24px;font-weight:600}} header a{{color:#fff;text-decoration:none}}
main{{padding:20px 24px;max-width:1200px}} table{{border-collapse:collapse;width:100%;background:#fff}}
th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid #e5e5e5;vertical-align:top}} th{{font-weight:600;color:#555}}
td.n{{text-align:right;font-variant-numeric:tabular-nums}} a{{color:#1a5fb4}}
.kind{{display:inline-block;min-width:56px;padding:1px 8px;border-radius:10px;font-size:12px;background:#e8e8e8}}
.crash{{background:#fbd4d0}} .service{{background:#fde7b0}} .kernel{{background:#d9d0f5}} .update{{background:#cfe6fb}}
pre{{background:#fff;border:1px solid #e5e5e5;padding:12px;overflow:auto;white-space:pre-wrap;font-size:13px}}
nav a{{margin-right:14px}} .muted{{color:#777}}
</style></head><body><header><a href="/">SplashOS diagnostics</a></header><main>{body}</main></body></html>"""


def page(title, body):
    return PAGE.format(title=html.escape(title), body=body).encode()


def make_handler(store, limiter, password):
    class Handler(BaseHTTPRequestHandler):
        server_version = "splash-diagnostics/1"
        sys_version = ""

        def log_message(self, fmt, *args):  # no addresses in the logs
            pass

        def send(self, code, body=b"", ctype="text/plain; charset=utf-8", extra=()):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in extra:
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def client(self):
            # the proxy (Caddy) puts the real address first
            fwd = self.headers.get("X-Forwarded-For", "")
            return fwd.split(",")[0].strip() or self.client_address[0]

        def do_POST(self):
            if self.path.rstrip("/") != "/report":
                return self.send(404, b"not found\n")
            if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
                return self.send(415, b"application/json only\n")
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = 0
            if not 0 < length <= MAX_BYTES:
                return self.send(413, b"too large\n")
            body = self.rfile.read(length)
            try:
                r = validate(json.loads(body))
            except (ValueError, RecursionError):
                r = None
            if r is None:
                return self.send(400, b"not a SplashOS report\n")
            if not limiter.allow(self.client()):
                return self.send(429, b"too many reports\n", extra=[("Retry-After", "3600")])
            store.add(r)
            self.send(204)

        def authorized(self):
            if not password:
                return False
            auth = self.headers.get("Authorization", "")
            if not auth.startswith("Basic "):
                return False
            try:
                user, _, pw = base64.b64decode(auth[6:]).decode().partition(":")
            except ValueError:
                return False
            return hmac.compare_digest(user, "splash") & hmac.compare_digest(pw.encode(), password.encode())

        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):
            path = self.path.split("?")[0]
            if path == "/health":
                return self.send(200, b"ok\n")
            if not password:
                return self.send(404, b"no dashboard (DIAG_PASSWORD is not set)\n")
            if not self.authorized():
                return self.send(401, b"login required\n", extra=[("WWW-Authenticate", 'Basic realm="SplashOS diagnostics", charset="UTF-8"')])
            m = re.fullmatch(r"/problem/(\d+)", path)
            if m:
                return self.problem(int(m.group(1)))
            m = re.fullmatch(r"/report/(\d+)", path)
            if m:
                raw = store.raw(int(m.group(1)))
                return self.send(200, raw, "application/json") if raw else self.send(404, b"not found\n")
            if path == "/":
                return self.index()
            self.send(404, b"not found\n")

        def index(self):
            q = self.path.partition("?")[2]
            days = {"day": 1, "week": 7, "month": 30}.get(q.removeprefix("last="), 0)
            since = time.time() - days * 86400 if days else 0
            rows = "".join(
                f'<tr><td><span class="kind {k}">{k}</span></td><td><a href="/problem/{last}">{html.escape(t)}</a></td>'
                f'<td class="n">{n}</td><td class="n">{machines}</td><td>{html.escape(images or "")}</td><td>{when(seen)}</td></tr>'
                for _, k, t, n, machines, seen, last, images in store.groups(since)
            )
            nav = '<nav><a href="/">all</a><a href="/?last=month">last 30 days</a><a href="/?last=week">last 7 days</a><a href="/?last=day">last day</a></nav>'
            body = nav + (
                f"<table><tr><th>Kind</th><th>Problem</th><th class=n>Reports</th><th class=n>Computers</th><th>Versions</th><th>Last seen (UTC)</th></tr>{rows}</table>"
                if rows else '<p class="muted">No reports yet.</p>'
            )
            self.send(200, page("Problems", body), "text/html; charset=utf-8")

        def problem(self, pid):
            row, others = store.problem(pid)
            if not row:
                return self.send(404, b"not found\n")
            kind, title, _, detail, rid, received, osn, image, kernel, cpu, mem, vendor, product, app = row
            e = html.escape
            facts = (
                f"<p><span class='kind {kind}'>{kind}</span> {when(received)} UTC · {e(app) + " · " if app else ""}{e(osn)} {e(image)} · kernel {e(kernel)}"
                f"<br><span class=muted>{e(vendor)} {e(product)} · {e(cpu)} · {mem} MiB · <a href='/report/{rid}'>whole report</a></span></p>"
            )
            seen = "".join(
                f"<tr><td><a href='/problem/{i}'>{when(t)}</a></td><td>{e(im)}</td><td>{e(k)}</td><td>{e(p)}</td></tr>" for i, t, im, k, p in others
            )
            body = (
                f"<h2>{e(title)}</h2>{facts}<pre>{e(detail)}</pre><h3>Occurrences</h3>"
                f"<table><tr><th>When (UTC)</th><th>Version</th><th>Kernel</th><th>Computer</th></tr>{seen}</table>"
            )
            self.send(200, page(title, body), "text/html; charset=utf-8")

    return Handler


def serve(store, limiter, password, port):
    httpd = ThreadingHTTPServer(("0.0.0.0", port), make_handler(store, limiter, password))
    httpd.daemon_threads = True
    return httpd


def main():
    store = Store(os.environ.get("DIAG_DB", "/data/diagnostics.db"), int(os.environ.get("DIAG_KEEP_DAYS", "180")))
    limiter = Limiter(int(os.environ.get("DIAG_PER_HOUR", "60")))
    password = os.environ.get("DIAG_PASSWORD", "")
    port = int(os.environ.get("DIAG_PORT", "8080"))
    print(f"splash-diagnostics on :{port}, dashboard {'on' if password else 'off (set DIAG_PASSWORD)'}", flush=True)
    serve(store, limiter, password, port).serve_forever()


if __name__ == "__main__":
    main()
