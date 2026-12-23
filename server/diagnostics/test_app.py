"""Tests for app.py against a real server on a free port:
python3 -m unittest server/diagnostics/test_app.py"""

import base64
import json
import os
import sqlite3
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(__file__))
import app  # noqa: E402

MACHINE = "0123456789abcdef0123456789abcdef"


def report(*problems, machine=MACHINE, image="20261209.1"):
    return {
        "schema": 1,
        "machine": machine,
        "os": {"name": "SplashOS DEV", "version_id": "dev-0.0.1", "image_version": image, "variant": "desktop"},
        "kernel": "7.1.8",
        "hardware": {"cpu": "AMD Ryzen 7", "memory_mib": 16000, "vendor": "LENOVO", "product": "ThinkPad"},
        "problems": [{"kind": k, "title": t, "detail": d} for k, t, d in problems],
    }


class Server(unittest.TestCase):
    def setUp(self):
        self.store = app.Store(":memory:")
        self.limiter = app.Limiter(3)
        self.httpd = app.serve(self.store, self.limiter, "secret", 0)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def req(self, path, body=None, ctype="application/json", auth=("splash", "secret"), headers=None, method=None):
        data = body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode()
        r = urllib.request.Request(self.url + path, data=data, method=method)
        if data is not None:
            r.add_header("Content-Type", ctype)
        if auth:
            r.add_header("Authorization", "Basic " + base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode())
        for k, v in (headers or {}).items():
            r.add_header(k, v)
        try:
            with urllib.request.urlopen(r) as resp:
                return resp.status, resp.read().decode(), dict(resp.headers)
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode(), dict(e.headers)

    def test_a_program_outside_splashos(self):
        r = report(("crash", "Surf crashed (SIGSEGV) in libcef.so", "a trace"), image="")
        r["app"] = {"name": "Surf", "version": "<1.2>"}
        self.assertEqual(self.req("/report", r)[0], 204)
        text = self.req("/")[1]
        self.assertIn("Surf &lt;1.2&gt;", text)
        pid = text.split('href="/problem/')[1].split('"')[0]
        self.assertEqual(self.req("/problem/" + pid)[1].count("Surf &lt;1.2&gt;"), 2, "its facts and its occurrence")
        self.assertEqual(self.req("/report", {**r, "app": "Surf"})[0], 400)

    def test_an_older_database(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "old.db")
            old = sqlite3.connect(path)
            old.executescript(app.SCHEMA.replace(",\n    app TEXT NOT NULL DEFAULT ''", ""))
            old.execute("INSERT INTO report (id, received, machine, image_version, raw) VALUES (1, 1, 'm', 'old.1', x'')")
            old.execute("INSERT INTO problem (report, kind, title, signature, detail) VALUES (1, 'crash', 't', 's', 'd')")
            old.commit()
            old.close()
            for _ in range(2):
                store = app.Store(path)
                self.assertEqual(store.groups()[0][7], "old.1")
                store.db.close()

    def test_receives_and_shows_reports(self):
        crash = ("crash", "nautilus crashed (SIGSEGV)", "#0 g_free (libglib-2.0.so.0)")
        self.assertEqual(self.req("/report", report(crash, ("service", "bluetooth.service failed", "no adapter")), headers={"X-Forwarded-For": "1.1.1.1"})[0], 204)
        self.assertEqual(self.req("/report/", report(crash, machine="f" * 32, image="20261210.1"), headers={"X-Forwarded-For": "2.2.2.2"})[0], 204)

        code, text, h = self.req("/")
        self.assertEqual(code, 200)
        self.assertIn("text/html", h["Content-Type"])
        self.assertLess(text.index("nautilus crashed"), text.index("bluetooth.service failed"), "most computers first")
        self.assertIn("20261209.1", text)
        row = text[text.index("nautilus crashed"):].split("</tr>")[0]
        self.assertIn('<td class="n">2</td><td class="n">2</td>', row)
        for q in ("day", "week", "month", "bogus"):
            self.assertIn("nautilus crashed", self.req("/?last=" + q)[1])

        pid = text.split('href="/problem/')[1].split('"')[0]
        code, page, _ = self.req("/problem/" + pid)
        self.assertEqual(code, 200)
        self.assertIn("g_free", page)
        self.assertEqual(page.count("<a href='/problem/"), 2, "both occurrences")
        rid = page.split("href='/report/")[1].split("'")[0]
        code, raw, h = self.req("/report/" + rid)
        self.assertEqual((code, json.loads(raw)["problems"][0]["title"]), (200, "nautilus crashed (SIGSEGV)"))
        self.assertEqual(self.req("/problem/999")[0], 404)
        self.assertEqual(self.req("/report/999")[0], 404)
        self.assertEqual(self.req("/nope")[0], 404)

    def test_html_is_escaped(self):
        self.req("/report", report(("crash", "<script>x</script> crashed", "<b>")))
        text = self.req("/")[1]
        self.assertNotIn("<script>x", text)
        self.assertIn("&lt;script&gt;", text)
        pid = text.split('href="/problem/')[1].split('"')[0]
        self.assertIn("&lt;b&gt;", self.req("/problem/" + pid)[1])

    def test_refuses_what_is_not_a_report(self):
        good = report(("kernel", "Kernel errors", "x"))
        bad = [
            b"not json", json.dumps([1]).encode(), b"[" * 100 + b"]" * 100,
            {**good, "schema": 2}, {**good, "machine": "x"}, {**good, "problems": []},
            {**good, "problems": [{"kind": "evil", "title": "t", "detail": "d"}]},
            {**good, "problems": [{"kind": "crash", "title": 1, "detail": "d"}]},
            {**good, "problems": [good["problems"][0]] * 101}, {**good, "os": "x"},
        ]
        for b in bad:
            self.assertEqual(self.req("/report", b)[0], 400, b)
        self.assertEqual(self.req("/report", good, ctype="text/plain")[0], 415)
        self.assertEqual(self.req("/report", b"x" * (app.MAX_BYTES + 1))[0], 413)
        self.assertEqual(self.req("/elsewhere", good)[0], 404)
        self.assertIn("No reports yet", self.req("/")[1], "nothing was stored")

    def test_rate_limit_per_address(self):
        r = report(("kernel", "Kernel errors", "x"))
        for _ in range(3):
            self.assertEqual(self.req("/report", r, headers={"X-Forwarded-For": "9.9.9.9, 10.0.0.1"})[0], 204)
        code, _, h = self.req("/report", r, headers={"X-Forwarded-For": "9.9.9.9"})
        self.assertEqual((code, h.get("Retry-After")), (429, "3600"))
        self.assertEqual(self.req("/report", r, headers={"X-Forwarded-For": "8.8.8.8"})[0], 204)
        # a new hour, a new day
        lim = app.Limiter(1)
        self.assertTrue(lim.allow("a", 0))
        self.assertFalse(lim.allow("a", 10))
        self.assertTrue(lim.allow("a", 3600))
        self.assertTrue(lim.allow("a", 86400 * 2))

    def test_dashboard_login(self):
        self.assertEqual(self.req("/health", auth=None)[0:2], (200, "ok\n"))
        code, _, h = self.req("/", auth=None)
        self.assertEqual(code, 401)
        self.assertIn("Basic", h["WWW-Authenticate"])
        self.assertEqual(self.req("/", auth=("splash", "wrong"))[0], 401)
        self.assertEqual(self.req("/", auth=("admin", "secret"))[0], 401)
        self.assertEqual(self.req("/", headers={"Authorization": "Basic !!!"}, auth=None)[0], 401)
        self.assertEqual(self.req("/", method="HEAD")[0], 200)

    def test_no_password_no_dashboard(self):
        httpd = app.serve(self.store, self.limiter, "", 0)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            url = f"http://127.0.0.1:{httpd.server_address[1]}"
            with self.assertRaises(urllib.error.HTTPError) as e:
                urllib.request.urlopen(url + "/")
            self.assertEqual(e.exception.code, 404)
            r = urllib.request.Request(url + "/report", data=json.dumps(report(("kernel", "k", "d"))).encode(), headers={"Content-Type": "application/json"})
            self.assertEqual(urllib.request.urlopen(r).status, 204, "reports still come in")
        finally:
            httpd.shutdown()
            httpd.server_close()


class Units(unittest.TestCase):
    def test_signature_ignores_numbers(self):
        self.assertEqual(app.signature("crash", "gui-815224726a7320b9 crashed (SIGABRT)"), app.signature("crash", "gui-5cdfa8e9825a58b4 crashed (SIGABRT)"))
        self.assertEqual(app.signature("service", "user@1000.service failed"), app.signature("service", "user@1001.service failed"))
        self.assertNotEqual(app.signature("crash", "a crashed"), app.signature("service", "a crashed"))
        self.assertNotEqual(app.signature("crash", "a crashed (SIGSEGV)"), app.signature("crash", "b crashed (SIGSEGV)"))

    def test_old_reports_expire(self):
        s = app.Store(":memory:", keep_days=1)
        s.add(report(("kernel", "old", "d")), now=1000)
        s.add(report(("kernel", "new", "d")), now=1000 + 2 * 86400)
        self.assertEqual([g[2] for g in s.groups()], ["new"])
        self.assertEqual(s.db.execute("SELECT COUNT(*) FROM problem").fetchone()[0], 1, "problems go with their report")

    def test_store_on_disk(self):
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "sub", "diag.db")
            app.Store(p).add(report(("kernel", "k", "d")))
            self.assertEqual(len(app.Store(p).groups()), 1)


if __name__ == "__main__":
    unittest.main()
