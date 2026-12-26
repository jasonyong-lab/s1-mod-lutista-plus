#!/usr/bin/env python3
"""Regression suite for the offline /flash uploader and its S1_WEB embedding.

Covers: ARM build + gzip embedding + ELF size, pure JS SFT1/URL/metadata rules,
and headless Chrome end-to-end uploads through two real local HTTP servers.
No third-party Python or Node modules are required. Run:

    python3 -B tools/test_flash_uploader.py
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import html as html_mod
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
import zlib


ROOT = Path(__file__).resolve().parents[1]
FLASH_HTML = ROOT / "firmware/linux/web/flash.html"
INDEX_HTML = ROOT / "firmware/linux/web/index.html"
WEB_C = ROOT / "firmware/linux/s1_web.c"
BUILD_PY = ROOT / "tools/build_lutista.py"
ELF_LIMIT = 0x40000


def ensure_arm_toolchain() -> None:
    """Make the documented local ARM toolchain visible without touching PATH globally."""
    if shutil.which("arm-none-eabi-gcc"):
        return
    candidates = []
    env_bin = os.environ.get("S1_ARM_BIN")
    if env_bin:
        candidates.append(Path(env_bin))
    for base in (ROOT.parent.parent / ".build-tools/arm13", Path("D:/lumixs1/.build-tools/arm13")):
        if base.is_dir():
            candidates.extend(sorted(base.glob("*/bin")))
    for bin_dir in candidates:
        if (bin_dir / ("arm-none-eabi-gcc.exe" if os.name == "nt" else "arm-none-eabi-gcc")).is_file():
            os.environ["PATH"] = str(bin_dir) + os.pathsep + os.environ.get("PATH", "")
            return


def load_build_module():
    spec = importlib.util.spec_from_file_location("s1_build_lutista_under_test", BUILD_PY)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


ensure_arm_toolchain()
BUILD = load_build_module()


def extract_script(page: str, script_id: str) -> str:
    m = re.search(r'<script id="' + re.escape(script_id) + r'">(.*?)</script>', page, re.S)
    if not m:
        raise AssertionError(f"missing inline script #{script_id}")
    return m.group(1)


def extract_c_array(header: str, name: str) -> bytes:
    m = re.search(r"static const uint8_t " + re.escape(name) + r"\[(\d+)\] = \{(.*?)\};", header, re.S)
    if not m:
        raise AssertionError(f"missing generated array {name}")
    expected = int(m.group(1))
    data = bytes(int(token, 16) for token in re.findall(r"0x([0-9a-fA-F]+)u", m.group(2)))
    if len(data) != expected:
        raise AssertionError(f"{name}: declared {expected}, decoded {len(data)}")
    return data


def make_sft(session: int = 0x1A2B3C, tag: int = 3, count: int = 3, flags: int = 0) -> bytes:
    """Structurally valid SFT1 fixture (the uploader validates structure, not semantics)."""
    header = struct.pack(
        "<20I", 0x31544653, 1, 80, 32, session, tag, 0, 0,
        0, 0, 1000, 2000, count, flags, 0, 1000, 0x00010001, 0x00020004, 0, 0,
    )
    rows = b"".join(struct.pack("<8I", i * 10, i * 10, 1, 0x100, 0x300, 0, 0, 0) for i in range(count))
    raw = header + rows
    return raw + struct.pack("<I", zlib.crc32(raw) & 0xFFFFFFFF)


class BuildAndStaticTests(unittest.TestCase):
    def build_with_collector(self, value: str | None):
        old = os.environ.get("S1_FLASH_COLLECTOR_URL")
        try:
            if value is None:
                os.environ.pop("S1_FLASH_COLLECTOR_URL", None)
            else:
                os.environ["S1_FLASH_COLLECTOR_URL"] = value
            with tempfile.TemporaryDirectory(prefix="s1-flash-build-") as td:
                out = Path(td) / "S1_WEB.ELF"
                BUILD.build_linux_web_elf(out)
                elf = out.read_bytes()
                header = (BUILD.BUILD_DIR / "s1_web_ui_gz.h").read_text(encoding="utf-8")
                return elf, header
        finally:
            if old is None:
                os.environ.pop("S1_FLASH_COLLECTOR_URL", None)
            else:
                os.environ["S1_FLASH_COLLECTOR_URL"] = old

    def test_elf_embeds_both_gzip_pages_and_stays_under_staging_limit(self):
        elf, header = self.build_with_collector(None)
        self.assertEqual(elf[:4], b"\x7fELF")
        self.assertLess(len(elf), ELF_LIMIT)
        self.assertGreater(len(elf), 4096)
        self.assertIn(b"/flash", elf)
        self.assertIn(b"/flash.html", elf)
        self.assertIn("k_flash_html_gz", header)
        self.assertEqual(gzip.decompress(extract_c_array(header, "k_index_html_gz")), INDEX_HTML.read_bytes())
        built = gzip.decompress(extract_c_array(header, "k_flash_html_gz"))
        expected = FLASH_HTML.read_bytes().replace(b'"__S1_FLASH_COLLECTOR__"', b'""')
        self.assertEqual(built, expected)
        self.assertNotIn(b"__S1_FLASH_COLLECTOR__", built)
        self.assertIn(b'var BUILD_COLLECTOR = "";', built)

        source = WEB_C.read_text(encoding="utf-8")
        self.assertRegex(source, r'seq\(target,\s*"/flash"\)')
        self.assertRegex(source, r'seq\(target,\s*"/flash\.html"\)')
        self.assertRegex(
            source,
            r'send_http_resp_ex\(cfd,\s*"200 OK",\s*"text/html; charset=utf-8",\s*'
            r'"Content-Encoding: gzip\\r\\nCache-Control: no-cache\\r\\n",\s*'
            r'k_flash_html_gz,\s*\(uint32_t\)sizeof\(k_flash_html_gz\)\);',
        )
        self.assertIn("Access-Control-Allow-Origin: *", source)

    def test_build_time_collector_is_ascii_json_and_invalid_values_fail(self):
        url = "https://collect.example.test/ingest/"
        elf, header = self.build_with_collector(url)
        self.assertLess(len(elf), ELF_LIMIT)
        built = gzip.decompress(extract_c_array(header, "k_flash_html_gz"))
        self.assertEqual(built.count(b"__S1_FLASH_COLLECTOR__"), 0)
        self.assertIn(("var BUILD_COLLECTOR = " + json.dumps(url) + ";").encode("ascii"), built)
        escaped = BUILD._js_string_for_html("</script>&")
        self.assertNotIn("<", escaped)
        self.assertNotIn(">", escaped)
        self.assertNotIn("&", escaped)
        self.assertIn("\\u003c/script\\u003e", escaped)
        with self.assertRaises(RuntimeError):
            with mock.patch.dict(os.environ, {"S1_FLASH_COLLECTOR_URL": "http://collector.example.test"}):
                BUILD._flash_collector_url()
        with self.assertRaises(RuntimeError):
            with mock.patch.dict(os.environ, {"S1_FLASH_COLLECTOR_URL": "https://example.test/?token=x"}):
                BUILD._flash_collector_url()
        with mock.patch.dict(os.environ, {"S1_FLASH_COLLECTOR_URL": "http://localhost:9000/base/"}):
            self.assertEqual(BUILD._flash_collector_url(), "http://localhost:9000/base/")

    def test_page_is_offline_mobile_capable_and_has_the_required_consent_text(self):
        page = FLASH_HTML.read_text(encoding="utf-8")
        self.assertEqual(page.count("__S1_FLASH_COLLECTOR__"), 1)
        self.assertNotRegex(page, r"<script\b[^>]*\bsrc\s*=")
        self.assertNotRegex(page, r"<link\b")
        self.assertNotRegex(page, r"<(?:img|iframe|video|audio|source|object|embed)\b")
        self.assertNotRegex(page, r"@import\b")
        self.assertNotRegex(page, r"url\s*\(\s*['\"]?https?://")
        self.assertIn("<style>", page)
        self.assertIn("<script id=\"flash-core\">", page)
        self.assertIn("<script id=\"flash-app\">", page)
        self.assertRegex(page, r'<details class="settings" id="settings">')
        self.assertRegex(page, r'<input id="uploadToken"[^>]*type="password"')
        self.assertIn("先在相机 FLASH → 导出到卡", page)
        self.assertIn("我同意将选中的机内记录上传到项目采集服务器用于分析。", page)
        self.assertIn("不会自动上传照片，也不会删除卡上的文件", page)
        self.assertIn("建议填写拍摄条件", page)
        self.assertIn("/api/flash/v1/sessions", page)
        self.assertIn("Content-Type", page)
        self.assertIn("application/vnd.s1.sft", page)
        self.assertIn('"X-Flash-Meta"', page)
        self.assertIn("Authorization", page)
        self.assertIn("schema: 1", page)
        self.assertNotIn("console.", page)
        self.assertNotIn("crypto.subtle", page)
        self.assertNotIn("DELETE", page)
        urls = set(re.findall(r"https?://[A-Za-z0-9.\-]+(?::\d+)?[A-Za-z0-9/._~:?#\[\]@!\$&'()*+,;=%-]*", page))
        self.assertEqual(urls, {"http://127.0.0.1", "http://localhost"})
        index = INDEX_HTML.read_text(encoding="utf-8")
        self.assertIn('href="/flash"', index)
        preview = (ROOT / "tools/dev_web_preview.py").read_text(encoding="utf-8")
        self.assertIn('FLASH_HTML_PATH', preview)
        self.assertIn('MOCK_FLASH_FILES', preview)

    def test_source_core_script_and_page_script_parse(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not on PATH")
        page = FLASH_HTML.read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory(prefix="s1-flash-jscheck-") as td:
            for script_id in ("flash-core", "flash-app"):
                path = Path(td) / f"{script_id}.js"
                path.write_text(extract_script(page, script_id), encoding="utf-8")
                proc = subprocess.run([node, "--check", str(path)], capture_output=True, text=True, timeout=20)
                self.assertEqual(proc.returncode, 0, proc.stderr)


class PureJsTests(unittest.TestCase):
    def test_core_is_public_and_loaded_in_browser(self):
        page = FLASH_HTML.read_text(encoding="utf-8")
        self.assertIn("root.S1FlashCore = api", page)
        self.assertIn("window.S1FlashCore", extract_script(page, "flash-app"))

    def test_pure_core_with_node(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not on PATH")
        page = FLASH_HTML.read_text(encoding="utf-8")
        core = extract_script(page, "flash-core")
        with tempfile.TemporaryDirectory(prefix="s1-flash-node-") as td:
            core_path = Path(td) / "flash-core.js"
            test_path = Path(td) / "flash-core.test.js"
            core_path.write_text(core, encoding="utf-8")
            test_path.write_text(NODE_PURE_TESTS.replace("__CORE_PATH__", json.dumps(str(core_path))), encoding="utf-8")
            proc = subprocess.run([node, str(test_path)], capture_output=True, text=True, timeout=30)
            self.assertEqual(proc.returncode, 0, proc.stdout + "\n" + proc.stderr)
            self.assertIn("pure-js-ok", proc.stdout)


class CameraServer:
    def __init__(self, files: dict[str, bytes], entries: list[dict], drive: str = "A", flash_page: bytes = b""):
        self.files = files
        self.entries = entries
        self.drive = drive
        self.flash_page = flash_page
        self.requests: list[dict] = []
        self.lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                parsed = urlsplit(self.path)
                with outer.lock:
                    outer.requests.append({"method": "GET", "target": self.path, "headers": dict(self.headers.items())})
                if parsed.path in ("/flash", "/flash.html"):
                    self.send_body(200, "text/html; charset=utf-8", outer.flash_page)
                elif parsed.path == "/__frame":
                    q = parse_qs(parsed.query, keep_blank_values=True)
                    width = max(240, min(2000, int(q.get("w", ["390"])[0])))
                    height = max(400, min(3000, int(q.get("h", ["900"])[0])))
                    wrapper = (
                        '<!doctype html><html><head><meta charset="utf-8"><title>frame</title></head>'
                        '<body style="margin:0;background:#090b10">'
                        f'<iframe src="/flash" style="display:block;width:{width}px;height:{height}px;border:0"></iframe>'
                        "</body></html>"
                    ).encode()
                    self.send_body(200, "text/html; charset=utf-8", wrapper)
                elif parsed.path == "/api/status":
                    body = json.dumps({"bridge_ver": 6, "drive": outer.drive, "wifi_state": 3}).encode()
                    self.send_body(200, "application/json", body)
                elif parsed.path == "/api/ls":
                    q = parse_qs(parsed.query, keep_blank_values=True)
                    if unquote(q.get("path", [""])[0]) != outer.drive + ":\\":
                        self.send_body(404, "application/json", b'{"error":"wrong root"}')
                    else:
                        self.send_body(200, "application/json", json.dumps(outer.entries).encode())
                elif parsed.path == "/api/file":
                    q = parse_qs(parsed.query, keep_blank_values=True)
                    data = outer.files.get(unquote(q.get("path", [""])[0]))
                    if data is None:
                        self.send_body(404, "text/plain", b"missing fixture")
                    else:
                        self.send_body(200, "application/vnd.s1.sft", data)
                else:
                    self.send_body(404, "text/plain", b"not found")

            def do_POST(self):
                with outer.lock:
                    outer.requests.append({"method": "POST", "target": self.path, "headers": dict(self.headers.items())})
                self.send_body(405, "text/plain", b"read only")

            def do_DELETE(self):
                with outer.lock:
                    outer.requests.append({"method": "DELETE", "target": self.path, "headers": dict(self.headers.items())})
                self.send_body(405, "text/plain", b"read only")

            def send_body(self, code: int, ctype: str, body: bytes):
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    @property
    def origin(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)


class CollectorServer:
    def __init__(self, token: str, fail_plan: dict[str, list[dict]]):
        self.token = token
        self.fail_plan = fail_plan
        self.posts: list[dict] = []
        self.preflights: list[dict] = []
        self.stats_requests: list[dict] = []
        self.responses: list[int] = []
        self.success_counts: dict[str, int] = {}
        self.lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def cors_headers(self, preflight: bool = False):
                origin = self.headers.get("Origin", "*")
                self.send_header("Access-Control-Allow-Origin", origin)
                if preflight:
                    self.send_header("Access-Control-Allow-Methods", "POST, GET, OPTIONS")
                    self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Flash-Meta")
                    self.send_header("Access-Control-Max-Age", "600")
                self.send_header("Vary", "Origin")

            def reply(self, code: int, ctype: str, body: bytes):
                self.send_response(code)
                self.cors_headers()
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def do_OPTIONS(self):
                with outer.lock:
                    outer.preflights.append({"target": self.path, "headers": dict(self.headers.items())})
                self.send_response(204)
                self.cors_headers(preflight=True)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_GET(self):
                parsed = urlsplit(self.path)
                with outer.lock:
                    outer.stats_requests.append({"target": self.path, "headers": dict(self.headers.items())})
                if parsed.path == "/__stats":
                    body = json.dumps({"posts": len(outer.posts), "preflights": len(outer.preflights)}).encode()
                    self.reply(200, "application/json", body)
                else:
                    self.reply(404, "application/json", b'{"error":"not found"}')

            def do_POST(self):
                parsed = urlsplit(self.path)
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length else b""
                record = {"target": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body}
                with outer.lock:
                    outer.posts.append(record)
                    sha = hashlib.sha256(body).hexdigest()
                    plan = outer.fail_plan.get(sha, [])
                    attempt = sum(1 for p in outer.posts if hashlib.sha256(p["body"]).hexdigest() == sha) - 1
                if parsed.path != "/api/flash/v1/sessions":
                    with outer.lock:
                        outer.responses.append(404)
                    self.reply(404, "application/json", b'{"error":"wrong collector path"}')
                    return
                if attempt < len(plan):
                    failure = plan[attempt]
                    text = failure["body"]
                    text = text.replace("{TOKEN}", outer.token)
                    text = text.replace("{AUTH}", self.headers.get("Authorization", ""))
                    with outer.lock:
                        outer.responses.append(int(failure["status"]))
                    self.reply(int(failure["status"]), failure["ctype"], text.encode("utf-8"))
                    return
                with outer.lock:
                    prior = outer.success_counts.get(sha, 0)
                    outer.success_counts[sha] = prior + 1
                    code = 200 if prior else 201
                    outer.responses.append(code)
                receipt = {"id": "rec-" + sha[:12], "sha256": sha, "duplicate": code == 200}
                self.reply(code, "application/json", json.dumps(receipt).encode())

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    @property
    def origin(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)


def unquote(value: str) -> str:
    from urllib.parse import unquote as _unquote
    return _unquote(value)


def find_browser() -> str | None:
    override = os.environ.get("S1_FLASH_BROWSER")
    if override and Path(override).is_file():
        return override
    for cmd in ("chromium", "chromium-browser", "google-chrome", "chrome", "msedge"):
        found = shutil.which(cmd)
        if found:
            return found
    candidates = []
    for root, rel in (
        ("ProgramFiles", "Google/Chrome/Application/chrome.exe"),
        ("ProgramFiles(x86)", "Google/Chrome/Application/chrome.exe"),
        ("LOCALAPPDATA", "Google/Chrome/Application/chrome.exe"),
        ("ProgramFiles", "Microsoft/Edge/Application/msedge.exe"),
        ("ProgramFiles(x86)", "Microsoft/Edge/Application/msedge.exe"),
    ):
        if os.environ.get(root):
            candidates.append(Path(os.environ[root]) / rel)
    candidates.extend([
        Path("C:/Program Files/Google/Chrome/Application/chrome.exe"),
        Path("C:/Program Files (x86)/Google/Chrome/Application/chrome.exe"),
        Path("C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe"),
    ])
    for path in candidates:
        if path.is_file():
            return str(path)
    return None


def run_chrome(browser: str, url: str, screenshot: Path, width: int = 390, height: int = 900, budget: int = 60000):
    screenshot.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="s1-flash-chrome-") as profile:
        cmd = [
            browser, "--headless", "--disable-gpu", "--no-first-run", "--disable-extensions",
            "--no-default-browser-check", "--disable-background-networking", "--disable-sync",
            "--disable-component-update", "--disable-breakpad", "--disable-crash-reporter",
            "--disable-default-apps", "--disable-features=Translate,OptimizationHints,MediaRouter",
            "--user-data-dir=" + profile, "--window-size=" + str(width) + "," + str(height),
            "--force-device-scale-factor=1", "--virtual-time-budget=" + str(budget),
            "--screenshot=" + str(screenshot), "--dump-dom", url,
        ]
        return subprocess.run(cmd, cwd=ROOT, capture_output=True, timeout=120)


def instrument(page: str, driver: str) -> bytes:
    marker = "</body>"
    if page.count(marker) != 1:
        raise AssertionError("flash page must have exactly one closing body tag")
    injected = '<script id="test-driver">\n' + driver + "\n</script>\n" + marker
    return page.replace(marker, injected).encode("utf-8")


def dom_error(dom: str) -> str:
    m = re.search(r'data-test-error="([^"]*)"', dom)
    return html_mod.unescape(m.group(1)) if m else "(no data-test-error)"


class BrowserEndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.browser = find_browser()
        if not cls.browser:
            raise unittest.SkipTest("Chromium/Chrome/Edge not found; pure JS + build tests still ran")

    def test_real_browser_multi_file_upload_retry_duplicate_and_redaction(self):
        token = "s1-test-secret-token-7f3a9c2e5b"
        sft_main = make_sft(0x1A2B3C, 3, 3, 0x0C)
        sft_json = make_sft(0x2B3C4D, 2, 1, 0)
        sft_text = make_sft(0x3C4D5E, 4, 2, 0)
        sft_bad = bytearray(make_sft(0x0BAD00, 3, 2, 0))
        sft_bad[-1] ^= 0x40
        sft_trunc = make_sft(0x00C0DE, 3, 2, 0)[:-10]
        valid = {"FL1A2B3C.SFT": sft_main, "FL2B3C4D.SFT": sft_json, "FL3C4D5E.SFT": sft_text}
        files = dict(valid)
        files["FL0BAD00.SFT"] = bytes(sft_bad)
        files["FL00C0DE.SFT"] = sft_trunc
        sha_main = hashlib.sha256(sft_main).hexdigest()
        sha_json = hashlib.sha256(sft_json).hexdigest()
        sha_text = hashlib.sha256(sft_text).hexdigest()
        entries = [
            {"name": "FL1A2B3C.SFT", "size": len(sft_main), "dir": 0},
            {"name": "FL2B3C4D.SFT", "size": len(sft_json), "dir": 0},
            {"name": "FL3C4D5E.SFT", "size": len(sft_text), "dir": 0},
            {"name": "FL0BAD00.SFT", "size": len(sft_bad), "dir": 0},
            {"name": "FL00C0DE.SFT", "size": len(sft_trunc), "dir": 0},
            {"name": "FLASH.S1P", "size": 4096, "dir": 0},
            {"name": "S1_WEB.ELF", "size": 70000, "dir": 0},
            {"name": "DCIM", "size": 0, "dir": 1},
            {"name": "FLbadname.SFT", "size": 116, "dir": 0},
            {"name": "fl123456.sft", "size": 116, "dir": 0},
            {"name": "FL123456.SFT", "size": 116, "dir": 1},
            {"name": "FL999999.SFT", "size": 116, "dir": "0"},
        ]
        fail_plan = {
            sha_json: [{"status": 503, "ctype": "application/json", "body": '{"error":"collector busy","detail":"try again"}'}],
            sha_text: [{"status": 401, "ctype": "text/plain; charset=utf-8", "body": "upload key rejected: Bearer {TOKEN}; echo {AUTH}"}],
        }
        collector = CollectorServer(token, fail_plan)
        page = FLASH_HTML.read_text(encoding="utf-8")
        camera_files = {"A:\\" + name: data for name, data in files.items()}
        camera = CameraServer(camera_files, entries, drive="A")
        try:
            receipts = {
                "N1": {"id": "rec-" + sha_main[:12], "sha256": sha_main},
                "N2": {"id": "rec-" + sha_json[:12], "sha256": sha_json},
                "N3": {"id": "rec-" + sha_text[:12], "sha256": sha_text},
            }
            driver = (MAIN_DRIVER
                      .replace("__COLLECTOR_ORIGIN__", json.dumps(collector.origin))
                      .replace("__TOKEN_B64__", json.dumps(base64.b64encode(token.encode()).decode("ascii")))
                      .replace("__EXPECTED_NAMES__", json.dumps(sorted(files)))
                      .replace("__RECEIPTS__", json.dumps(receipts)))
            camera.flash_page = instrument(page, driver)
            screenshot = ROOT / "build/flash-test-artifacts/e2e-mobile-390x900.png"
            # Headless Chrome enforces a ~500px minimum top-level layout width even
            # when --window-size=390 is requested. A fixed 390px same-origin iframe
            # gives the page a real 390px CSS viewport (the same technique as the
            # upstream FLASH viewer's narrow-screen regression).
            proc = run_chrome(self.browser, camera.origin + "/__frame?w=390&h=900", screenshot)
            dom = proc.stdout.decode("utf-8", errors="replace")
            stderr = proc.stderr.decode("utf-8", errors="replace")
            self.assertEqual(proc.returncode, 0, "Chrome failed: " + stderr[-1600:])
            self.assertIn('data-test-status="pass"', dom, dom_error(dom) + "\n" + dom[-2500:])
            self.assertTrue(screenshot.is_file() and screenshot.stat().st_size > 1000)
            self.assertFalse(token in dom, "test token leaked into browser output")
            self.assertFalse(token in stderr, "test token leaked into Chrome stderr")

            self.assertEqual([hashlib.sha256(p["body"]).hexdigest() for p in collector.posts],
                             [sha_main, sha_json, sha_text, sha_json, sha_text, sha_main])
            self.assertEqual(collector.responses, [201, 503, 401, 201, 201, 200])
            self.assertGreater(len(collector.preflights), 0)
            expected_meta = {
                "schema": 1, "tester": "匿名测试者-甲", "light_model": "神牛 V1 · 中文",
                "trigger_model": "XPro II 发射器", "light_power": "1/4 档", "iso": 400,
                "notes": "B 单触点对照 · 中文备注",
            }
            for i, post in enumerate(collector.posts):
                h = post["headers"]
                self.assertEqual(post["target"], "/api/flash/v1/sessions")
                self.assertEqual(h.get("content-type"), "application/vnd.s1.sft")
                self.assertEqual(h.get("authorization"), "Bearer " + token)
                self.assertEqual(h.get("content-length"), str(len(post["body"])))
                self.assertEqual(int(post["target"].count("?")), 0)
                self.assertFalse(token in post["target"])
                self.assertEqual(post["body"], [sft_main, sft_json, sft_text, sft_json, sft_text, sft_main][i])
                header = h.get("x-flash-meta", "")
                self.assertRegex(header, r"^[A-Za-z0-9_-]+$")
                header.encode("ascii")
                decoded = json.loads(base64.urlsafe_b64decode(header + "=" * (-len(header) % 4)).decode("utf-8"))
                self.assertEqual(decoded, expected_meta)
            self.assertNotIn(hashlib.sha256(bytes(sft_bad)).hexdigest(),
                             [hashlib.sha256(p["body"]).hexdigest() for p in collector.posts])
            self.assertNotIn(hashlib.sha256(sft_trunc).hexdigest(),
                             [hashlib.sha256(p["body"]).hexdigest() for p in collector.posts])
            for req in collector.preflights + collector.stats_requests:
                self.assertFalse(token in req["target"])
                self.assertNotIn("authorization", {k.lower() for k in req["headers"]})

            self.assertGreater(len(camera.requests), 0)
            for req in camera.requests:
                self.assertEqual(req["method"], "GET")
                self.assertFalse(token in req["target"])
                self.assertNotIn("authorization", {k.lower() for k in req["headers"]})
            targets = [req["target"] for req in camera.requests]
            self.assertIn("/api/ls?path=A%3A%5C", targets)
            self.assertIn("/api/file?path=A%3A%5CFL1A2B3C.SFT", targets)
            # Invalid records are still read from the camera to explain why they
            # cannot be uploaded; only the collector POST list proves no send.
            self.assertIn("/api/file?path=A%3A%5CFL0BAD00.SFT", targets)
            self.assertIn("/api/file?path=A%3A%5CFL00C0DE.SFT", targets)
            self.assertFalse(any(req["method"] != "GET" for req in camera.requests))
        finally:
            camera.close()
            collector.close()

    def test_empty_state_and_dynamic_b_drive_root(self):
        sft = make_sft(0x123456, 1, 1, 0)
        entries = [
            {"name": "FLASH.S1P", "size": 4096, "dir": 0},
            {"name": "FL123456.SFT", "size": len(sft), "dir": 1},
            {"name": "FL1234567.SFT", "size": len(sft), "dir": 0},
            {"name": "fl123456.sft", "size": len(sft), "dir": 0},
            {"name": "DCIM", "size": 0, "dir": 1},
        ]
        page = FLASH_HTML.read_text(encoding="utf-8")
        camera = CameraServer({}, entries, drive="B")
        try:
            camera.flash_page = instrument(page, EMPTY_DRIVER)
            screenshot = ROOT / "build/flash-test-artifacts/empty-b-drive.png"
            proc = run_chrome(self.browser, camera.origin + "/__frame?w=390&h=900", screenshot, budget=30000)
            dom = proc.stdout.decode("utf-8", errors="replace")
            stderr = proc.stderr.decode("utf-8", errors="replace")
            self.assertEqual(proc.returncode, 0, stderr[-1600:])
            self.assertIn('data-test-status="pass"', dom, dom_error(dom) + "\n" + dom[-2200:])
            targets = [req["target"] for req in camera.requests]
            self.assertIn("/api/ls?path=B%3A%5C", targets)
            self.assertFalse(any(req["target"].startswith("/api/file?") for req in camera.requests))
        finally:
            camera.close()


MAIN_DRIVER = r'''
(async function () {
  "use strict";
  const REPORT = (window === window.top) ? document : parent.document;
  const COLLECTOR_ORIGIN = __COLLECTOR_ORIGIN__;
  const TOKEN = atob(__TOKEN_B64__);
  const EXPECTED_NAMES = __EXPECTED_NAMES__;
  const RECEIPTS = __RECEIPTS__;
  const N1 = "FL1A2B3C.SFT", N2 = "FL2B3C4D.SFT", N3 = "FL3C4D5E.SFT";
  const BAD = "FL0BAD00.SFT", TRUNC = "FL00C0DE.SFT";
  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  const card = (name) => document.querySelector('#fileList .file-card[data-file="' + name + '"]');
  const setValue = (id, value) => {
    const el = document.getElementById(id);
    el.value = value;
    el.dispatchEvent(new Event("input", { bubbles: true }));
  };
  async function waitFor(fn, label, limit) {
    for (let i = 0; i < (limit || 500); i++) {
      let ok = false;
      try { ok = !!fn(); } catch (_) {}
      if (ok) return;
      await sleep(25);
    }
    throw new Error("timeout: " + label);
  }
  async function stats() {
    const response = await fetch(COLLECTOR_ORIGIN + "/__stats", { cache: "no-store", credentials: "omit" });
    if (!response.ok) throw new Error("stats HTTP " + response.status);
    return response.json();
  }
  function must(condition, message) { if (!condition) throw new Error(message); }
  try {
    await waitFor(() => (document.body.dataset.app === "ready" && document.body.dataset.validation === "done") ||
                        document.body.dataset.app === "error", "initial load");
    must(document.body.dataset.app === "ready", "camera error: " + document.getElementById("cameraAlertMsg").textContent);

    const tester = document.getElementById("metaTester").value;
    must(/^ANON-[A-Z2-9]{8}$/.test(tester), "auto tester code missing: " + tester);
    const names = Array.from(document.querySelectorAll("#fileList .file-card")).map((row) => row.dataset.file).sort();
    must(JSON.stringify(names) === JSON.stringify(EXPECTED_NAMES.slice().sort()), "visible files: " + names.join(","));
    const allText = document.body.innerText;
    for (const hidden of ["FLASH.S1P", "S1_WEB.ELF", "DCIM", "FLbadname.SFT", "fl123456.sft", "FL123456.SFT", "FL999999.SFT"]) {
      must(!allText.includes(hidden), "non-upload candidate leaked into page: " + hidden);
    }

    const bad = card(BAD), trunc = card(TRUNC), first = card(N1);
    must(bad.dataset.validation === "invalid", "bad CRC not invalid");
    must(bad.innerText.includes("CRC32") && bad.querySelector(".pick").disabled, "bad CRC message/disabled missing");
    must(trunc.dataset.validation === "invalid", "truncated not invalid");
    must(trunc.innerText.includes("截断") && trunc.querySelector(".pick").disabled, "truncated message/disabled missing");
    must(first.dataset.validation === "valid" && !first.querySelector(".pick").disabled, "valid row unavailable");
    must(!first.querySelector(".pick").checked, "file must not be selected by default");
    must(first.querySelector(".tag-fact").textContent.includes("C 多触点"), "tag label missing: " + first.querySelector(".tag-fact").textContent);
    must(first.querySelector(".count-fact").textContent.includes("3 条事件"), "event count missing");
    must(first.querySelector(".flag-fact").textContent === "flags 0x0C · 尺寸改变 / 无效照片回调", "flags overview missing: " + first.querySelector(".flag-fact").textContent);
    must(!document.getElementById("settings").open, "settings must be collapsed by default");
    must(document.getElementById("uploadToken").type === "password", "token input must be password");
    must(document.getElementById("collectorHost").textContent.trim() === "未配置", "raw source should default collector empty");
    must(document.getElementById("uploadBtn").disabled, "upload must start disabled");

    document.getElementById("collectorChip").click();
    must(document.getElementById("settings").open, "collector chip did not open settings");
    setValue("collectorBase", COLLECTOR_ORIGIN);
    setValue("uploadToken", TOKEN);
    document.getElementById("saveSettings").click();
    await sleep(0);
    const expectedHost = new URL(COLLECTOR_ORIGIN).host;
    must(document.getElementById("collectorHost").textContent.trim() === expectedHost, "top collector host wrong");
    must(!document.getElementById("settings").open, "settings should close after save");
    must(localStorage.getItem("s1_flash_collector_v1") === COLLECTOR_ORIGIN, "collector not persisted");
    must(localStorage.getItem("s1_flash_token_v1") === TOKEN, "token not persisted locally");
    must(!document.body.innerText.includes(TOKEN), "token visible in page text");
    must(!document.documentElement.outerHTML.includes(TOKEN), "token visible in DOM source");

    setValue("metaTester", "匿名测试者-甲");
    setValue("metaLight", "神牛 V1 · 中文");
    setValue("metaTrigger", "XPro II 发射器");
    setValue("metaPower", "1/4 档");
    setValue("metaIso", "400");
    setValue("metaNotes", "B 单触点对照 · 中文备注");

    for (const name of [N1, N2, N3]) card(name).querySelector(".pick").click();
    must(document.getElementById("uploadBtn").disabled, "upload enabled without consent");
    document.getElementById("uploadBtn").click();
    await sleep(120);
    must((await stats()).posts === 0, "a POST happened before consent");
    document.getElementById("consent").click();
    await sleep(0);
    must(!document.getElementById("uploadBtn").disabled, "upload still disabled after consent");

    document.getElementById("uploadBtn").click();
    must(document.getElementById("uploadBtn").disabled, "upload button not disabled while uploading");
    must(document.body.dataset.uploading === "true", "uploading state not set synchronously");
    await waitFor(() => document.body.dataset.uploading === "false" &&
                         card(N1).dataset.upload === "success" &&
                         card(N2).dataset.upload === "error" &&
                         card(N3).dataset.upload === "error", "first batch");
    let r1 = card(N1), r2 = card(N2), r3 = card(N3);
    must(r1.innerText.includes(RECEIPTS.N1.id) && r1.innerText.includes(RECEIPTS.N1.sha256), "first receipt missing");
    must(!r1.querySelector(".pick").checked, "successful item should be unchecked");
    must(r2.innerText.includes("HTTP 503") && r2.innerText.includes("collector busy"), "JSON error not shown: " + r2.innerText);
    must(r2.querySelector(".retry-btn").hidden === false && !r2.querySelector(".retry-btn").disabled, "JSON retry not available");
    must(r2.querySelector(".pick").checked, "failed item should remain selected");
    must(r3.innerText.includes("HTTP 401"), "text error status not shown: " + r3.innerText);
    must(!r3.innerText.includes(TOKEN), "token appeared in redacted error");
    must(!document.documentElement.outerHTML.includes(TOKEN) && !document.body.innerText.includes(TOKEN), "token leaked after error");
    must(r3.querySelector(".retry-btn").hidden === false && !r3.querySelector(".retry-btn").disabled, "text retry not available");

    r2.querySelector(".retry-btn").click();
    must(document.body.dataset.uploading === "true" && document.getElementById("uploadBtn").disabled, "retry must lock upload");
    await waitFor(() => document.body.dataset.uploading === "false" && r2.dataset.upload === "success", "retry JSON error");
    must(r2.innerText.includes(RECEIPTS.N2.id) && r2.innerText.includes(RECEIPTS.N2.sha256), "second receipt missing");
    r3.querySelector(".retry-btn").click();
    must(document.body.dataset.uploading === "true", "second retry did not start");
    await waitFor(() => document.body.dataset.uploading === "false" && r3.dataset.upload === "success", "retry text error");
    must(r3.innerText.includes(RECEIPTS.N3.id) && r3.innerText.includes(RECEIPTS.N3.sha256), "third receipt missing");
    must((await stats()).posts === 5, "unexpected POST count after retries");

    r1.querySelector(".pick").click();
    must(!document.getElementById("uploadBtn").disabled, "re-upload selection not accepted");
    document.getElementById("uploadBtn").click();
    must(document.body.dataset.uploading === "true", "duplicate upload did not start");
    await waitFor(() => document.body.dataset.uploading === "false" &&
                         r1.dataset.upload === "success" && r1.innerText.includes("幂等"), "duplicate receipt");
    must(r1.innerText.includes(RECEIPTS.N1.id) && r1.innerText.includes(RECEIPTS.N1.sha256), "duplicate receipt changed");
    must(!document.getElementById("consent").checked === false, "consent unexpectedly cleared");
    const finalStats = await stats();
    must(finalStats.posts === 6, "unexpected final POST count: " + finalStats.posts);
    must(!document.documentElement.outerHTML.includes(TOKEN) && !document.body.innerText.includes(TOKEN), "token leaked at end");
    must(document.getElementById("collectorHost").textContent.trim() === expectedHost, "top host changed");
    document.getElementById("collectorChip").click();
    await sleep(0);
    document.getElementById("clearToken").click();
    must(document.getElementById("uploadToken").value === "", "token input was not cleared");
    must(localStorage.getItem("s1_flash_token_v1") === null, "stored token was not removed");
    must(document.getElementById("collectorHost").textContent.trim() === expectedHost, "clearing token changed the host");
    document.getElementById("settings").open = false;
    must(document.documentElement.scrollWidth <= window.innerWidth + 1, "horizontal overflow at width " + window.innerWidth);
    REPORT.body.dataset.testWidth = String(window.innerWidth);
    REPORT.body.dataset.testPosts = String(finalStats.posts);
    REPORT.body.dataset.testStatus = "pass";
    REPORT.title = "S1_FLASH_E2E_PASS";
  } catch (err) {
    let message = String(err && err.stack || err);
    message = message.split(TOKEN).join("[redacted]");
    REPORT.body.dataset.testError = message.slice(0, 1500);
    REPORT.body.dataset.testStatus = "fail";
    REPORT.title = "S1_FLASH_E2E_FAIL";
  }
})();
'''


EMPTY_DRIVER = r'''
(async function () {
  "use strict";
  const REPORT = (window === window.top) ? document : parent.document;
  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  try {
    for (let i = 0; i < 400; i++) {
      if ((document.body.dataset.app === "ready" && document.body.dataset.validation === "done") ||
          document.body.dataset.app === "error") break;
      await sleep(25);
    }
    if (document.body.dataset.app !== "ready") {
      throw new Error("camera error: " + document.getElementById("cameraAlertMsg").textContent);
    }
    if (document.querySelectorAll("#fileList .file-card").length !== 0) throw new Error("non-matching entries were rendered");
    const empty = document.getElementById("emptyState");
    if (empty.hidden) throw new Error("empty state hidden");
    if (!empty.textContent.includes("先在相机 FLASH → 导出到卡")) throw new Error("empty-state instruction missing");
    if (!document.getElementById("driveHint").textContent.includes("B:\\")) throw new Error("B drive hint missing");
    if (!document.getElementById("uploadBtn").disabled) throw new Error("upload enabled with no files");
    if (document.documentElement.scrollWidth > window.innerWidth + 1) throw new Error("horizontal overflow");
    REPORT.body.dataset.testStatus = "pass";
    REPORT.title = "S1_FLASH_EMPTY_PASS";
  } catch (err) {
    REPORT.body.dataset.testError = String(err && err.stack || err).slice(0, 1500);
    REPORT.body.dataset.testStatus = "fail";
    REPORT.title = "S1_FLASH_EMPTY_FAIL";
  }
})();
'''


NODE_PURE_TESTS = r'''
"use strict";
const assert = require("node:assert/strict");
const C = require(__CORE_PATH__);

function refCrc32(data) {
  let c = 0xffffffff;
  for (let i = 0; i < data.length; i++) {
    c ^= data[i];
    for (let j = 0; j < 8; j++) c = (c >>> 1) ^ ((c & 1) ? 0xedb88320 : 0);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function makeSft(o) {
  o = o || {};
  const count = o.count === undefined ? 1 : o.count;
  const declared = o.declaredCount === undefined ? count : o.declaredCount;
  const buf = new ArrayBuffer(84 + count * 32);
  const dv = new DataView(buf);
  const W = (off, value) => dv.setUint32(off, value >>> 0, true);
  W(0, o.magic === undefined ? 0x31544653 : o.magic);
  W(4, o.version === undefined ? 1 : o.version);
  W(8, o.headerSize === undefined ? 80 : o.headerSize);
  W(12, o.rowSize === undefined ? 32 : o.rowSize);
  W(16, o.session === undefined ? 0x12345678 : o.session);
  W(20, o.tag === undefined ? 3 : o.tag);
  W(24, 0); W(28, 0); W(32, 0); W(36, 0); W(40, 1000); W(44, 1000);
  W(48, declared); W(52, o.flags === undefined ? 0 : o.flags);
  W(56, 0); W(60, 1000); W(64, 0x00010001); W(68, 0x00020004); W(72, 0); W(76, 0);
  for (let i = 0; i < count; i++) W(80 + i * 32 + 8, 1);
  let crc = refCrc32(new Uint8Array(buf, 0, buf.byteLength - 4));
  if (o.corruptCrc) crc ^= 1;
  W(buf.byteLength - 4, crc);
  let out = new Uint8Array(buf);
  if (o.truncate) out = out.slice(0, out.length - o.truncate);
  if (o.extra) {
    const joined = new Uint8Array(out.length + o.extra);
    joined.set(out); out = joined;
  }
  return out;
}

// Filename and ordinary-file filtering.
for (const name of ["FL000000.SFT", "FL1A2B3C.SFT", "FLABCDEF.SFT", "FL999999.SFT"]) assert.equal(C.isFlashFileName(name), true, name);
for (const name of ["FLASH.S1P", "FL1a2b3c.SFT", "fl123456.sft", "FL12345.SFT", "FL1234567.SFT", "FL12345G.SFT", "FL123456.SFT.bak", "xFL123456.SFT", "FL123456.SFT\n", "", null]) assert.equal(C.isFlashFileName(name), false, String(name));
const mixed = [
  {name: "FL1A2B3C.SFT", size: 116, dir: 0},
  {name: "FL1A2B3C.SFT", size: 116, dir: 0},
  {name: "FL2B3C4D.SFT", size: 116, dir: 1},
  {name: "FL3C4D5E.SFT", size: 116, dir: "0"},
  {name: "FL4D5E6F.SFT", size: 116},
  {name: "FLASH.S1P", size: 1, dir: 0},
  {name: "fl123456.sft", size: 1, dir: 0},
  null,
  "FL123456.SFT",
];
assert.deepEqual(C.filterFlashEntries(mixed).map(e => e.name), ["FL1A2B3C.SFT"]);
assert.deepEqual(C.filterFlashEntries(null), []);

// Camera URL building and strict A/B drive selection.
assert.equal(C.driveRoot("A"), "A:\\");
assert.equal(C.driveRoot("b"), "B:\\");
assert.equal(C.makeLsUrl("A"), "/api/ls?path=A%3A%5C");
assert.equal(C.makeLsUrl("B"), "/api/ls?path=B%3A%5C");
assert.equal(C.makeFileUrl("A", "FL1A2B3C.SFT"), "/api/file?path=A%3A%5CFL1A2B3C.SFT");
for (const d of ["", "C", "A:", "A\\", null]) assert.throws(() => C.driveRoot(d));
assert.throws(() => C.makeFileUrl("A", "../FL000000.SFT"));

// Pure JS CRC32 and structural SFT1 checks.
assert.equal(C.crc32(new TextEncoder().encode("123456789")), 0xcbf43926);
assert.equal(C.crc32(new Uint8Array([0, 1, 2, 3, 255])), refCrc32(new Uint8Array([0, 1, 2, 3, 255])));
assert.equal(C.MAX_BYTES, 16468);
let ok = C.validateSft1(makeSft({count: 2, tag: 3, flags: 0x0c, session: 0xabcdef01}));
assert.equal(ok.ok, true, ok.error);
assert.equal(ok.info.count, 2);
assert.equal(ok.info.byteLength, 148);
assert.equal(ok.info.tagName, "C 多触点");
assert.equal(ok.info.session, 0xabcdef01);
assert.equal(ok.info.flagsSummary, "flags 0x0C · 尺寸改变 / 无效照片回调");
assert.equal(C.validateSft1(makeSft({count: 0})).ok, true, "zero-event structurally valid SFT1");
assert.equal(C.validateSft1(makeSft({count: 512})).ok, true, "512-event max");
assert.equal(C.describeFlags(0).text, "flags 0x00 · 正常");
assert.deepEqual(C.describeFlags(0x0c).names, ["尺寸改变", "无效照片回调"]);
assert.match(C.describeFlags(0x100).text, /其他标志位 0x100/);
assert.deepEqual(C.TAG_NAMES, ["未指定", "A 无引闪", "B 单触点", "C 多触点", "D 全组"]);
for (let tag = 0; tag <= 4; tag++) assert.equal(C.validateSft1(makeSft({tag, count: 0})).info.tagName, C.TAG_NAMES[tag]);

let bad = C.validateSft1(makeSft({magic: 0x31544654})); assert.equal(bad.ok, false); assert.match(bad.error, /magic/);
bad = C.validateSft1(makeSft({version: 2})); assert.equal(bad.ok, false); assert.match(bad.error, /版本/);
bad = C.validateSft1(makeSft({headerSize: 81})); assert.equal(bad.ok, false); assert.match(bad.error, /header_size/);
bad = C.validateSft1(makeSft({rowSize: 31})); assert.equal(bad.ok, false); assert.match(bad.error, /row_size/);
bad = C.validateSft1(makeSft({count: 0, declaredCount: 513})); assert.equal(bad.ok, false); assert.match(bad.error, /512/);
bad = C.validateSft1(makeSft({count: 1, truncate: 10})); assert.equal(bad.ok, false); assert.match(bad.error, /截断/);
bad = C.validateSft1(makeSft({count: 1, extra: 4})); assert.equal(bad.ok, false); assert.match(bad.error, /长度不符/);
bad = C.validateSft1(makeSft({count: 1, corruptCrc: true})); assert.equal(bad.ok, false); assert.match(bad.error, /CRC32/);
bad = C.validateSft1(makeSft({count: 0}).slice(0, 83)); assert.equal(bad.ok, false); assert.match(bad.error, /过短/);

// Collector URL allow-list, path prefixes and credential/query rejection.
let u = C.validateCollectorBase("https://collect.example.org/");
assert.equal(u.ok, true); assert.equal(u.base, "https://collect.example.org"); assert.equal(u.endpoint, "https://collect.example.org/api/flash/v1/sessions"); assert.equal(u.host, "collect.example.org");
u = C.validateCollectorBase("https://collect.example.org/prefix///?x=1".replace("?x=1", ""));
assert.equal(u.ok, true); assert.equal(u.endpoint, "https://collect.example.org/prefix/api/flash/v1/sessions");
u = C.validateCollectorBase(" http://127.0.0.1:4321/base/ ");
assert.equal(u.ok, true); assert.equal(u.endpoint, "http://127.0.0.1:4321/base/api/flash/v1/sessions"); assert.equal(u.host, "127.0.0.1:4321");
assert.equal(C.validateCollectorBase("HTTP://LOCALHOST:9000").ok, true);
for (const value of ["", "   ", "not a url", "ftp://example.org", "http://example.org", "http://127.0.0.1.evil", "http://127.0.0.2", "https://user:pass@example.org", "https://example.org/?token=x", "https://example.org/#x", "https://example.org/?", "https://example.org/#"]) {
  let rejected = C.validateCollectorBase(value);
  assert.equal(rejected.ok, false, value);
  assert.ok(rejected.error.length > 0);
}

// UTF-8 -> manual base64url and metadata whitelist.
for (const text of ["中文🙂", "{\"tester\":\"匿名测试者-甲\"}", ""]) {
  const encoded = C.utf8ToBase64Url(text);
  assert.match(encoded, /^[A-Za-z0-9_-]*$/);
  assert.equal(Buffer.from(encoded, "base64url").toString("utf8"), text);
}
let meta = C.buildFlashMeta({
  tester: " 匿名测试者-甲 ", light_model: "神牛 V1", trigger_model: "XPro II 发射器",
  light_power: "1/4 档", iso: "400", notes: "中文备注 🙂  \n第二行", email: "no@example.org",
  serial: "device-secret", location: "somewhere", photo: "jpeg"
});
assert.equal(meta.meta.schema, 1);
assert.equal(meta.meta.tester, "匿名测试者-甲");
assert.equal(meta.meta.iso, 400);
assert.equal(meta.meta.email, undefined);
assert.equal(meta.meta.serial, undefined);
assert.equal(meta.meta.location, undefined);
assert.equal(meta.meta.photo, undefined);
assert.deepEqual(Object.keys(meta.meta).sort(), ["iso", "light_model", "light_power", "notes", "schema", "tester", "trigger_model"]);
assert.match(meta.headerValue, /^[A-Za-z0-9_-]+$/);
assert.deepEqual(JSON.parse(Buffer.from(meta.headerValue, "base64url").toString("utf8")), meta.meta);
assert.deepEqual(C.buildFlashMeta({}).meta, {schema: 1});
assert.throws(() => C.buildFlashMeta({notes: "长".repeat(700)}), /过长/);

// Server error sanitising and receipt validation.
const secret = "tok_SECRET+123/abc";
let text = "bad " + secret + " at " + secret;
assert.equal(C.redactSecret(text, secret), "bad [已隐藏] at [已隐藏]");
let err = C.describeHttpError(401, JSON.stringify({error: "bad " + secret}), secret);
assert.match(err, /^HTTP 401/); assert.equal(err.includes(secret), false); assert.match(err, /\[已隐藏\]/);
err = C.describeHttpError(400, "plain failure " + secret + " " + "x".repeat(500), secret);
assert.equal(err.includes(secret), false); assert.ok(err.length < 330);
assert.equal(C.extractErrorText('{"detail":"try again"}'), "try again");
const sha = "A".repeat(64);
let receipt = C.parseReceipt(JSON.stringify({id: "rec-1", sha256: sha, duplicate: true}));
assert.equal(receipt.ok, true); assert.equal(receipt.receipt.id, "rec-1"); assert.equal(receipt.receipt.sha256, "a".repeat(64)); assert.equal(receipt.receipt.duplicate, true);
for (const raw of ["", "not json", "[]", "{}", JSON.stringify({id: "x"}), JSON.stringify({id: "x", sha256: "bad"})]) assert.equal(C.parseReceipt(raw).ok, false, raw);

console.log("pure-js-ok");
'''


if __name__ == "__main__":
    unittest.main(verbosity=2)
