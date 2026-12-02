#!/usr/bin/env python3
"""Check the live dashboard with Chromium, through stripping and preserving proxies."""

import contextlib
import http.client
import http.server
import importlib.util
import json
import os
import re
import select
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path


def wait_for(check, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = check()
        if result:
            return result
        time.sleep(0.05)
    raise AssertionError("timed out waiting for dashboard state")


@contextlib.contextmanager
def mounted_daemon(binary, work):
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    env = dict(os.environ, DATABASE_URL=f"sqlite://{work / 'dashboard.db'}?mode=rwc",
               BIND_HOST="127.0.0.1", PORT=str(port), HTTP_MOUNT_PATH="/preserved",
               DNS_LIST_REQUIRE_ENCRYPTION="true", SCHEDULER_TICK_SECONDS="86400",
               ALLOW_PRIVATE_FEED_TARGETS="true")
    with (work / "dashboard-daemon.log").open("wb") as log:
        process = subprocess.Popen([binary], env=env, stdout=log, stderr=subprocess.STDOUT)
        try:
            def ready():
                if process.poll() is not None:
                    raise RuntimeError("prefix-preserving daemon exited during startup")
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/preserved/ready", timeout=1) as response:
                        return response.status == 200
                except OSError:
                    return False

            wait_for(ready)
            yield port
        finally:
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=10)


@contextlib.contextmanager
def proxy(strip_port, preserve_port):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def forward(self):
            if self.path == "/mock-allowlist.txt":
                body = b"safe.example.com\nallowed.example.org\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path.startswith("/stripped/"):
                port, path = strip_port, self.path.removeprefix("/stripped")
            elif self.path == "/preserved" or self.path.startswith("/preserved/"):
                port, path = preserve_port, self.path
            else:
                self.send_error(404)
                return
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            try:
                size = int(self.headers.get("Content-Length", "0"))
                headers = {key: value for key, value in self.headers.items()
                           if key.lower() not in ("host", "connection")}
                connection.request(self.command, path, self.rfile.read(size) if size else None, headers)
                response = connection.getresponse()
                body = response.read()
                self.send_response(response.status)
                for key, value in response.getheaders():
                    if key.lower() not in ("connection", "transfer-encoding", "content-length"):
                        self.send_header(key, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            finally:
                connection.close()

        do_GET = forward
        do_POST = forward

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


class Chromium:
    """Minimal DevTools transport over Chromium's local, NUL-delimited pipe."""

    def __init__(self, executable, work, log):
        self.reply_fd, child_reply = os.pipe()
        child_input, self.input_fd = os.pipe()
        no_sandbox = os.geteuid() == 0 or os.environ.get("CHROMIUM_NO_SANDBOX") == "1"
        sandbox = ["--no-sandbox"] if no_sandbox else []
        self.process = subprocess.Popen(
            ["bash", "-c", f'exec "$@" 3<&{child_input} 4>&{child_reply}', "chromium",
             executable, "--headless", "--disable-dev-shm-usage", "--disable-background-networking",
             "--no-proxy-server", "--no-first-run",
             "--no-default-browser-check", "--remote-debugging-pipe",
             f"--user-data-dir={work / 'chromium'}", *sandbox],
            pass_fds=(child_input, child_reply), stdout=log, stderr=subprocess.STDOUT,
        )
        os.close(child_input)
        os.close(child_reply)
        self.buffer = b""
        self.counter = 0
        self.errors = []

    def close(self):
        os.close(self.input_fd)
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        finally:
            os.close(self.reply_fd)

    def call(self, method, params=None, session=None):
        self.counter += 1
        msg = {"id": self.counter, "method": method, "params": params or {}}
        if session:
            msg["sessionId"] = session
        os.write(self.input_fd, json.dumps(msg).encode() + b"\0")
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if b"\0" not in self.buffer:
                pending = max(0, deadline - time.monotonic())
                if not select.select([self.reply_fd], [], [], pending)[0]:
                    break
                block = os.read(self.reply_fd, 65536)
                if not block:
                    raise RuntimeError("Chromium closed its DevTools pipe")
                self.buffer += block
                continue
            raw, self.buffer = self.buffer.split(b"\0", 1)
            response = json.loads(raw)
            if response.get("id") == self.counter:
                if "error" in response:
                    raise RuntimeError(f"DevTools {method} failed: {response['error']}")
                return response["result"]
            if response.get("method") == "Runtime.exceptionThrown":
                self.errors.append("uncaught dashboard script exception")
            if response.get("method") == "Runtime.consoleAPICalled" and response["params"]["type"] == "error":
                self.errors.append("dashboard console error")
            if response.get("method") == "Log.entryAdded":
                entry = response["params"]["entry"]
                if entry["source"] == "security" and entry["level"] == "error":
                    self.errors.append("dashboard security policy violation")
        raise TimeoutError(f"DevTools {method} timed out")

    def evaluate(self, expression, session):
        result = self.call("Runtime.evaluate", {
            "expression": expression, "returnByValue": True,
            "awaitPromise": True, "userGesture": True,
        }, session)
        if "exceptionDetails" in result:
            raise AssertionError(f"dashboard assertion raised at {expression[:70]}")
        return result["result"].get("value")


def test_source_skip_breakdown(evaluate, group_name):
    evaluate("document.getElementById('groups-tab-btn').click()")
    evaluate("document.getElementById('btn-open-create-group').click()")
    evaluate(f"""(() => {{
        document.getElementById('gm-name').value = {json.dumps(group_name)};
        document.getElementById('group-form').requestSubmit();
    }})()""")
    group_button = f"""[...document.querySelectorAll('[data-add-source]')]
        .find(btn => btn.closest('tr').textContent.includes({json.dumps(group_name)}))"""
    wait_for(lambda: evaluate(f"Boolean({group_button})"))
    evaluate(f"({group_button}).click()")
    wait_for(lambda: evaluate("!document.getElementById('source-modal').classList.contains('hidden')"))
    rules = [
        {"PK": "duplicate.example.test", "action": {"do": 0, "status": 1}},
        {"PK": "DUPLICATE.EXAMPLE.TEST", "action": {"do": 0, "status": 1}},
        {"PK": "localhost", "action": {"do": 0, "status": 1}},
        {"PK": "192.0.2.10", "action": {"do": 0, "status": 1}},
        {"PK": "inactive.example.test", "action": {"do": 1, "status": 1}},
        {"action": {"do": 0, "status": 1}},
    ]
    payload = json.dumps({"rules": rules})
    evaluate(f"""(() => {{
        const kind = document.getElementById('sm-kind');
        kind.value = 'MANUAL';
        kind.dispatchEvent(new Event('change'));
        document.getElementById('sm-parser-mode').value = 'CONTROLD';
        document.getElementById('sm-manual-content').value = {json.dumps(payload)};
        document.getElementById('btn-source-test-fetch').click();
    }})()""")
    wait_for(lambda: evaluate("!document.querySelector('#sm-test-panel').classList.contains('hidden')"))
    assert evaluate("""(() => {
        const breakdown = document.getElementById('sm-test-breakdown');
        const counters = {
            ip: '1', local: '1', adblock: '0', controld: '1',
            malformed: '1', suffix: '0', duplicates: '1',
        };
        return !breakdown.classList.contains('hidden') && breakdown.getClientRects().length > 0 &&
            document.getElementById('sm-test-skipped').textContent === '4' &&
            Object.entries(counters).every(([name, count]) =>
                breakdown.querySelector(`#sm-skip-${name}`)?.textContent === count) &&
            document.querySelector('#source-modal .modal-card').scrollWidth <= innerWidth;
    })()"""), "Control D dry-run counters must be visible and fit in the source modal"
    evaluate("document.getElementById('source-modal-close').click()")


def test_export_formats_chromium(evaluate, prefix, width):
    formats = {
        "onlydomains": "txt", "wildcard": "txt", "adblock": "txt",
        "dnsmasq": "txt", "rpz": "txt", "hosts": "txt", "unbound": "txt",
        "controld": "json", "squid": "acl", "squiddot": "acl", "squidguard": "tar.gz",
    }
    endpoint_name = f"Browser formats {prefix} {width}"
    evaluate("document.getElementById('endpoints-tab-btn').click()")
    evaluate("document.getElementById('btn-open-create-endpoint').click()")
    wait_for(lambda: evaluate("!document.getElementById('endpoint-modal').classList.contains('hidden')"))
    assert evaluate("Array.from(document.querySelectorAll('#epm-default-format option')).map(o => o.value)") == list(formats)
    evaluate(f"""(() => {{
        document.getElementById('epm-name').value = {json.dumps(endpoint_name)};
        document.getElementById('epm-default-format').value = 'squidguard';
        document.getElementById('endpoint-form').requestSubmit();
    }})()""")
    row_js = f"""[...document.querySelectorAll('#endpoints-body tr')]
        .find(tr => tr.textContent.includes({json.dumps(endpoint_name)}))"""
    wait_for(lambda: evaluate(f"Boolean(({row_js})?.querySelector('[data-ep-format-select]'))"))
    assert evaluate(f"""(async () => {{
        const formats = {json.dumps(formats)};
        const row = {row_js};
        const select = row.querySelector('[data-ep-format-select]');
        const display = row.querySelector('[data-ep-url-display]');
        if (select.value !== 'squidguard') return false;
        const options = Array.from(select.options).map(o => o.value);
        if (JSON.stringify(options) !== JSON.stringify(Object.keys(formats))) return false;
        for (const [tag, ext] of Object.entries(formats)) {{
            select.value = tag;
            select.dispatchEvent(new Event('change'));
            const url = display.textContent;
            const parsed = new URL(url);
            const pattern = new RegExp(`^/{prefix}/feed/v1/[^/]+/${{tag}}/list\\\\.${{ext.replace('.', '\\\\.')}}$`);
            if (!pattern.test(parsed.pathname) || url.includes('?')) return false;
            const res = await fetch(url);
            if (!res.ok) return false;
            const ct = res.headers.get('content-type') || '';
            const expectedCt = tag === 'controld' ? 'application/json' : (tag === 'squidguard' ? 'application/gzip' : 'text/plain');
            if (!ct.startsWith(expectedCt)) return false;
            const companionBox = row.querySelector('[data-ep-companion-box]');
            const sgNote = row.querySelector('[data-ep-squidguard-note]');
            if (tag === 'onlydomains' || tag === 'wildcard') {{
                if (!companionBox || companionBox.classList.contains('hidden')) return false;
                const excUrl = row.querySelector('[data-ep-exceptions-url]')?.textContent || '';
                const stdUrl = row.querySelector('[data-ep-standalone-url]')?.textContent || '';
                const excParsed = new URL(excUrl);
                const stdParsed = new URL(stdUrl);
                if (!new RegExp(`^/{prefix}/feed/v1/[^/]+/${{tag}}/exceptions\\\\.txt$`).test(excParsed.pathname)) return false;
                if (!new RegExp(`^/{prefix}/feed/v1/[^/]+/${{tag}}/list\\\\.txt$`).test(stdParsed.pathname) || stdParsed.searchParams.get('mode') !== 'standalone') return false;
                const excRes = await fetch(excUrl);
                const stdRes = await fetch(stdUrl);
                if (!excRes.ok || !stdRes.ok) return false;
            }} else {{
                if (!companionBox || !companionBox.classList.contains('hidden')) return false;
            }}
            if (tag === 'squidguard') {{
                if (!sgNote || sgNote.classList.contains('hidden') || !sgNote.textContent.includes('ListSource')) return false;
            }} else if (sgNote && !sgNote.classList.contains('hidden')) {{
                return false;
            }}
        }}
        return document.documentElement.scrollWidth <= innerWidth;
    }})()"""), "All 11 export formats, companion URLs, and SquidGuard notes must work from the dashboard"
    evaluate(f"({row_js}).querySelector('[data-preview-ep]').click()")
    wait_for(lambda: evaluate("""(() => {
        const modal = document.getElementById('preview-endpoint-modal');
        const pre = document.getElementById('pm-output-pre');
        return !modal.classList.contains('hidden') &&
            pre.textContent !== 'Loading preview...' &&
            pre.textContent !== 'Rendering preview...';
    })()"""))
    assert evaluate("Array.from(document.querySelectorAll('#pm-format-select option')).map(o => o.value)") == list(formats)
    for tag in ("onlydomains", "wildcard", "squid", "squiddot", "squidguard"):
        evaluate(f"""(() => {{
            const sel = document.getElementById('pm-format-select');
            sel.value = {json.dumps(tag)};
            sel.dispatchEvent(new Event('change'));
        }})()""")
        wait_for(lambda: evaluate("document.getElementById('pm-output-pre').textContent !== 'Rendering preview...'"))
        assert evaluate("document.getElementById('pm-error').classList.contains('hidden')")
        if tag in ("onlydomains", "wildcard"):
            assert evaluate(f"""(() => {{
                const box = document.getElementById('pm-companion-box');
                const exc = document.getElementById('pm-exceptions-url').textContent;
                const std = document.getElementById('pm-standalone-url').textContent;
                return !box.classList.contains('hidden') &&
                    exc.endsWith('/{tag}/exceptions.txt') &&
                    std.endsWith('/{tag}/list.txt?mode=standalone');
            }})()""")
        elif tag == "squidguard":
            assert evaluate("""(() => {
                const box = document.getElementById('pm-companion-box');
                const note = document.getElementById('pm-squidguard-note');
                return box.classList.contains('hidden') &&
                    !note.classList.contains('hidden') &&
                    note.textContent.includes('ListSource');
            })()""")
    evaluate("document.getElementById('pm-done-btn').click()")
    wait_for(lambda: evaluate("document.getElementById('preview-endpoint-modal').classList.contains('hidden')"))


def test_exclusion_sources_chromium(evaluate, origin, prefix, width):
    excl_name = f"Browser Excl {prefix} {width}"
    src_name = f"Remote Allow {prefix} {width}"
    evaluate("document.getElementById('exclusions-tab-btn').click()")
    evaluate("document.getElementById('btn-open-create-exclusion').click()")
    wait_for(lambda: evaluate("!document.getElementById('exclusion-modal').classList.contains('hidden')"))
    evaluate(f"""(() => {{
        document.getElementById('xm-name').value = {json.dumps(excl_name)};
        document.getElementById('exclusion-form').requestSubmit();
    }})()""")
    wait_for(lambda: evaluate(f"""(() => {{
        const card = document.getElementById('selected-exclusion-sources-card');
        const title = document.getElementById('selected-exclusion-sources-title');
        return !card.classList.contains('hidden') && title.textContent.includes({json.dumps(excl_name)});
    }})()"""))
    evaluate("document.getElementById('btn-open-add-exclusion-source').click()")
    wait_for(lambda: evaluate("!document.getElementById('exclusion-source-modal').classList.contains('hidden')"))
    evaluate(f"""(() => {{
        document.getElementById('xsm-name').value = {json.dumps(src_name)};
        document.getElementById('xsm-url').value = {json.dumps(origin + '/mock-allowlist.txt')};
        document.getElementById('xsm-parser-mode').value = 'DOMAINS';
        document.getElementById('exclusion-source-form').requestSubmit();
    }})()""")
    src_row_js = f"""[...document.querySelectorAll('#exclusion-sources-body tr')]
        .find(tr => tr.textContent.includes({json.dumps(src_name)}))"""
    wait_for(lambda: evaluate(f"Boolean(({src_row_js})?.querySelector('[data-refresh-excl-source]'))"))
    assert evaluate(f"({src_row_js}).textContent.includes('DOMAINS')")
    evaluate(f"({src_row_js}).querySelector('[data-refresh-excl-source]').click()")
    wait_for(lambda: evaluate(f"({src_row_js})?.textContent.includes('SUCCESS') && ({src_row_js})?.textContent.includes('2')"))
    evaluate(f"({src_row_js}).querySelector('[data-edit-excl-source]').click()")
    wait_for(lambda: evaluate("!document.getElementById('exclusion-source-modal').classList.contains('hidden')"))
    evaluate("document.getElementById('xsm-cancel-btn').click()")
    wait_for(lambda: evaluate("document.getElementById('exclusion-source-modal').classList.contains('hidden')"))
    assert evaluate("document.documentElement.scrollWidth <= innerWidth")


def test_viewport(browser, origin, prefix, width, height, key, secret):
    target = browser.call("Target.createTarget", {"url": "about:blank"})["targetId"]
    session = browser.call("Target.attachToTarget", {"targetId": target, "flatten": True})["sessionId"]
    for method in ("Page.enable", "Runtime.enable", "Log.enable"):
        browser.call(method, session=session)
    browser.call("Emulation.setDeviceMetricsOverride", {
        "width": width, "height": height, "mobile": width < 500, "deviceScaleFactor": 1,
    }, session)
    entry_path = "/stripped/" if prefix == "stripped" else "/preserved"
    browser.call("Page.navigate", {"url": origin + entry_path}, session)

    def evaluate(js):
        return browser.evaluate(js, session)

    wait_for(lambda: evaluate("document.readyState === 'complete' && typeof tryLogin === 'function'"))
    assert evaluate("location.pathname") == f"/{prefix}/"
    signing_base = "/preserved/api" if prefix == "preserved" else "/api"
    evaluate(f"""(() => {{
        document.getElementById('login-api-key').value = {json.dumps(key)};
        document.getElementById('login-signing-secret').value = {json.dumps(secret)};
        document.getElementById('login-api-base').value = {json.dumps(signing_base)};
        document.getElementById('login-form').requestSubmit();
    }})()""")
    wait_for(lambda: evaluate("!document.querySelector('#dashboard-container')?.classList.contains('hidden')"))

    assert evaluate("innerWidth") == width
    assert evaluate("innerHeight") == height
    assert evaluate("document.documentElement.scrollWidth <= innerWidth")
    evaluate("document.getElementById('keys-tab-btn').click()")
    wait_for(lambda: evaluate("Boolean(document.querySelector('#keys-body [data-edit-key]'))"))
    evaluate("document.getElementById('btn-open-create-key').click()")
    form_width = evaluate("document.querySelector('#create-key-modal .modal-card').getBoundingClientRect().width")
    assert (720 if width > 500 else 320) <= form_width <= width
    evaluate(f"""(() => {{
        document.getElementById('kf-name').value = 'Browser test {prefix} {width}';
        document.getElementById('key-form').requestSubmit();
    }})()""")
    wait_for(lambda: evaluate("Boolean(document.querySelector('#minted-signing-secret')?.textContent)"))
    reveal = evaluate("""(() => {
        const node = document.querySelector('#minted-signing-secret');
        const css = getComputedStyle(node);
        return { text: node.textContent, nowrap: css.whiteSpace === 'nowrap',
                 ellipsis: css.textOverflow === 'ellipsis' && css.overflowX === 'hidden',
                 clipped: node.scrollWidth > node.clientWidth };
    })()""")
    assert re.fullmatch(r"[a-f0-9]{64}", reveal["text"])
    assert reveal["nowrap"] and reveal["ellipsis"]
    assert reveal["clipped"] or width > 500
    evaluate("document.getElementById('btn-copy-minted-secret').click()")
    wait_for(lambda: evaluate("navigator.clipboard.readText()") == reveal["text"])
    evaluate("document.getElementById('minted-key-dismiss').click()")
    assert evaluate("document.querySelector('#minted-signing-secret').textContent") == ""

    assert evaluate("""(() => {
        const last = [...document.querySelectorAll('#keys-body [data-delete-key]')].at(-1);
        if (!last) return false;
        const table = last.closest('.table-container');
        const pageWidth = document.documentElement.scrollWidth;
        table.scrollLeft = table.scrollWidth;
        const button = last.getBoundingClientRect();
        const cell = last.closest('td').getBoundingClientRect();
        const pane = table.getBoundingClientRect();
        return pageWidth <= innerWidth && button.left >= Math.max(pane.left, cell.left) - 1 &&
            button.right <= Math.min(pane.right, cell.right) + 1 && button.width > 0;
    })()"""), "the final table action must be reachable without page overflow"
    test_source_skip_breakdown(evaluate, f"Browser source {prefix} {width}")
    test_exclusion_sources_chromium(evaluate, origin, prefix, width)
    test_export_formats_chromium(evaluate, prefix, width)
    assert not browser.errors, browser.errors
    latest_signature = evaluate("Math.max(..._sigTimestamps.values())")
    browser.call("Target.closeTarget", {"targetId": target})
    print(f"Dashboard {prefix} mount at {width}x{height}: passed, 0 JS or console errors", flush=True)
    return latest_signature


def test_export_formats_playwright(executable, origin, key, secret, previous_signatures):
    from playwright.sync_api import expect, sync_playwright

    formats = {
        "onlydomains": "txt", "wildcard": "txt", "adblock": "txt",
        "dnsmasq": "txt", "rpz": "txt", "hosts": "txt", "unbound": "txt",
        "controld": "json", "squid": "acl", "squiddot": "acl", "squidguard": "tar.gz",
    }
    no_sandbox = os.geteuid() == 0 or os.environ.get("CHROMIUM_NO_SANDBOX") == "1"
    sandbox = ["--no-sandbox"] if no_sandbox else []
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=executable, args=sandbox)
        for prefix, width, height in (("stripped", 2200, 1100), ("preserved", 390, 844)):
            wait_for(lambda: int(time.time()) > previous_signatures.get(prefix, 0))
            context = browser.new_context(viewport={"width": width, "height": height})
            page = context.new_page()
            errors = []
            page.on("pageerror", lambda _: errors.append("uncaught JavaScript error"))
            page.on("console", lambda message: errors.append("console error") if message.type == "error" else None)
            assert page.goto(f"{origin}/{prefix}/").ok
            page.locator("#login-api-key").fill(key)
            page.locator("#login-signing-secret").fill(secret)
            page.locator("#login-api-base").fill("/preserved/api" if prefix == "preserved" else "/api")
            page.locator('#login-form button[type="submit"]').click()
            expect(page.locator("#dashboard-container")).to_be_visible()

            page.locator("#endpoints-tab-btn").click()
            page.locator("#btn-open-create-endpoint").click()
            endpoint_name = f"Playwright formats {prefix}"
            page.locator("#epm-name").fill(endpoint_name)
            default = page.locator("#epm-default-format")
            assert default.locator("option").evaluate_all("(options) => options.map(o => o.value)") == list(formats)
            default.select_option("squidguard")
            with page.expect_response(lambda res: res.request.method == "POST" and
                                      urllib.parse.urlsplit(res.url).path.endswith("/api/endpoints")) as created:
                page.locator("#epm-submit-btn").click()
            assert created.value.status == 201
            issuance = created.value.json()
            assert issuance["feed_path"].endswith("/list.tar.gz")
            assert issuance["format_paths"].keys() == formats.keys()
            row = page.locator("#tab-endpoints tr").filter(has_text=endpoint_name)
            select = row.locator("[data-ep-format-select]")
            expect(select).to_have_value("squidguard")
            assert select.locator("option").evaluate_all("(options) => options.map(o => o.value)") == list(formats)

            for tag, extension in formats.items():
                select.select_option(tag)
                url = row.locator("[data-ep-url-display]").text_content()
                parsed = urllib.parse.urlsplit(url)
                match = re.fullmatch(rf"/{prefix}/feed/v1/[^/]+/{tag}/list\.{re.escape(extension)}", parsed.path)
                assert match and not parsed.query, f"incorrect feed URL for {tag}"
                response = context.request.get(url)
                assert response.ok, f"{tag} download returned {response.status}"

            row.locator("[data-preview-ep]").click()
            preview = page.locator("#pm-format-select")
            expect(preview).to_be_visible()
            assert preview.locator("option").evaluate_all("(options) => options.map(o => o.value)") == list(formats)
            expect(page.locator("#pm-output-pre")).not_to_have_text("Rendering preview...")
            for tag in ("squid", "squiddot"):
                with page.expect_response(lambda res: f"format={tag}&" in res.url and "/preview?" in res.url) as output:
                    preview.select_option(tag)
                assert output.value.ok
                assert output.value.json()["format"] == tag
            assert not errors, errors
            context.close()
            print(f"Playwright verified 11 export formats on the {prefix} mount at {width}x{height}", flush=True)
        browser.close()


def main():
    args = sys.argv[1:]
    playwright_only = "--playwright" in args
    if playwright_only:
        args.remove("--playwright")
    base_url, binary, work_dir = args
    work = Path(work_dir).resolve()
    key, secret = os.environ["INITIAL_MASTER_KEY"], os.environ["INITIAL_MASTER_SECRET"]
    executable = os.environ.get("CHROMIUM_BIN") or next(
        (path for name in ("chromium", "chromium-browser", "google-chrome", "chrome")
         if (path := shutil.which(name))), None)
    if not executable:
        raise RuntimeError("Chromium or Google Chrome is required (set CHROMIUM_BIN)")
    strip_port = urllib.parse.urlsplit(base_url).port
    with mounted_daemon(binary, work) as preserve_port, proxy(strip_port, preserve_port) as origin:
        previous_signatures = {}
        if not playwright_only:
            with (work / "chromium.log").open("wb") as log:
                browser = Chromium(executable, work, log)
                try:
                    browser.call("Browser.grantPermissions", {
                        "origin": origin, "permissions": ["clipboardReadWrite", "clipboardSanitizedWrite"],
                    })
                    for prefix in ("stripped", "preserved"):
                        last_signature = 0
                        for width, height in ((2200, 1100), (390, 844)):
                            # The same Master signs both runs on each daemon. Start each
                            # fresh page beyond the timestamps used by the prior page.
                            wait_for(lambda: int(time.time()) > last_signature)
                            last_signature = test_viewport(browser, origin, prefix, width, height, key, secret)
                        previous_signatures[prefix] = last_signature
                finally:
                    browser.close()

        if playwright_only or importlib.util.find_spec("playwright") is not None:
            test_export_formats_playwright(executable, origin, key, secret, previous_signatures)


if __name__ == "__main__":
    main()
