"""Black-box API, Security, Ingestion, Resilience, Format, Whitelist & Cache tests.

Covers REQ-001 through REQ-022 using Python 3 stdlib only against a live
compiled simply_dns_list daemon and synthetic local HTTP upstream server.
Strictly uses RFC 2606 placeholder domains only.
"""

from __future__ import annotations

import bz2
import gzip
import http.client
import io
import json
import os
import stat
import tarfile
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
from pathlib import Path
from typing import Any, Callable

import run_blackbox


def req(*reqs: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator attaching REQ-XXX tags for test reporting."""

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        fn.TAGS = reqs  # type: ignore[attr-defined]
        return fn

    return decorator


def _raw_http(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    req_obj = urllib.request.Request(url, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req_obj, timeout=15) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()


def _raw_http_multi(
    base_url: str,
    method: str,
    path_and_query: str,
    *,
    headers: list[tuple[str, str]] | None = None,
    body: bytes = b"",
) -> tuple[int, dict[str, str], bytes]:
    parsed = urllib.parse.urlsplit(base_url)
    assert parsed.hostname is not None and parsed.port is not None
    conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=15)
    try:
        conn.putrequest(method.upper(), path_and_query)
        if body:
            conn.putheader("Content-Length", str(len(body)))
        for k, v in headers or []:
            conn.putheader(k, v)
        conn.endheaders()
        if body:
            conn.send(body)
        resp = conn.getresponse()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read()
    finally:
        conn.close()


def _make_tar_bytes(
    entries: list[tuple[str, bytes, int, str | None]],
    compression: str = "none",
) -> bytes:
    """Build a TAR archive in memory.

    Each entry is (name, content, type_flag, linkname).
    """
    buf = io.BytesIO()
    mode = "w"
    if compression == "gz":
        mode = "w:gz"
    elif compression == "bz2":
        mode = "w:bz2"
    with tarfile.open(fileobj=buf, mode=mode) as tf:
        for name, data, tflag, linkname in entries:
            ti = tarfile.TarInfo(name=name)
            ti.type = tflag.encode("ascii") if isinstance(tflag, str) else tflag
            if linkname is not None:
                ti.linkname = linkname
                ti.size = 0
                tf.addfile(ti)
            else:
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _make_zip_bytes(entries: list[tuple[str, bytes]], compress: int = zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=compress) as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return buf.getvalue()


class ApiBlackboxTests(unittest.TestCase):
    """Black-box verification of REQ-001..REQ-022."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.daemon: run_blackbox.DaemonInstance = run_blackbox.CTX["daemon"]
        cls.upstream: run_blackbox.SyntheticUpstreamServer = run_blackbox.CTX["upstream"]
        cls.bin_path: Path = run_blackbox.CTX["bin_path"]
        cls.client = cls.daemon.client()

    # ------------------------------------------------------------------
    # REQ-001: Health & Readiness Probes
    # ------------------------------------------------------------------
    @req("REQ-001")
    def test_001_health_and_ready_probes(self) -> None:
        """REQ-001: /health, /healthz, /ready, /readyz return expected JSON."""
        for path in ("/health", "/healthz"):
            st, _, body = _raw_http(f"{self.daemon.base_url}{path}")
            self.assertEqual(st, 200)
            data = json.loads(body)
            self.assertEqual(data["status"], "ok")
            self.assertEqual(data["service"], "simply_dns_list")

        for path in ("/ready", "/readyz"):
            st, _, body = _raw_http(f"{self.daemon.base_url}{path}")
            self.assertEqual(st, 200)
            data = json.loads(body)
            self.assertEqual(data["status"], "ready")
            self.assertTrue(data["hydrated"])

    # ------------------------------------------------------------------
    # REQ-002: SSRF Prevention & Bounded Redirect Validation
    # ------------------------------------------------------------------
    @req("REQ-002")
    def test_002_ssrf_and_redirect_validation(self) -> None:
        """REQ-002: Private targets blocked by default; redirects bounded and headers stripped cross-origin."""
        # 1) Secondary daemon with ALLOW_PRIVATE_FEED_TARGETS=false
        restricted = run_blackbox.DaemonInstance(self.bin_path, allow_private_targets=False)
        restricted.start(wait_ready=True)
        try:
            rc = restricted.client()
            for bad_url in (
                self.upstream.url("/ssrf-test.txt"),
                "ftp://example.com/list.txt",
                "http://user:pass@example.com/list.txt",
            ):
                st, _, body = rc.request(
                    "POST", "/api/sources/test-fetch", json_body={"source_url": bad_url}
                )
                self.assertEqual(st, 400, f"Expected 400 for {bad_url}, got {st}: {body!r}")
        finally:
            restricted.stop(cleanup=True)

        # 2) Redirect limit (>5 hops rejected) on main daemon
        for i in range(6):
            nxt = self.upstream.url(f"/redir-hop-{i + 1}")
            self.upstream.set_route(
                f"/redir-hop-{i}",
                status=302,
                headers={"Location": nxt},
            )
        self.upstream.set_route("/redir-hop-6", body="final.example.com\n")

        st, _, data = self.client.request(
            "POST",
            "/api/sources/test-fetch",
            json_body={"source_url": self.upstream.url("/redir-hop-0")},
        )
        # Either 400 or 200 with error string on redirect overflow
        if st == 200:
            self.assertTrue(json.loads(data).get("error"), "Expected redirect limit error")
        else:
            self.assertEqual(st, 400)

        # 3) Cross-origin redirect strips custom headers & User-Agent (127.0.0.1 -> localhost)
        self.upstream.clear_requests()
        self.upstream.set_route(
            "/cross-origin-start",
            status=302,
            headers={"Location": f"http://localhost:{self.upstream.port}/cross-origin-end"},
        )
        self.upstream.set_route("/cross-origin-end", body="cross.example.com\n")
        res = self.client.json(
            "POST",
            "/api/sources/test-fetch",
            json_body={
                "source_url": self.upstream.url("/cross-origin-start"),
                "outbound_headers": {"X-Probe-Header": "synthetic-probe-value"},
                "user_agent": "custom-ua/9.9",
            },
        )
        self.assertEqual(res["total_domains_count"], 1)
        reqs_start = self.upstream.get_requests("/cross-origin-start")
        reqs_end = self.upstream.get_requests("/cross-origin-end")
        self.assertEqual(reqs_start[-1]["headers"].get("x-probe-header"), "synthetic-probe-value")
        self.assertEqual(reqs_start[-1]["headers"].get("user-agent"), "custom-ua/9.9")
        self.assertIsNone(reqs_end[-1]["headers"].get("x-probe-header"))
        self.assertNotEqual(reqs_end[-1]["headers"].get("user-agent"), "custom-ua/9.9")

    # ------------------------------------------------------------------
    # REQ-003: Bounded Streaming Inspection & Early Abort
    # ------------------------------------------------------------------
    @req("REQ-003")
    def test_003_bounded_streaming_and_archive_safety(self) -> None:
        """REQ-003: Reject HTML challenge, .xz, .zst, symlink, Zip-Slip, zip-bomb, and size limit."""
        # HTML challenge page
        self.upstream.set_route(
            "/bad-html.txt",
            body="<!DOCTYPE html><html><title>Just a moment</title><body>challenge</body></html>",
            headers={"Content-Type": "text/html"},
        )
        # .xz magic bytes
        self.upstream.set_route("/bad.xz", body=b"\xfd7zXZ\x00" + b"\x00" * 32)
        # .zst magic bytes
        self.upstream.set_route("/bad.zst", body=b"\x28\xb5\x2f\xfd" + b"\x00" * 32)
        # TAR with symlink
        tar_sym = _make_tar_bytes([("evil-link", b"", tarfile.SYMTYPE.decode(), "/etc/passwd")])
        self.upstream.set_route("/bad-symlink.tar", body=tar_sym)
        # TAR with Zip-Slip
        tar_slip = _make_tar_bytes([("../../etc/evil", b"bad.example.com\n", tarfile.REGTYPE.decode(), None)])
        self.upstream.set_route("/bad-tar-slip.tar", body=tar_slip)
        # ZIP with Zip-Slip
        zip_slip = _make_zip_bytes([("../escape.txt", b"bad.example.com\n")])
        self.upstream.set_route("/bad-zip-slip.zip", body=zip_slip)
        # ZIP bomb (>200x expansion above 64 KiB: 512 KiB of zeroes compresses to < 1 KiB)
        zip_bomb = _make_zip_bytes([("bomb.txt", b"a" * (512 * 1024))])
        self.upstream.set_route("/bad-zip-bomb.zip", body=zip_bomb)

        for path in (
            "/bad-html.txt",
            "/bad.xz",
            "/bad.zst",
            "/bad-symlink.tar",
            "/bad-tar-slip.tar",
            "/bad-zip-slip.zip",
            "/bad-zip-bomb.zip",
        ):
            st, _, raw = self.client.request(
                "POST",
                "/api/sources/test-fetch",
                json_body={"source_url": self.upstream.url(path)},
            )
            if st == 200:
                parsed = json.loads(raw)
                self.assertTrue(parsed.get("error"), f"Expected rejection error for {path}, got {parsed}")
            else:
                self.assertIn(st, (400, 422), f"Unexpected status {st} for {path}: {raw!r}")

        # MAX_DECOMPRESSED_BYTES enforcement on secondary daemon (4096 bytes)
        tiny_daemon = run_blackbox.DaemonInstance(
            self.bin_path,
            allow_private_targets=True,
            extra_env={"MAX_DECOMPRESSED_BYTES": "4096"},
        )
        tiny_daemon.start(wait_ready=True)
        try:
            big_payload = "\n".join(f"d{i}.example.com" for i in range(500)).encode("utf-8")
            self.upstream.set_route("/too-big.txt.gz", body=gzip.compress(big_payload))
            st, _, raw = tiny_daemon.client().request(
                "POST",
                "/api/sources/test-fetch",
                json_body={"source_url": self.upstream.url("/too-big.txt.gz")},
            )
            if st == 200:
                self.assertTrue(json.loads(raw).get("error"))
            else:
                self.assertEqual(st, 400)
        finally:
            tiny_daemon.stop(cleanup=True)

    # ------------------------------------------------------------------
    # REQ-004: CANONICAL_V1 Auth, Anti-Replay, MasterPin & Sealed Secrets
    # ------------------------------------------------------------------
    @req("REQ-004")
    def test_004_auth_replay_masterpin_and_redaction(self) -> None:
        """REQ-004: CANONICAL_V1, anti-replay, MasterPin, and sealed secrets redaction."""
        # Unauthenticated / invalid auth on /api/exclusions mutations
        st, _, _ = self.client.request(
            "POST", "/api/exclusions", json_body={"name": "unauth-excl"}, signed=False
        )
        self.assertEqual(st, 401)

        # Forged HMAC signature with valid Master X-API-Key, valid current X-Timestamp, valid JSON body
        forged_hdrs = {
            "X-API-Key": self.client.api_key,
            "X-Timestamp": str(int(time.time())),
            "X-Signature-256": "sha256=" + ("0" * 64),
        }
        st, _, _ = self.client.request(
            "POST",
            "/api/exclusions",
            json_body={"name": f"forged-excl-{uuid.uuid4().hex[:6]}"},
            extra_headers=forged_hdrs,
            signed=False,
        )
        self.assertEqual(st, 401)

        # Expired timestamp (>300s)
        old_ts = str(int(time.time()) - 400)
        st, _, _ = self.client.request("GET", "/api/auth/me", timestamp=old_ts)
        self.assertEqual(st, 401)

        # Replay attack: even when handler returns 400, second use of exact signature is rejected
        body_bytes = json.dumps({"unknown_field": 1}).encode("utf-8")
        ts = str(int(time.time()))
        hdrs = self.client.sign_headers("POST", "/api/groups", body_bytes, timestamp=ts)
        st1, _, _ = self.client.request(
            "POST", "/api/groups", raw_body=body_bytes, extra_headers=hdrs, signed=False
        )
        self.assertEqual(st1, 400)
        st2, _, _ = self.client.request(
            "POST", "/api/groups", raw_body=body_bytes, extra_headers=hdrs, signed=False
        )
        self.assertEqual(st2, 401)

        # MasterPin: cannot mint is_master, cannot delete master, cannot change master name/is_active
        st, _, _ = self.client.request(
            "POST", "/api/keys", json_body={"name": "rogue", "is_master": True}
        )
        self.assertEqual(st, 400)

        me = self.client.json("GET", "/api/auth/me")
        self.assertTrue(me["is_master"])
        master_id = me["id"]

        st, _, _ = self.client.request("DELETE", f"/api/keys/{master_id}")
        self.assertEqual(st, 403)
        st, _, _ = self.client.request(
            "PUT", f"/api/keys/{master_id}", json_body={"name": "renamed-master"}
        )
        self.assertEqual(st, 403)
        st, _, _ = self.client.request(
            "PUT", f"/api/keys/{master_id}", json_body={"is_active": False}
        )
        self.assertEqual(st, 403)

        # Sealed secrets redaction on sources & exclusion_sources
        grp = self.client.json("POST", "/api/groups", {"name": f"seal-grp-{uuid.uuid4().hex[:6]}"})
        self.upstream.set_route("/sealed-feed.txt", body="sealed.example.com\n")
        src = self.client.json(
            "POST",
            f"/api/groups/{grp['id']}/sources",
            {
                "name": "sealed-src",
                "source_kind": "REMOTE_URL",
                "source_url": self.upstream.url("/sealed-feed.txt?secret=hunter2"),
                "outbound_headers": {"Authorization": "Bearer secret-tok"},
                "user_agent": "secret-ua/1.0",
            },
        )
        self.assertTrue(src["has_source_url"])
        self.assertTrue(src["has_outbound_headers"])
        self.assertTrue(src["has_user_agent"])
        self.assertNotIn("hunter2", json.dumps(src))
        self.assertNotIn("secret-tok", json.dumps(src))
        self.assertNotIn("secret-ua", json.dumps(src))

        excl = self.client.json("POST", "/api/exclusions", {"name": f"seal-excl-{uuid.uuid4().hex[:6]}"})
        self.upstream.set_route("/sealed-excl.txt", body="allow.example.com\n")
        xsrc = self.client.json(
            "POST",
            f"/api/exclusions/{excl['id']}/sources",
            {
                "name": "sealed-xsrc",
                "source_url": self.upstream.url("/sealed-excl.txt?tok=xyz"),
                "auth_header_name": "X-Auth",
                "auth_header_value": "super-secret-value",
            },
        )
        self.assertTrue(xsrc["has_source_url"])
        self.assertTrue(xsrc["has_auth_header"])
        self.assertEqual(xsrc["auth_header_name"], "X-Auth")
        self.assertNotIn("super-secret-value", json.dumps(xsrc))
        self.assertNotIn("tok=xyz", json.dumps(xsrc))

    # ------------------------------------------------------------------
    # REQ-005: Daughter RBAC Scoping & bound_ips ACLs
    # ------------------------------------------------------------------
    @req("REQ-005")
    def test_005_daughter_rbac_403_before_404_and_bound_ips(self) -> None:
        """REQ-005: Daughter RBAC returns 403 before 404; Master routes return 403; bound_ips enforced."""
        g_allowed = self.client.json("POST", "/api/groups", {"name": f"rbac-allow-{uuid.uuid4().hex[:6]}"})
        g_denied = self.client.json("POST", "/api/groups", {"name": f"rbac-deny-{uuid.uuid4().hex[:6]}"})
        minted = self.client.json(
            "POST",
            "/api/keys",
            {
                "name": f"daughter-{uuid.uuid4().hex[:6]}",
                "permissions": [
                    {"list_group_id": g_allowed["id"], "can_manage_sources": True, "can_export": True}
                ],
            },
        )
        daughter = run_blackbox.CanonicalClient(
            self.daemon.base_url, minted["api_key"], minted["signing_secret"]
        )

        # Master-only routes -> 403
        for method, path, payload in (
            ("GET", "/api/keys", None),
            ("GET", "/api/settings", None),
            ("GET", "/api/audit-logs", None),
            ("POST", "/api/groups", {"name": "nope"}),
            ("POST", "/api/exclusions", {"name": "nope"}),
        ):
            st, _, _ = daughter.request(method, path, json_body=payload)
            self.assertEqual(st, 403, f"Daughter {method} {path} expected 403, got {st}")

        # 403 before 404 on ungranted or non-existent IDs
        fake_uuid = str(uuid.uuid4())
        for path in (
            f"/api/groups/{g_denied['id']}",
            f"/api/groups/{fake_uuid}",
            f"/api/sources/{fake_uuid}",
            f"/api/endpoints/{fake_uuid}",
        ):
            st, _, _ = daughter.request("GET", path)
            self.assertEqual(st, 403, f"Daughter GET {path} expected 403 before 404, got {st}")

        # bound_ips on Daughter key
        self.client.json(
            "PUT",
            f"/api/keys/{minted['id']}",
            {"bound_ips": "198.51.100.42/32"},
        )
        st, _, _ = daughter.request("GET", "/api/auth/me")
        self.assertEqual(st, 403)

        # Clear bound_ips -> works again
        self.client.json("PUT", f"/api/keys/{minted['id']}", {"bound_ips": ""})
        st, _, _ = daughter.request("GET", "/api/auth/me")
        self.assertEqual(st, 200)

        # bound_ips on Export Endpoint
        ep = self.client.json(
            "POST",
            "/api/endpoints",
            {
                "name": f"ip-acl-ep-{uuid.uuid4().hex[:6]}",
                "bound_ips": "198.51.100.99/32",
                "group_ids": [g_allowed["id"]],
            },
        )
        st, _, _ = _raw_http(f"{self.daemon.base_url}{ep['feed_path']}")
        self.assertEqual(st, 403)

    # ------------------------------------------------------------------
    # REQ-006 & REQ-007: AUTO + 11 Parser Modes, Punycode, RFC 1035 & Diagnostics
    # ------------------------------------------------------------------
    @req("REQ-006", "REQ-007")
    def test_006_007_parser_modes_punycode_and_diagnostics(self) -> None:
        """REQ-006, REQ-007: All 11 parser modes, Punycode IDNA2008, skip_breakdown, and empty gate."""
        samples = [
            ("DOMAINS", "one.example.com\ntwo.example.org\n", None, 2, 0),
            ("WILDCARD", "*.wild.example.com\n", None, 0, 1),
            ("HOSTS", "0.0.0.0 host1.example.com host2.example.com\n", None, 2, 0),
            ("ADBLOCK", "||abp.example.com^\n", None, 0, 1),
            ("DNSMASQ", "local=/dm.example.com/\naddress=/dm2.example.org/#\n", None, 0, 2),
            ("RPZ", "*.rpz.example.com CNAME .\nexactrpz.example.com CNAME .\n", None, 1, 1),
            ("UNBOUND", 'local-zone: "ub.example.com." always_nxdomain\n', None, 0, 1),
            ("URLS", "https://urlhost.example.com/bad/path?q=1\n", None, 1, 0),
            (
                "CSV",
                "id,domain,phish_detail_url\n1,phish.example.com,https://tracker.example.org/detail/1\n",
                json.dumps({"column": "domain", "has_header": True}),
                1,
                0,
            ),
            (
                "JSON",
                '{"nested":{"field":"js1.example.com"}}\n{"nested":{"field":"js2.example.com"}}\n',
                json.dumps({"json_path": "nested.field"}),
                2,
                0,
            ),
            (
                "CONTROLD",
                json.dumps(
                    {
                        "rules": [
                            {"PK": "active.example.com", "action": {"do": 0, "status": 1}},
                            {"PK": "disabled.example.com", "action": {"do": 0, "status": 0}},
                            {"PK": "bypass.example.com", "action": {"do": 1, "status": 1}},
                        ]
                    }
                ),
                None,
                0,
                1,
            ),
        ]
        for mode, content, cfg, exp_exact, exp_wild in samples:
            res = self.client.json(
                "POST",
                "/api/sources/test-fetch",
                {
                    "manual_content": content,
                    "parser_mode": mode,
                    "parser_config_json": cfg,
                },
            )
            self.assertEqual(
                res["exact_domains_count"],
                exp_exact,
                f"Mode {mode} exact mismatch: {res}",
            )
            self.assertEqual(
                res["wildcard_domains_count"],
                exp_wild,
                f"Mode {mode} wild mismatch: {res}",
            )

        # AUTO mode + IDNA2008 Punycode + skip_breakdown + 50-item sample cap
        many_domains = "\n".join(f"z{i}.example.com" for i in range(60))
        diag_feed = (
            "bücher.example.com\n"
            "192.0.2.10\n"
            "localhost\n"
            "co.uk\n"
            "||scoped.example.com^$third-party\n"
            "bad..domain\n"
            "bücher.example.com\n"
            + many_domains
        )
        res = self.client.json(
            "POST",
            "/api/sources/test-fetch",
            {"manual_content": diag_feed, "parser_mode": "AUTO"},
        )
        self.assertIn("xn--bcher-kva.example.com", res["exact_sample"])
        self.assertLessEqual(len(res["exact_sample"]), 50)
        sb = res["skip_breakdown"]
        self.assertGreaterEqual(sb["ip_literals"], 1)
        self.assertGreaterEqual(sb["reserved_local"], 1)
        self.assertGreaterEqual(sb["protected_suffixes"], 1)
        self.assertGreaterEqual(sb["malformed"], 1)
        self.assertGreaterEqual(sb["duplicates"], 1)

        # Remote empty feed error vs allow_empty=true
        self.upstream.set_route("/empty-feed.txt", body="# comment only\n")
        empty_res = self.client.json(
            "POST",
            "/api/sources/test-fetch",
            {"source_url": self.upstream.url("/empty-feed.txt")},
        )
        self.assertIsNotNone(empty_res["error"])

        allow_res = self.client.json(
            "POST",
            "/api/sources/test-fetch",
            {
                "source_url": self.upstream.url("/empty-feed.txt"),
                "parser_config_json": json.dumps({"allow_empty": True}),
            },
        )
        self.assertIsNone(allow_res["error"])

    # ------------------------------------------------------------------
    # REQ-008: UT1 TAR Archive Ingestion & Metadata Skipping
    # ------------------------------------------------------------------
    @req("REQ-008")
    def test_008_ut1_tar_ingestion_and_metadata_skipping(self) -> None:
        """REQ-008: .tar.gz / .tar.bz2 UT1 TAR archives skip usage/README/LICENSE/CATEGORIES/.pdf/.doc."""
        tar_gz = _make_tar_bytes(
            [
                ("ads/domains", b"ut1a.example.com\nut1b.example.com\n", tarfile.REGTYPE.decode(), None),
                ("ads/usage", b"ignored.example.com\n", tarfile.REGTYPE.decode(), None),
                ("ads/README.md", b"ignored2.example.com\n", tarfile.REGTYPE.decode(), None),
                ("ads/LICENSE.txt", b"ignored3.example.com\n", tarfile.REGTYPE.decode(), None),
                ("ads/CATEGORIES", b"ignored4.example.com\n", tarfile.REGTYPE.decode(), None),
                ("ads/manual.PDF", b"ignored5.example.com\n", tarfile.REGTYPE.decode(), None),
                ("ads/notes.doc", b"ignored6.example.com\n", tarfile.REGTYPE.decode(), None),
            ],
            compression="gz",
        )
        self.upstream.set_route("/ut1-ads.tar.gz", body=tar_gz)
        res = self.client.json(
            "POST",
            "/api/sources/test-fetch",
            {
                "source_url": self.upstream.url("/ut1-ads.tar.gz"),
                "parser_config_json": json.dumps({"archive_path_prefix": "ads/"}),
            },
        )
        self.assertEqual(res["total_domains_count"], 2)
        self.assertEqual(sorted(res["exact_sample"]), ["ut1a.example.com", "ut1b.example.com"])

        tar_bz2 = _make_tar_bytes(
            [("malware/domains", b"bz2a.example.org\n", tarfile.REGTYPE.decode(), None)],
            compression="bz2",
        )
        self.upstream.set_route("/ut1-mal.tar.bz2", body=tar_bz2)
        res2 = self.client.json(
            "POST",
            "/api/sources/test-fetch",
            {
                "source_url": self.upstream.url("/ut1-mal.tar.bz2"),
                "parser_config_json": json.dumps({"tar_member": "malware/domains"}),
            },
        )
        self.assertEqual(res2["exact_sample"], ["bz2a.example.org"])

    # ------------------------------------------------------------------
    # REQ-009 & REQ-010: LKG Snapshot Retention, min_domains & Shrink HELD Gate
    # ------------------------------------------------------------------
    @req("REQ-009", "REQ-010")
    def test_009_010_lkg_retention_min_domains_and_shrink_gate(self) -> None:
        """REQ-009, REQ-010: LKG preserved on HTTP 500 for banlist & exclusion_sources; min_domains & HELD."""
        grp = self.client.json("POST", "/api/groups", {"name": f"resil-grp-{uuid.uuid4().hex[:6]}"})
        initial_12 = "\n".join(f"r{i}.example.com" for i in range(12)) + "\n"
        self.upstream.set_route("/resil-ban.txt", body=initial_12)

        src = self.client.json(
            "POST",
            f"/api/groups/{grp['id']}/sources",
            {
                "name": "resil-ban",
                "source_kind": "REMOTE_URL",
                "source_url": self.upstream.url("/resil-ban.txt"),
            },
        )
        r1 = self.client.json("POST", f"/api/sources/{src['id']}/refresh")
        self.assertEqual(r1["status"], "SUCCESS")
        self.assertEqual(r1["total_domains_count"], 12)

        # HTTP 500 -> FAILED/DEGRADED, LKG 12 preserved
        self.upstream.set_route("/resil-ban.txt", status=500, body="Internal Error")
        r2 = self.client.json("POST", f"/api/sources/{src['id']}/refresh")
        self.assertIn(r2["status"], ("FAILED", "DEGRADED"))
        self.assertTrue(r2.get("error_message"))

        # Shrink below 10% (12 -> 1) without min_domains -> HELD, LKG preserved
        self.upstream.set_route("/resil-ban.txt", body="onlyone.example.com\n")
        r3 = self.client.json("POST", f"/api/sources/{src['id']}/refresh")
        self.assertEqual(r3["status"], "HELD")

        # min_domains=5 fail-closed even with allow_empty=true and allow_shrink=true
        self.client.json(
            "PUT",
            f"/api/sources/{src['id']}",
            {
                "parser_config_json": json.dumps(
                    {"min_domains": 5, "allow_empty": True, "allow_shrink": True}
                )
            },
        )
        r4 = self.client.json("POST", f"/api/sources/{src['id']}/refresh")
        self.assertIn(r4["status"], ("FAILED", "DEGRADED"))

        # Verify LKG still intact in endpoint output
        ep = self.client.json(
            "POST",
            "/api/endpoints",
            {"name": f"resil-ep-{uuid.uuid4().hex[:6]}", "group_ids": [grp["id"]]},
        )
        st, hdrs, body = _raw_http(f"{self.daemon.base_url}{ep['feed_path']}")
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("x-dns-domains-count"), "12")
        self.assertIn(b"r0.example.com", body)

        # Exclusion source LKG retention on HTTP 500
        excl = self.client.json("POST", "/api/exclusions", {"name": f"resil-excl-{uuid.uuid4().hex[:6]}"})
        self.upstream.set_route("/resil-excl.txt", body="keep1.example.com\nkeep2.example.com\n")
        xsrc = self.client.json(
            "POST",
            f"/api/exclusions/{excl['id']}/sources",
            {"name": "resil-xsrc", "source_url": self.upstream.url("/resil-excl.txt")},
        )
        xr1 = self.client.json("POST", f"/api/exclusion-sources/{xsrc['id']}/refresh")
        self.assertEqual(xr1["status"], "SUCCESS")
        self.upstream.set_route("/resil-excl.txt", status=500, body="boom")
        xr2 = self.client.json("POST", f"/api/exclusion-sources/{xsrc['id']}/refresh")
        self.assertIn(xr2["status"], ("FAILED", "DEGRADED"))
        xdetail = self.client.json("GET", f"/api/exclusion-sources/{xsrc['id']}")
        self.assertEqual(xdetail["cached_count"], 2)

        # Exclusion source LKG retention in live feed on HTTP 500
        lkg_excl_grp = self.client.json("POST", "/api/groups", {"name": f"lkg-excl-ban-{uuid.uuid4().hex[:6]}"})
        self.client.json(
            "POST",
            f"/api/groups/{lkg_excl_grp['id']}/sources",
            {
                "name": "lkg-excl-ban-src",
                "source_kind": "MANUAL",
                "manual_content": "lkg-kept.example.com\nstay-blocked.example.com\n",
            },
        )
        lkg_excl = self.client.json("POST", "/api/exclusions", {"name": f"lkg-excl-{uuid.uuid4().hex[:6]}"})
        self.upstream.set_route("/lkg-excl-live.txt", body="lkg-kept.example.com\n")
        lkg_xsrc = self.client.json(
            "POST",
            f"/api/exclusions/{lkg_excl['id']}/sources",
            {"name": "lkg-xsrc-live", "source_url": self.upstream.url("/lkg-excl-live.txt")},
        )
        lkg_xr1 = self.client.json("POST", f"/api/exclusion-sources/{lkg_xsrc['id']}/refresh")
        self.assertEqual(lkg_xr1["status"], "SUCCESS")

        lkg_ep = self.client.json(
            "POST",
            "/api/endpoints",
            {
                "name": f"lkg-excl-ep-{uuid.uuid4().hex[:6]}",
                "group_ids": [lkg_excl_grp["id"]],
                "exclusion_group_ids": [lkg_excl["id"]],
                "include_header_comments": False,
            },
        )
        lkg_token_path = lkg_ep["feed_path"].rsplit("/", 1)[0]
        st, _, body = _raw_http(f"{self.daemon.base_url}{lkg_token_path}/onlydomains/list.txt")
        self.assertEqual(st, 200)
        lines = body.decode("utf-8").splitlines()
        self.assertNotIn("lkg-kept.example.com", lines)
        self.assertIn("stay-blocked.example.com", lines)

        self.upstream.set_route("/lkg-excl-live.txt", status=500, body="boom")
        lkg_xr2 = self.client.json("POST", f"/api/exclusion-sources/{lkg_xsrc['id']}/refresh")
        self.assertIn(lkg_xr2["status"], ("FAILED", "DEGRADED"))
        st, _, body_after = _raw_http(f"{self.daemon.base_url}{lkg_token_path}/onlydomains/list.txt")
        self.assertEqual(st, 200)
        lines_after = body_after.decode("utf-8").splitlines()
        self.assertNotIn("lkg-kept.example.com", lines_after)
        self.assertIn("stay-blocked.example.com", lines_after)

    # ------------------------------------------------------------------
    # REQ-011: Cold-Boot DB Snapshot Hydration
    # ------------------------------------------------------------------
    @req("REQ-011")
    def test_011_cold_boot_db_hydration(self) -> None:
        """REQ-011: Restarted daemon hydrates banlist & exclusions from DB with upstream unreachable."""
        persisted_dir = Path(tempfile.mkdtemp(prefix="blackbox_coldboot_"))
        try:
            d1 = run_blackbox.DaemonInstance(
                self.bin_path, workdir=persisted_dir, allow_private_targets=True
            )
            d1.start(wait_ready=True)
            c1 = d1.client()
            grp = c1.json("POST", "/api/groups", {"name": "cold-grp"})
            self.upstream.set_route("/cold-ban.txt", body="cold1.example.com\ncold2.example.com\n")
            src = c1.json(
                "POST",
                f"/api/groups/{grp['id']}/sources",
                {"name": "cold-src", "source_url": self.upstream.url("/cold-ban.txt")},
            )
            c1.json("POST", f"/api/sources/{src['id']}/refresh")

            excl = c1.json("POST", "/api/exclusions", {"name": "cold-excl"})
            self.upstream.set_route("/cold-excl.txt", body="cold2.example.com\n")
            xsrc = c1.json(
                "POST",
                f"/api/exclusions/{excl['id']}/sources",
                {"name": "cold-xsrc", "source_url": self.upstream.url("/cold-excl.txt")},
            )
            c1.json("POST", f"/api/exclusion-sources/{xsrc['id']}/refresh")

            ep = c1.json(
                "POST",
                "/api/endpoints",
                {
                    "name": "cold-ep",
                    "group_ids": [grp["id"]],
                    "exclusion_group_ids": [excl["id"]],
                    "include_header_comments": False,
                },
            )
            feed_path = ep["feed_path"]
            d1.stop(cleanup=False)

            # Break upstream route before cold restart
            self.upstream.set_route("/cold-ban.txt", status=500, body="down")
            self.upstream.set_route("/cold-excl.txt", status=500, body="down")

            d2 = run_blackbox.DaemonInstance(
                self.bin_path, workdir=persisted_dir, allow_private_targets=True
            )
            d2.start(wait_ready=True)
            try:
                st, _, body = _raw_http(f"{d2.base_url}{feed_path}")
                self.assertEqual(st, 200)
                lines = body.decode("utf-8").strip().splitlines()
                self.assertEqual(lines, ["cold1.example.com"])
            finally:
                d2.stop(cleanup=False)
        finally:
            import shutil

            shutil.rmtree(persisted_dir, ignore_errors=True)

    # ------------------------------------------------------------------
    # REQ-012, REQ-013, REQ-014, REQ-015: All 11 Formats, Squid, SquidGuard, EXPORT_DIR
    # ------------------------------------------------------------------
    @req("REQ-012", "REQ-013", "REQ-014", "REQ-015")
    def test_012_to_015_all_formats_squid_and_export_dir(self) -> None:
        """REQ-012..015: 8 standard formats, squid/squiddot, squidguard tar.gz, compression, EXPORT_DIR."""
        grp = self.client.json("POST", "/api/groups", {"name": f"fmt-grp-{uuid.uuid4().hex[:6]}"})
        grp2 = self.client.json("POST", "/api/groups", {"name": f"fmt-grp2-{uuid.uuid4().hex[:6]}"})
        s1 = self.client.json(
            "POST",
            f"/api/groups/{grp['id']}/sources",
            {
                "name": "Ads Feed",
                "source_kind": "MANUAL",
                "manual_content": "parent.example.com\nsub.parent.example.com\n*.wild.example.org\n",
            },
        )
        s2 = self.client.json(
            "POST",
            f"/api/groups/{grp2['id']}/sources",
            {
                "name": "Ads Feed",  # collision name across groups to test disambiguation
                "source_kind": "MANUAL",
                "manual_content": "second.example.net\n",
            },
        )
        self.assertNotEqual(s1["id"], s2["id"])

        ep = self.client.json(
            "POST",
            "/api/endpoints",
            {
                "name": "squid-export-ep",
                "default_format": "squid",
                "group_ids": [grp["id"], grp2["id"]],
                "include_header_comments": False,
            },
        )
        token_path = ep["feed_path"].rsplit("/", 1)[0]  # /feed/v1/{token}

        # Standard 8 formats + Content-Type + X-DNS-Domains-Count
        expected_ct = {
            "onlydomains": ("list.txt", "text/plain"),
            "wildcard": ("list.txt", "text/plain"),
            "adblock": ("list.txt", "text/plain"),
            "dnsmasq": ("list.txt", "text/plain"),
            "rpz": ("list.txt", "text/plain"),
            "hosts": ("list.txt", "text/plain"),
            "unbound": ("list.txt", "text/plain"),
            "controld": ("list.json", "application/json"),
        }
        for fmt, (leaf, ct_prefix) in expected_ct.items():
            st, hdrs, body = _raw_http(f"{self.daemon.base_url}{token_path}/{fmt}/{leaf}")
            self.assertEqual(st, 200, f"Format {fmt} failed: {body!r}")
            self.assertTrue(hdrs["content-type"].startswith(ct_prefix))
            self.assertIn("x-dns-domains-count", hdrs)

        # Extension mismatch -> 404
        st, _, _ = _raw_http(f"{self.daemon.base_url}{token_path}/onlydomains/list.json")
        self.assertEqual(st, 404)
        st, _, _ = _raw_http(f"{self.daemon.base_url}{token_path}/controld/list.txt")
        self.assertEqual(st, 404)

        # Squid (.acl / .domains), leading_dot=true, splay compression (sub.parent covered by parent)
        for leaf in ("list.acl", "list.domains"):
            st, hdrs, body = _raw_http(f"{self.daemon.base_url}{token_path}/squid/{leaf}")
            self.assertEqual(st, 200)
            self.assertIn("inline", hdrs["content-disposition"])
            self.assertTrue(hdrs["content-disposition"].endswith('.acl"'))
            lines = body.decode("utf-8").splitlines()
            self.assertIn("parent.example.com", lines)
            self.assertNotIn("sub.parent.example.com", lines)  # compressed under parent

        st, _, body = _raw_http(f"{self.daemon.base_url}{token_path}/squid/list.acl?leading_dot=true")
        self.assertEqual(st, 200)
        for ln in body.decode("utf-8").splitlines():
            self.assertTrue(ln.startswith("."), f"Expected leading dot on {ln}")

        # Squid invalid extensions -> 404
        for bad_ext in ("list.txt", "list.pdf", "list.doc"):
            st, _, _ = _raw_http(f"{self.daemon.base_url}{token_path}/squid/{bad_ext}")
            self.assertEqual(st, 404)

        # Squiddot
        st, _, body = _raw_http(f"{self.daemon.base_url}{token_path}/squiddot/list.acl")
        self.assertEqual(st, 200)
        self.assertTrue(all(ln.startswith(".") for ln in body.decode("utf-8").splitlines()))
        st, _, _ = _raw_http(f"{self.daemon.base_url}{token_path}/squiddot/list.acl?leading_dot=false")
        self.assertEqual(st, 400)

        # SquidGuard .tar.gz
        st, hdrs, body = _raw_http(f"{self.daemon.base_url}{token_path}/squidguard/list.tar.gz")
        self.assertEqual(st, 200)
        self.assertEqual(hdrs["content-type"], "application/gzip")
        self.assertIn("attachment", hdrs["content-disposition"])
        with tarfile.open(fileobj=io.BytesIO(body), mode="r:gz") as tf:
            names = [m.name for m in tf.getmembers()]
        self.assertEqual(len(names), 2)
        self.assertTrue(all(n.endswith("/domains") for n in names))
        for forbidden in ("usage", "readme", "license", "categories"):
            self.assertFalse(any(forbidden in n.lower() for n in names))

        # EXPORT_DIR atomic export check
        exported = list(self.daemon.export_dir.glob("*.acl"))
        self.assertTrue(exported, f"Expected .acl file in {self.daemon.export_dir}")
        mode = stat.S_IMODE(os.stat(exported[0]).st_mode)
        self.assertEqual(mode, 0o600)

        # REQ-014: SquidGuard unsafe banlist name sanitization
        sg_grp = self.client.json("POST", "/api/groups", {"name": f"sg-unsafe-{uuid.uuid4().hex[:6]}"})
        self.client.json(
            "POST",
            f"/api/groups/{sg_grp['id']}/sources",
            {
                "name": "../Banlist UT1!",
                "source_kind": "MANUAL",
                "manual_content": "sg-trav.example.com\n",
            },
        )
        sg_ep = self.client.json(
            "POST",
            "/api/endpoints",
            {
                "name": f"sg-unsafe-ep-{uuid.uuid4().hex[:6]}",
                "group_ids": [sg_grp["id"]],
                "include_header_comments": False,
            },
        )
        sg_token_path = sg_ep["feed_path"].rsplit("/", 1)[0]
        st, hdrs, sg_body = _raw_http(f"{self.daemon.base_url}{sg_token_path}/squidguard/list.tar.gz")
        self.assertEqual(st, 200)
        self.assertEqual(hdrs["content-type"], "application/gzip")
        with tarfile.open(fileobj=io.BytesIO(sg_body), mode="r:gz") as tf:
            sg_names = [m.name for m in tf.getmembers()]
            self.assertIn("banlist-ut1/domains", sg_names)
            for name in sg_names:
                self.assertNotIn("..", name)
                self.assertNotIn("!", name)
                self.assertNotIn(" ", name)
                for forbidden in ("usage", "readme", "license", "categories"):
                    self.assertNotIn(forbidden, name.lower())
            domains_member = tf.extractfile("banlist-ut1/domains")
            self.assertIsNotNone(domains_member)
            assert domains_member is not None
            self.assertIn("sg-trav.example.com", domains_member.read().decode("utf-8").splitlines())

    # ------------------------------------------------------------------
    # REQ-016..REQ-020: Symmetric Whitelist Matrix (Cas A, Cas B, Cas C, hosts)
    # ------------------------------------------------------------------
    @req("REQ-016", "REQ-017", "REQ-018", "REQ-019", "REQ-020")
    def test_016_to_020_whitelist_matrix(self) -> None:
        """REQ-016..020: Wildcard vs apex, Cas A, Cas B exceptions.txt, Cas C standalone, hosts."""
        grp = self.client.json("POST", "/api/groups", {"name": f"wl-grp-{uuid.uuid4().hex[:6]}"})
        self.client.json(
            "POST",
            f"/api/groups/{grp['id']}/sources",
            {
                "name": "wl-ban",
                "source_kind": "MANUAL",
                "manual_content": (
                    "*.example.com\n"
                    "example.com\n"
                    "ads.example.com\n"
                    "sub.ads.example.com\n"
                    "purge.example.org\n"
                    "sub.purge.example.org\n"
                ),
            },
        )
        excl = self.client.json("POST", "/api/exclusions", {"name": f"wl-excl-{uuid.uuid4().hex[:6]}"})
        # Manual entries: safe.example.com (wildcard), *.purge.example.org (wildcard purge)
        self.client.json(
            "POST",
            f"/api/exclusions/{excl['id']}/entries",
            {"domains": ["safe.example.com", "*.purge.example.org"], "is_wildcard": True},
        )
        # Remote exclusion_source with bare apex ads.example.com (apex-only)
        self.upstream.set_route("/wl-remote-excl.txt", body="ads.example.com\n")
        xsrc = self.client.json(
            "POST",
            f"/api/exclusions/{excl['id']}/sources",
            {"name": "wl-xsrc", "source_url": self.upstream.url("/wl-remote-excl.txt")},
        )
        self.client.json("POST", f"/api/exclusion-sources/{xsrc['id']}/refresh")

        ep = self.client.json(
            "POST",
            "/api/endpoints",
            {
                "name": f"wl-ep-{uuid.uuid4().hex[:6]}",
                "group_ids": [grp["id"]],
                "exclusion_group_ids": [excl["id"]],
                "dedupe_subdomains_on_plain": False,
                "include_header_comments": False,
            },
        )
        ep_dedupe = self.client.json(
            "POST",
            "/api/endpoints",
            {
                "name": f"wl-ep-dedupe-{uuid.uuid4().hex[:6]}",
                "group_ids": [grp["id"]],
                "exclusion_group_ids": [excl["id"]],
                "dedupe_subdomains_on_plain": True,
                "include_header_comments": False,
            },
        )
        token_path = ep["feed_path"].rsplit("/", 1)[0]
        dedupe_token_path = ep_dedupe["feed_path"].rsplit("/", 1)[0]

        # Wildcard purge removes purge.example.org and sub.purge.example.org across all formats
        _, _, only_body = _raw_http(f"{self.daemon.base_url}{token_path}/onlydomains/list.txt")
        only_text = only_body.decode("utf-8")
        self.assertNotIn("purge.example.org", only_text)
        # Bare apex ads.example.com removed, sub.ads.example.com retained
        self.assertNotIn("\nads.example.com\n", f"\n{only_text}\n")
        self.assertIn("sub.ads.example.com", only_text)

        # Cas A native bypasses under retained recursive blocks
        cas_a_checks = {
            ("adblock", "list.txt"): "@@||safe.example.com^",
            ("unbound", "list.txt"): 'local-zone: "safe.example.com." transparent',
            ("dnsmasq", "list.txt"): "server=/safe.example.com/#",
            ("rpz", "list.txt"): "safe.example.com CNAME rpz-passthru.",
            ("controld", "list.json"): '"PK":"safe.example.com"',
        }
        for (fmt, leaf), expected_snip in cas_a_checks.items():
            st, _, body = _raw_http(f"{self.daemon.base_url}{token_path}/{fmt}/{leaf}")
            self.assertEqual(st, 200)
            txt = body.decode("utf-8").replace(" ", "") if fmt == "controld" else body.decode("utf-8")
            cmp_snip = expected_snip.replace(" ", "") if fmt == "controld" else expected_snip
            self.assertIn(cmp_snip, txt, f"Cas A {fmt} missing {expected_snip}")

        # Cas B: onlydomains & wildcard retain parent + exceptions.txt
        _, _, wild_body = _raw_http(f"{self.daemon.base_url}{token_path}/wildcard/list.txt")
        self.assertIn("*.example.com", wild_body.decode("utf-8"))
        st, _, exc_body = _raw_http(f"{self.daemon.base_url}{token_path}/onlydomains/exceptions.txt")
        self.assertEqual(st, 200)
        self.assertIn("safe.example.com", exc_body.decode("utf-8"))

        # Unsupported format exceptions.txt -> 404; ?mode= on exceptions.txt -> 400
        st, _, _ = _raw_http(f"{self.daemon.base_url}{token_path}/adblock/exceptions.txt")
        self.assertEqual(st, 404)
        st, _, _ = _raw_http(f"{self.daemon.base_url}{token_path}/onlydomains/exceptions.txt?mode=standalone")
        self.assertEqual(st, 400)

        # Cas C: ?mode=standalone
        st, _, sa_only = _raw_http(f"{self.daemon.base_url}{token_path}/onlydomains/list.txt?mode=standalone")
        self.assertEqual(st, 200)
        sa_only_lines = sa_only.decode("utf-8").splitlines()
        self.assertNotIn("example.com", sa_only_lines)
        self.assertIn("sub.ads.example.com", sa_only_lines)

        st, _, sa_wild = _raw_http(f"{self.daemon.base_url}{token_path}/wildcard/list.txt?mode=standalone")
        self.assertEqual(st, 200)
        sa_wild_lines = sa_wild.decode("utf-8").splitlines()
        self.assertNotIn("*.example.com", sa_wild_lines)
        self.assertIn("example.com", sa_wild_lines)
        self.assertTrue(
            any(ln in sa_wild_lines for ln in ("sub.ads.example.com", "*.sub.ads.example.com")),
            f"Expected safe child in {sa_wild_lines}",
        )

        st, _, _ = _raw_http(f"{self.daemon.base_url}{token_path}/onlydomains/list.txt?mode=bogus")
        self.assertEqual(st, 400)

        # hosts retains explicit non-excluded subdomains even with dedupe_subdomains_on_plain=true
        st, _, hosts_body = _raw_http(f"{self.daemon.base_url}{dedupe_token_path}/hosts/list.txt")
        self.assertEqual(st, 200)
        self.assertIn("sub.ads.example.com", hosts_body.decode("utf-8"))

        # REQ-020: hosts retains both wildcard apex and explicit subdomain even with dedupe_subdomains_on_plain=true
        dedupe_grp = self.client.json("POST", "/api/groups", {"name": f"hosts-dedupe-{uuid.uuid4().hex[:6]}"})
        self.client.json(
            "POST",
            f"/api/groups/{dedupe_grp['id']}/sources",
            {
                "name": "hosts-dedupe-src",
                "source_kind": "MANUAL",
                "manual_content": "*.dedupe-host.example.com\nads.dedupe-host.example.com\n",
            },
        )
        dedupe_only_ep = self.client.json(
            "POST",
            "/api/endpoints",
            {
                "name": f"hosts-dedupe-ep-{uuid.uuid4().hex[:6]}",
                "group_ids": [dedupe_grp["id"]],
                "dedupe_subdomains_on_plain": True,
                "include_header_comments": False,
            },
        )
        dedupe_only_token_path = dedupe_only_ep["feed_path"].rsplit("/", 1)[0]
        st, _, hosts_dedupe_body = _raw_http(f"{self.daemon.base_url}{dedupe_only_token_path}/hosts/list.txt")
        self.assertEqual(st, 200)
        hosts_dedupe_lines = hosts_dedupe_body.decode("utf-8").splitlines()
        self.assertIn("0.0.0.0 dedupe-host.example.com", hosts_dedupe_lines)
        self.assertIn("0.0.0.0 ads.dedupe-host.example.com", hosts_dedupe_lines)

    # ------------------------------------------------------------------
    # REQ-021 & REQ-022: Event-Driven Cache Invalidation & Conditional HTTP
    # ------------------------------------------------------------------
    @req("REQ-021", "REQ-022")
    def test_021_022_conditional_http_gzip_and_cache_invalidation(self) -> None:
        """REQ-021, REQ-022: ETag, Last-Modified, 304 precedence, gzip/q=0, immediate invalidation."""
        grp = self.client.json("POST", "/api/groups", {"name": f"cache-grp-{uuid.uuid4().hex[:6]}"})
        self.upstream.set_route(
            "/cache-feed.txt",
            body="c1.example.com\nc2.example.com\n",
            headers={"ETag": '"up-v1"', "Last-Modified": "Wed, 02 Dec 2026 10:00:00 GMT"},
        )
        src = self.client.json(
            "POST",
            f"/api/groups/{grp['id']}/sources",
            {"name": "cache-src", "source_url": self.upstream.url("/cache-feed.txt")},
        )
        self.client.json("POST", f"/api/sources/{src['id']}/refresh")

        excl = self.client.json("POST", "/api/exclusions", {"name": f"cache-excl-{uuid.uuid4().hex[:6]}"})
        ep = self.client.json(
            "POST",
            "/api/endpoints",
            {
                "name": f"cache-ep-{uuid.uuid4().hex[:6]}",
                "group_ids": [grp["id"]],
                "exclusion_group_ids": [excl["id"]],
                "include_header_comments": False,
            },
        )
        url = f"{self.daemon.base_url}{ep['feed_path']}"

        # Initial 200 OK headers
        st, hdrs, body = _raw_http(url)
        self.assertEqual(st, 200)
        etag1 = hdrs["etag"]
        lm1 = hdrs["last-modified"]
        self.assertEqual(hdrs.get("cache-control"), "private, no-cache")
        self.assertIn("accept-encoding", hdrs.get("vary", "").lower())

        # If-None-Match matching overrides stale If-Modified-Since -> 304
        st304, h304, b304 = _raw_http(
            url,
            headers={
                "If-None-Match": etag1,
                "If-Modified-Since": "Mon, 01 Jan 2020 00:00:00 GMT",
            },
        )
        self.assertEqual(st304, 304)
        self.assertEqual(b304, b"")
        self.assertEqual(h304.get("etag"), etag1)

        # If-Modified-Since alone -> 304
        st304b, _, b304b = _raw_http(url, headers={"If-Modified-Since": lm1})
        self.assertEqual(st304b, 304)
        self.assertEqual(b304b, b"")

        # If-None-Match mismatch -> 200 even with fresh If-Modified-Since
        st200, _, _ = _raw_http(
            url,
            headers={"If-None-Match": '"stale-etag"', "If-Modified-Since": lm1},
        )
        self.assertEqual(st200, 200)

        # Accept-Encoding: gzip vs gzip;q=0
        st_gz, h_gz, b_gz = _raw_http(url, headers={"Accept-Encoding": "gzip"})
        self.assertEqual(st_gz, 200)
        self.assertEqual(h_gz.get("content-encoding"), "gzip")
        self.assertEqual(gzip.decompress(b_gz), body)

        st_nogz, h_nogz, b_nogz = _raw_http(url, headers={"Accept-Encoding": "gzip;q=0"})
        self.assertEqual(st_nogz, 200)
        self.assertIsNone(h_nogz.get("content-encoding"))
        self.assertEqual(b_nogz, body)

        # SquidGuard never double-gzipped even with Accept-Encoding: gzip
        token_path = ep["feed_path"].rsplit("/", 1)[0]
        st_sg, h_sg, b_sg = _raw_http(
            f"{self.daemon.base_url}{token_path}/squidguard/list.tar.gz",
            headers={"Accept-Encoding": "gzip"},
        )
        self.assertEqual(st_sg, 200)
        self.assertIsNone(h_sg.get("content-encoding"))
        with tarfile.open(fileobj=io.BytesIO(b_sg), mode="r:gz") as tf:
            self.assertTrue(len(tf.getmembers()) >= 1)

        # No-change upstream sync (NOT_MODIFIED) preserves ETag and Last-Modified
        r_nm = self.client.json("POST", f"/api/sources/{src['id']}/refresh")
        self.assertEqual(r_nm["status"], "NOT_MODIFIED")
        _, h_after_nm, _ = _raw_http(url)
        self.assertEqual(h_after_nm["etag"], etag1)
        self.assertEqual(h_after_nm["last-modified"], lm1)

        # Adding a manual exclusion entry immediately invalidates cache & changes ETag
        self.client.json(
            "POST",
            f"/api/exclusions/{excl['id']}/entries",
            {"domain": "c1.example.com", "match_subdomains": False},
        )
        st_inv, h_inv, b_inv = _raw_http(url, headers={"If-None-Match": etag1})
        self.assertEqual(st_inv, 200)
        self.assertNotEqual(h_inv["etag"], etag1)
        self.assertNotIn(b"c1.example.com", b_inv)

    # ------------------------------------------------------------------
    # REQ-004 Regression: owned_endpoint_count & secret exposure separation
    # ------------------------------------------------------------------
    @req("REQ-004")
    def test_004b_key_owned_endpoint_count_and_secret_exposure(self) -> None:
        """REQ-004: Accurate owned_endpoint_count across KeyResponse/MintedKeyResponse and secret separation."""
        grp = self.client.json("POST", "/api/groups", {"name": f"cnt-grp-{uuid.uuid4().hex[:6]}"})
        minted = self.client.json(
            "POST",
            "/api/keys",
            {
                "name": f"cnt-daughter-{uuid.uuid4().hex[:6]}",
                "permissions": [
                    {"list_group_id": grp["id"], "can_manage_sources": False, "can_export": True}
                ],
            },
        )
        self.assertEqual(minted["owned_endpoint_count"], 0)
        self.assertTrue(minted.get("api_key"))
        self.assertTrue(minted.get("signing_secret"))
        self.assertNotEqual(minted["api_key"], self.client.api_key)
        self.assertNotEqual(minted["signing_secret"], self.client.signing_secret)

        daughter = run_blackbox.CanonicalClient(
            self.daemon.base_url, minted["api_key"], minted["signing_secret"]
        )
        d_me0 = daughter.json("GET", "/api/auth/me")
        self.assertEqual(d_me0["owned_endpoint_count"], 0)
        self.assertNotIn("api_key", d_me0)
        self.assertNotIn("signing_secret", d_me0)

        # Daughter creates 2 endpoints; Master creates 1 endpoint and reassigns ownership to Daughter
        d_ep1 = daughter.json(
            "POST",
            "/api/endpoints",
            {"name": f"cnt-d1-{uuid.uuid4().hex[:6]}", "group_ids": [grp["id"]]},
        )
        daughter.json(
            "POST",
            "/api/endpoints",
            {"name": f"cnt-d2-{uuid.uuid4().hex[:6]}", "group_ids": [grp["id"]]},
        )
        m_ep = self.client.json(
            "POST",
            "/api/endpoints",
            {"name": f"cnt-m1-{uuid.uuid4().hex[:6]}", "group_ids": [grp["id"]]},
        )
        m_keys_before = self.client.json("GET", "/api/keys")
        master_before = next(k for k in m_keys_before if k["is_master"])
        master_owned_before = master_before["owned_endpoint_count"]
        self.assertGreaterEqual(master_owned_before, 1)

        self.client.json(
            "PUT",
            f"/api/endpoints/{m_ep['id']}/owner",
            {"owner_key_id": minted["id"]},
        )

        # Read endpoints: GET /api/auth/me and GET /api/keys
        d_me3 = daughter.json("GET", "/api/auth/me")
        self.assertEqual(d_me3["owned_endpoint_count"], 3)
        self.assertNotIn("api_key", d_me3)
        self.assertNotIn("signing_secret", d_me3)

        all_keys = self.client.json("GET", "/api/keys")
        for k in all_keys:
            self.assertNotIn("api_key", k)
            self.assertNotIn("signing_secret", k)
        d_row = next(k for k in all_keys if k["id"] == minted["id"])
        m_row = next(k for k in all_keys if k["is_master"])
        self.assertEqual(d_row["owned_endpoint_count"], 3)
        self.assertEqual(m_row["owned_endpoint_count"], master_owned_before - 1)

        # Update endpoints: PUT and PATCH never expose secrets and keep exact owned_endpoint_count
        put_res = self.client.json(
            "PUT",
            f"/api/keys/{minted['id']}",
            {"name": f"cnt-put-{uuid.uuid4().hex[:6]}"},
        )
        self.assertEqual(put_res["owned_endpoint_count"], 3)
        self.assertNotIn("api_key", put_res)
        self.assertNotIn("signing_secret", put_res)

        patch_res = self.client.json(
            "PATCH",
            f"/api/keys/{minted['id']}",
            {"name": f"cnt-patch-{uuid.uuid4().hex[:6]}"},
        )
        self.assertEqual(patch_res["owned_endpoint_count"], 3)
        self.assertNotIn("api_key", patch_res)
        self.assertNotIn("signing_secret", patch_res)

        # Rotate endpoint returns only newly minted credentials + exact owned_endpoint_count
        rotated = self.client.json("POST", f"/api/keys/{minted['id']}/rotate")
        self.assertEqual(rotated["owned_endpoint_count"], 3)
        self.assertNotEqual(rotated["api_key"], minted["api_key"])
        self.assertNotEqual(rotated["signing_secret"], minted["signing_secret"])
        self.assertNotEqual(rotated["api_key"], self.client.api_key)
        self.assertNotEqual(rotated["signing_secret"], self.client.signing_secret)

        # Old credentials rejected; rotated credentials work
        st_old, _, _ = daughter.request("GET", "/api/auth/me")
        self.assertEqual(st_old, 401)
        daughter_rot = run_blackbox.CanonicalClient(
            self.daemon.base_url, rotated["api_key"], rotated["signing_secret"]
        )
        self.assertEqual(daughter_rot.json("GET", "/api/auth/me")["owned_endpoint_count"], 3)

        # Non-Master access to /api/keys* -> 403 Forbidden
        for method, path, payload in (
            ("GET", "/api/keys", None),
            ("POST", "/api/keys", {"name": "forbidden"}),
            ("PUT", f"/api/keys/{minted['id']}", {"name": "forbidden"}),
            ("PATCH", f"/api/keys/{minted['id']}", {"name": "forbidden"}),
            ("POST", f"/api/keys/{minted['id']}/rotate", None),
            ("GET", f"/api/keys/{minted['id']}/secret", None),
        ):
            st_forb, _, _ = daughter_rot.request(method, path, json_body=payload)
            self.assertEqual(st_forb, 403, f"Expected 403 on Daughter {method} {path}, got {st_forb}")

        # Deleting an endpoint updates owned_endpoint_count immediately
        daughter_rot.json("DELETE", f"/api/endpoints/{d_ep1['id']}", expected_status=204)
        self.assertEqual(daughter_rot.json("GET", "/api/auth/me")["owned_endpoint_count"], 2)
        d_row_after = next(
            k for k in self.client.json("GET", "/api/keys") if k["id"] == minted["id"]
        )
        self.assertEqual(d_row_after["owned_endpoint_count"], 2)

    # ------------------------------------------------------------------
    # REQ-005 Regression: Trusted-Proxy Client IP Resolution
    # ------------------------------------------------------------------
    @req("REQ-005")
    def test_005b_trusted_proxy_client_ip_resolution(self) -> None:
        """REQ-005: Fail-closed X-Forwarded-For & X-Real-IP precedence across bound_ips and audit logs."""
        # 1) Untrusted peer ignores X-Forwarded-For and X-Real-IP
        untrusted_daemon = run_blackbox.DaemonInstance(
            self.bin_path,
            allow_private_targets=True,
            extra_env={"TRUSTED_PROXIES": "192.0.2.1/32"},
        )
        untrusted_daemon.start(wait_ready=True)
        try:
            uc = untrusted_daemon.client()
            u_grp = uc.json("POST", "/api/groups", {"name": f"ut-grp-{uuid.uuid4().hex[:6]}"})
            uc.json(
                "POST",
                f"/api/groups/{u_grp['id']}/sources",
                {"name": "ut-src", "source_kind": "MANUAL", "manual_content": "ut.example.com\n"},
            )
            u_daughter = uc.json(
                "POST",
                "/api/keys",
                {
                    "name": "ut-daughter",
                    "bound_ips": "198.51.100.50/32",
                    "permissions": [{"list_group_id": u_grp["id"], "can_export": True}],
                },
            )
            u_dc = run_blackbox.CanonicalClient(
                untrusted_daemon.base_url, u_daughter["api_key"], u_daughter["signing_secret"]
            )
            u_ep_spoof = uc.json(
                "POST",
                "/api/endpoints",
                {
                    "name": "ut-ep-spoof",
                    "bound_ips": "198.51.100.50/32",
                    "group_ids": [u_grp["id"]],
                },
            )
            u_ep_peer = uc.json(
                "POST",
                "/api/endpoints",
                {
                    "name": "ut-ep-peer",
                    "bound_ips": "127.0.0.1/32",
                    "group_ids": [u_grp["id"]],
                },
            )
            spoof_hdrs = [
                ("X-Forwarded-For", "198.51.100.50"),
                ("X-Real-IP", "198.51.100.50"),
            ]
            st_ep_spoof, _, _ = _raw_http_multi(
                untrusted_daemon.base_url, "GET", u_ep_spoof["feed_path"], headers=spoof_hdrs
            )
            self.assertEqual(st_ep_spoof, 403)
            st_ep_peer, _, _ = _raw_http_multi(
                untrusted_daemon.base_url, "GET", u_ep_peer["feed_path"], headers=spoof_hdrs
            )
            self.assertEqual(st_ep_peer, 200)

            d_hdrs = list(u_dc.sign_headers("GET", "/api/auth/me").items()) + spoof_hdrs
            st_d, _, _ = _raw_http_multi(
                untrusted_daemon.base_url, "GET", "/api/auth/me", headers=d_hdrs
            )
            self.assertEqual(st_d, 403)

            audit_grp_name = f"ut-audit-{uuid.uuid4().hex[:8]}"
            audit_body = json.dumps({"name": audit_grp_name}).encode("utf-8")
            m_hdrs = list(uc.sign_headers("POST", "/api/groups", audit_body).items()) + [
                ("Content-Type", "application/json"),
                *spoof_hdrs,
            ]
            st_m, _, _ = _raw_http_multi(
                untrusted_daemon.base_url, "POST", "/api/groups", headers=m_hdrs, body=audit_body
            )
            self.assertEqual(st_m, 201)
            logs = uc.json("GET", "/api/audit-logs?action_exact=GROUP_CREATE&limit=50")
            entry = next(lg for lg in logs if audit_grp_name in lg["target_resource"])
            self.assertEqual(entry["client_ip"], "127.0.0.1")
        finally:
            untrusted_daemon.stop(cleanup=True)

        # 2) Trusted proxy peer evaluates XFF right-to-left (fail-closed on unparseable hop) & X-Real-IP fallback
        tp_daemon = run_blackbox.DaemonInstance(
            self.bin_path,
            allow_private_targets=True,
            extra_env={"TRUSTED_PROXIES": "127.0.0.1/32,192.0.2.0/24"},
        )
        tp_daemon.start(wait_ready=True)
        try:
            tc = tp_daemon.client()
            t_grp = tc.json("POST", "/api/groups", {"name": f"tp-grp-{uuid.uuid4().hex[:6]}"})
            tc.json(
                "POST",
                f"/api/groups/{t_grp['id']}/sources",
                {"name": "tp-src", "source_kind": "MANUAL", "manual_content": "tp.example.com\n"},
            )
            ep_client = tc.json(
                "POST",
                "/api/endpoints",
                {
                    "name": "tp-ep-client",
                    "bound_ips": "198.51.100.50/32",
                    "group_ids": [t_grp["id"]],
                },
            )
            ep_spoof = tc.json(
                "POST",
                "/api/endpoints",
                {
                    "name": "tp-ep-spoof",
                    "bound_ips": "203.0.113.9/32",
                    "group_ids": [t_grp["id"]],
                },
            )
            ep_left = tc.json(
                "POST",
                "/api/endpoints",
                {
                    "name": "tp-ep-left",
                    "bound_ips": "198.51.100.99/32",
                    "group_ids": [t_grp["id"]],
                },
            )
            ep_peer = tc.json(
                "POST",
                "/api/endpoints",
                {
                    "name": "tp-ep-peer",
                    "bound_ips": "127.0.0.1/32",
                    "group_ids": [t_grp["id"]],
                },
            )
            t_daughter = tc.json(
                "POST",
                "/api/keys",
                {
                    "name": "tp-daughter",
                    "bound_ips": "198.51.100.50/32",
                    "permissions": [{"list_group_id": t_grp["id"], "can_export": True}],
                },
            )
            t_dc = run_blackbox.CanonicalClient(
                tp_daemon.base_url, t_daughter["api_key"], t_daughter["signing_secret"]
            )

            def _assert_resolved_ip(
                label: str,
                hdrs: list[tuple[str, str]],
                expected_ip: str,
                *,
                check_audit: bool = False,
                check_daughter: bool = False,
            ) -> None:
                ep_map = {
                    "198.51.100.50": ep_client["feed_path"],
                    "203.0.113.9": ep_spoof["feed_path"],
                    "198.51.100.99": ep_left["feed_path"],
                    "127.0.0.1": ep_peer["feed_path"],
                }
                for ip_key, fpath in ep_map.items():
                    st, _, _ = _raw_http_multi(tp_daemon.base_url, "GET", fpath, headers=hdrs)
                    want = 200 if ip_key == expected_ip else 403
                    self.assertEqual(
                        st,
                        want,
                        f"[{label}] endpoint {ip_key} expected {want}, got {st}",
                    )
                if check_daughter:
                    d_hdrs = list(t_dc.sign_headers("GET", "/api/auth/me").items()) + hdrs
                    st_d, _, _ = _raw_http_multi(
                        tp_daemon.base_url, "GET", "/api/auth/me", headers=d_hdrs
                    )
                    want_d = 200 if expected_ip == "198.51.100.50" else 403
                    self.assertEqual(st_d, want_d, f"[{label}] daughter expected {want_d}, got {st_d}")
                if check_audit:
                    gname = f"tp-aud-{uuid.uuid4().hex[:8]}"
                    gbody = json.dumps({"name": gname}).encode("utf-8")
                    ah = list(tc.sign_headers("POST", "/api/groups", gbody).items()) + [
                        ("Content-Type", "application/json"),
                        *hdrs,
                    ]
                    st_a, _, _ = _raw_http_multi(
                        tp_daemon.base_url, "POST", "/api/groups", headers=ah, body=gbody
                    )
                    self.assertEqual(st_a, 201)
                    logs = tc.json("GET", "/api/audit-logs?action_exact=GROUP_CREATE&limit=100")
                    rec = next(lg for lg in logs if gname in lg["target_resource"])
                    self.assertEqual(
                        rec["client_ip"],
                        expected_ip,
                        f"[{label}] audit log client_ip mismatch",
                    )

            # Valid XFF right-to-left skipping trusted hops beats X-Real-IP
            _assert_resolved_ip(
                "xff_rtl_valid",
                [
                    ("X-Forwarded-For", "203.0.113.9, 198.51.100.50, 192.0.2.15"),
                    ("X-Real-IP", "203.0.113.9"),
                ],
                "198.51.100.50",
                check_audit=True,
                check_daughter=True,
            )
            # Multiple XFF headers concatenated right-to-left
            _assert_resolved_ip(
                "xff_multi_header",
                [
                    ("X-Forwarded-For", "203.0.113.9, 198.51.100.50"),
                    ("X-Forwarded-For", "192.0.2.28"),
                ],
                "198.51.100.50",
            )
            # XFF absent -> X-Real-IP fallback
            _assert_resolved_ip(
                "xreal_xff_absent",
                [("X-Real-IP", "198.51.100.50")],
                "198.51.100.50",
                check_audit=True,
                check_daughter=True,
            )
            # XFF empty / commas only -> X-Real-IP fallback
            _assert_resolved_ip(
                "xreal_xff_empty",
                [("X-Forwarded-For", " ,  , "), ("X-Real-IP", "198.51.100.50")],
                "198.51.100.50",
            )
            # XFF trusted-only -> X-Real-IP fallback
            _assert_resolved_ip(
                "xreal_xff_trusted_only",
                [("X-Forwarded-For", "127.0.0.1, 192.0.2.45"), ("X-Real-IP", "198.51.100.50")],
                "198.51.100.50",
            )
            # Unparseable XFF hop aborts right-to-left traversal & falls back to valid X-Real-IP
            _assert_resolved_ip(
                "xff_unparseable_falls_back_xreal",
                [
                    ("X-Forwarded-For", "198.51.100.99, not-an-ip, 192.0.2.15"),
                    ("X-Real-IP", "198.51.100.50"),
                ],
                "198.51.100.50",
                check_audit=True,
                check_daughter=True,
            )
            # Unparseable XFF hop without X-Real-IP falls back to peer IP (does NOT walk past malformed hop)
            _assert_resolved_ip(
                "xff_unparseable_no_xreal_peer_fallback",
                [("X-Forwarded-For", "198.51.100.99, not-an-ip")],
                "127.0.0.1",
                check_audit=True,
                check_daughter=True,
            )
            # Valid non-trusted right-side XFF hop wins before encountering a further-left malformed hop
            _assert_resolved_ip(
                "xff_valid_right_of_unparseable",
                [
                    ("X-Forwarded-For", "not-an-ip, 198.51.100.50, 192.0.2.15"),
                    ("X-Real-IP", "203.0.113.9"),
                ],
                "198.51.100.50",
            )
            # Multiple XFF headers with right-hand unparseable hop fails closed out of XFF -> X-Real-IP fallback
            _assert_resolved_ip(
                "xff_multi_unparseable_falls_back_xreal",
                [
                    ("X-Forwarded-For", "198.51.100.99"),
                    ("X-Forwarded-For", "not-an-ip, 192.0.2.15"),
                    ("X-Real-IP", "198.51.100.50"),
                ],
                "198.51.100.50",
            )
            # IPv4-mapped IPv6 trusted proxy hop in XFF normalizes & is skipped
            _assert_resolved_ip(
                "xff_v4_mapped_trusted_hop_skipped",
                [("X-Forwarded-For", "198.51.100.50, ::ffff:192.0.2.15")],
                "198.51.100.50",
            )
            # Unparseable X-Real-IP -> peer IP fallback
            _assert_resolved_ip(
                "xreal_unparseable_peer_fallback",
                [("X-Real-IP", "not-an-ip")],
                "127.0.0.1",
            )
            # Trusted-proxy X-Real-IP (plain and IPv4-mapped IPv6) -> peer IP fallback
            _assert_resolved_ip(
                "xreal_trusted_rejected",
                [("X-Real-IP", "192.0.2.88")],
                "127.0.0.1",
            )
            _assert_resolved_ip(
                "xreal_v4_mapped_trusted_rejected",
                [("X-Real-IP", "::ffff:192.0.2.88")],
                "127.0.0.1",
            )
            # Conflicting or mixed valid+empty / valid+invalid / valid+trusted X-Real-IP headers -> peer IP fallback
            _assert_resolved_ip(
                "xreal_conflicting_rejected",
                [("X-Real-IP", "198.51.100.50"), ("X-Real-IP", "203.0.113.9")],
                "127.0.0.1",
                check_audit=True,
                check_daughter=True,
            )
            _assert_resolved_ip(
                "xreal_mixed_valid_empty_rejected",
                [("X-Real-IP", "198.51.100.50"), ("X-Real-IP", "")],
                "127.0.0.1",
            )
            _assert_resolved_ip(
                "xreal_mixed_valid_invalid_rejected",
                [("X-Real-IP", "198.51.100.50"), ("X-Real-IP", "not-an-ip")],
                "127.0.0.1",
            )
            _assert_resolved_ip(
                "xreal_mixed_valid_trusted_rejected",
                [("X-Real-IP", "198.51.100.50"), ("X-Real-IP", "192.0.2.15")],
                "127.0.0.1",
            )
            # Consistent duplicate X-Real-IP headers (IPv4 + IPv4-mapped IPv6) -> accepted
            _assert_resolved_ip(
                "xreal_consistent_v4_mapped",
                [("X-Real-IP", "198.51.100.50"), ("X-Real-IP", "::ffff:198.51.100.50")],
                "198.51.100.50",
            )
            # No forwarding headers -> peer IP fallback
            _assert_resolved_ip(
                "no_headers_peer_fallback",
                [],
                "127.0.0.1",
            )
        finally:
            tp_daemon.stop(cleanup=True)

    # ------------------------------------------------------------------
    # REQ-016 Regression: PUT /api/exclusions/{id} interval validation
    # ------------------------------------------------------------------
    @req("REQ-016")
    def test_016b_exclusion_update_refresh_interval_validation(self) -> None:
        """REQ-016: PUT /api/exclusions/{id} enforces interval >= 60 when legacy or active child sources exist."""
        excl = self.client.json(
            "POST",
            "/api/exclusions",
            {"name": f"cadence-excl-{uuid.uuid4().hex[:6]}"},
        )
        self.assertIsNone(excl.get("refresh_interval_seconds"))
        self.assertFalse(excl.get("has_source_url"))
        self.assertEqual(excl.get("source_count"), 0)
        self.assertEqual(excl.get("active_source_count"), 0)

        # Manual-only group rejects non-zero < 60, accepts >= 60, clears on 0
        st_lt60, _, _ = self.client.request(
            "PUT",
            f"/api/exclusions/{excl['id']}",
            json_body={"refresh_interval_seconds": 59},
        )
        self.assertEqual(st_lt60, 400)

        upd_120 = self.client.json(
            "PUT",
            f"/api/exclusions/{excl['id']}",
            {"refresh_interval_seconds": 120},
        )
        self.assertEqual(upd_120["refresh_interval_seconds"], 120)

        cleared = self.client.json(
            "PUT",
            f"/api/exclusions/{excl['id']}",
            {"refresh_interval_seconds": 0},
        )
        self.assertIsNone(cleared.get("refresh_interval_seconds"))

        # Add active child exclusion_source without legacy source_url
        self.upstream.set_route("/cadence-allow.txt", body="cadence.example.com\n")
        xsrc = self.client.json(
            "POST",
            f"/api/exclusions/{excl['id']}/sources",
            {
                "name": "cadence-xsrc",
                "source_url": self.upstream.url("/cadence-allow.txt"),
                "is_active": True,
            },
        )

        # Active child source rejects interval 0 and 59 fail-closed with 400
        for bad_iv in (0, 59):
            st_bad, _, _ = self.client.request(
                "PUT",
                f"/api/exclusions/{excl['id']}",
                json_body={"refresh_interval_seconds": bad_iv},
            )
            self.assertEqual(st_bad, 400, f"Expected 400 for interval {bad_iv} with active child source")

        # Omitting interval when previously unset defaults to 3600
        omitted_default = self.client.json(
            "PUT",
            f"/api/exclusions/{excl['id']}",
            {"description": "default-cadence"},
        )
        self.assertEqual(omitted_default["refresh_interval_seconds"], 3600)

        # Setting >= 60 succeeds, and subsequent omit preserves it
        set_300 = self.client.json(
            "PUT",
            f"/api/exclusions/{excl['id']}",
            {"refresh_interval_seconds": 300},
        )
        self.assertEqual(set_300["refresh_interval_seconds"], 300)
        preserved = self.client.json(
            "PUT",
            f"/api/exclusions/{excl['id']}",
            {"description": "preserved-cadence"},
        )
        self.assertEqual(preserved["refresh_interval_seconds"], 300)

        # Deactivating child source allows 0 to clear interval
        self.client.json(
            "PUT",
            f"/api/exclusion-sources/{xsrc['id']}",
            {"is_active": False},
        )
        cleared_after_deact = self.client.json(
            "PUT",
            f"/api/exclusions/{excl['id']}",
            {"refresh_interval_seconds": 0},
        )
        self.assertIsNone(cleared_after_deact.get("refresh_interval_seconds"))

        # Legacy source_url rejects 0 and accepts >= 60
        st_legacy_zero, _, _ = self.client.request(
            "PUT",
            f"/api/exclusions/{excl['id']}",
            json_body={
                "source_url": self.upstream.url("/cadence-allow.txt"),
                "refresh_interval_seconds": 0,
            },
        )
        self.assertEqual(st_legacy_zero, 400)
        legacy_ok = self.client.json(
            "PUT",
            f"/api/exclusions/{excl['id']}",
            {
                "source_url": self.upstream.url("/cadence-allow.txt"),
                "refresh_interval_seconds": 90,
            },
        )
        self.assertEqual(legacy_ok["refresh_interval_seconds"], 90)

    @req("REQ-013", "REQ-014")
    def test_013_014_ut1_multicategory_and_category_filter(self) -> None:
        """REQ-013/014: Multi-category UT1 TAR archive ingestion, SquidGuard members, and ?category= filtering."""
        suffix = uuid.uuid4().hex[:6]
        grp = self.client.json("POST", "/api/groups", {"name": f"ut1-cat-grp-{suffix}"})

        tar_gz = _make_tar_bytes(
            [
                ("cat-game/domains", b"alpha.example.test\ngame2.example.test\n", tarfile.REGTYPE.decode(), None),
                ("cat-ads/domains", b"beta.example.org\n", tarfile.REGTYPE.decode(), None),
                ("cat-game/usage", b"ignored-usage.example.test\n", tarfile.REGTYPE.decode(), None),
                ("README.md", b"ignored-readme.example.org\n", tarfile.REGTYPE.decode(), None),
            ],
            compression="gz",
        )
        route = f"/ut1-multi-{suffix}.tar.gz"
        self.upstream.set_route(route, body=tar_gz)

        ut1_src = self.client.json(
            "POST",
            f"/api/groups/{grp['id']}/sources",
            {
                "name": "UT1",
                "source_kind": "REMOTE_URL",
                "source_url": self.upstream.url(route),
            },
        )
        sync_res = self.client.json("POST", f"/api/sources/{ut1_src['id']}/refresh")
        self.assertEqual(sync_res["status"], "SUCCESS", f"UT1 sync failed: {sync_res}")

        self.client.json(
            "POST",
            f"/api/groups/{grp['id']}/sources",
            {
                "name": "singlefeed",
                "source_kind": "MANUAL",
                "manual_content": "single.example.net\n",
            },
        )

        ep = self.client.json(
            "POST",
            "/api/endpoints",
            {
                "name": f"ut1-cat-ep-{suffix}",
                "default_format": "squid",
                "group_ids": [grp["id"]],
                "include_header_comments": False,
            },
        )
        token_path = ep["feed_path"].rsplit("/", 1)[0]

        # Unfiltered SquidGuard archive
        st, hdrs, sg_all_body = _raw_http(f"{self.daemon.base_url}{token_path}/squidguard/list.tar.gz")
        self.assertEqual(st, 200, f"Unfiltered squidguard failed: {sg_all_body!r}")
        self.assertEqual(hdrs["content-type"], "application/gzip")
        sg_all_etag = hdrs["etag"]
        with tarfile.open(fileobj=io.BytesIO(sg_all_body), mode="r:gz") as tf:
            names = sorted(m.name for m in tf.getmembers())
            self.assertEqual(names, ["singlefeed/domains", "ut1.cat-ads/domains", "ut1.cat-game/domains"])
            for name in names:
                for forbidden in ("usage", "readme", "license", "categories", ".pdf", ".doc"):
                    self.assertNotIn(forbidden, name.lower())
            game_member = tf.extractfile("ut1.cat-game/domains")
            ads_member = tf.extractfile("ut1.cat-ads/domains")
            single_member = tf.extractfile("singlefeed/domains")
            assert game_member is not None and ads_member is not None and single_member is not None
            self.assertEqual(
                sorted(game_member.read().decode("utf-8").splitlines()),
                ["alpha.example.test", "game2.example.test"],
            )
            self.assertEqual(ads_member.read().decode("utf-8").splitlines(), ["beta.example.org"])
            self.assertEqual(single_member.read().decode("utf-8").splitlines(), ["single.example.net"])

        # Case-insensitive ?category=UT1.cat-game on squid/list.acl + ETag delta
        st, hdrs_all, body_all = _raw_http(f"{self.daemon.base_url}{token_path}/squid/list.acl")
        self.assertEqual(st, 200)
        squid_all_etag = hdrs_all["etag"]
        all_lines = set(body_all.decode("utf-8").splitlines())
        self.assertEqual(
            all_lines,
            {"alpha.example.test", "game2.example.test", "beta.example.org", "single.example.net"},
        )

        st, hdrs_cat, body_cat = _raw_http(
            f"{self.daemon.base_url}{token_path}/squid/list.acl?category=UT1.cat-game"
        )
        self.assertEqual(st, 200, f"Filtered squid failed: {body_cat!r}")
        self.assertNotEqual(hdrs_cat["etag"], squid_all_etag)
        self.assertEqual(
            set(body_cat.decode("utf-8").splitlines()),
            {"alpha.example.test", "game2.example.test"},
        )

        # Case-insensitive ?category=UT1.cat-game on squiddot/list.acl
        st, _, body_dot = _raw_http(
            f"{self.daemon.base_url}{token_path}/squiddot/list.acl?category=UT1.cat-game"
        )
        self.assertEqual(st, 200, f"Filtered squiddot failed: {body_dot!r}")
        dot_lines = set(body_dot.decode("utf-8").splitlines())
        self.assertEqual(dot_lines, {".alpha.example.test", ".game2.example.test"})

        # Case-insensitive ?category=UT1.cat-game on squidguard/list.tar.gz + ETag delta
        st, hdrs_sg_cat, sg_cat_body = _raw_http(
            f"{self.daemon.base_url}{token_path}/squidguard/list.tar.gz?category=UT1.cat-game"
        )
        self.assertEqual(st, 200, f"Filtered squidguard failed: {sg_cat_body!r}")
        self.assertNotEqual(hdrs_sg_cat["etag"], sg_all_etag)
        with tarfile.open(fileobj=io.BytesIO(sg_cat_body), mode="r:gz") as tf:
            self.assertEqual([m.name for m in tf.getmembers()], ["ut1.cat-game/domains"])

        # Comma-separated ?category=ut1.cat-game,ut1.cat-ads
        st, _, body_multi = _raw_http(
            f"{self.daemon.base_url}{token_path}/squid/list.acl?category=ut1.cat-game,ut1.cat-ads"
        )
        self.assertEqual(st, 200, f"Comma-separated squid failed: {body_multi!r}")
        self.assertEqual(
            set(body_multi.decode("utf-8").splitlines()),
            {"alpha.example.test", "game2.example.test", "beta.example.org"},
        )

        st, _, sg_multi_body = _raw_http(
            f"{self.daemon.base_url}{token_path}/squidguard/list.tar.gz?category=ut1.cat-game,ut1.cat-ads"
        )
        self.assertEqual(st, 200, f"Comma-separated squidguard failed: {sg_multi_body!r}")
        with tarfile.open(fileobj=io.BytesIO(sg_multi_body), mode="r:gz") as tf:
            self.assertEqual(sorted(m.name for m in tf.getmembers()), ["ut1.cat-ads/domains", "ut1.cat-game/domains"])

        # Error cases
        for url_suffix in (
            "/onlydomains/list.txt?category=ut1.cat-game",
            "/onlydomains/exceptions.txt?category=ut1.cat-game",
            "/squid/list.acl?category=",
            "/squidguard/list.tar.gz?category=",
        ):
            st, _, _ = _raw_http(f"{self.daemon.base_url}{token_path}{url_suffix}")
            self.assertEqual(st, 400, f"Expected 400 for {url_suffix}, got {st}")

        for url_suffix in (
            "/squid/list.acl?category=ut1.nonexistent",
            "/squiddot/list.acl?category=ut1.nonexistent",
            "/squidguard/list.tar.gz?category=ut1.nonexistent",
        ):
            st, _, _ = _raw_http(f"{self.daemon.base_url}{token_path}{url_suffix}")
            self.assertEqual(st, 404, f"Expected 404 for {url_suffix}, got {st}")
