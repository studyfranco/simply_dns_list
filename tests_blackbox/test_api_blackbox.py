"""Black-box API, Security, Ingestion, Resilience, Format, Whitelist & Cache tests.

Covers REQ-001 through REQ-022 using Python 3 stdlib only against a live
compiled simply_dns_list daemon and synthetic local HTTP upstream server.
Strictly uses RFC 2606 placeholder domains only.
"""

from __future__ import annotations

import bz2
import gzip
import io
import json
import os
import stat
import tarfile
import tempfile
import time
import unittest
import urllib.error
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
