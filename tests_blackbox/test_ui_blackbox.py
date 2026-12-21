"""Black-box Headless Chromium CDP WebUI tests (REQ-023 & REQ-024).

Uses Python 3 stdlib + cdp_helper.py against the live simply_dns_list WebUI.
Strictly uses RFC 2606 placeholder domains only.
"""

from __future__ import annotations

from contextlib import contextmanager
import json
from pathlib import Path
import unittest
import uuid
from typing import Any, Callable, Iterator

import cdp_helper
import run_blackbox


def req(*reqs: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator attaching REQ-XXX tags for test reporting."""

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        fn.TAGS = reqs  # type: ignore[attr-defined]
        return fn

    return decorator


class UiBlackboxTests(unittest.TestCase):
    """Black-box WebUI verification via Headless Chromium CDP."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.daemon: run_blackbox.DaemonInstance = run_blackbox.CTX["daemon"]
        cls.upstream: run_blackbox.SyntheticUpstreamServer = run_blackbox.CTX["upstream"]
        cls.bin_path: Path = run_blackbox.CTX["bin_path"]
        cls.client = cls.daemon.client()

    @contextmanager
    def _isolated_daemon(self) -> Iterator[tuple[run_blackbox.DaemonInstance, run_blackbox.CanonicalClient]]:
        daemon = run_blackbox.DaemonInstance(self.bin_path, allow_private_targets=True)
        daemon.start(wait_ready=True)
        try:
            yield daemon, daemon.client()
        finally:
            daemon.stop(cleanup=True)

    @req("REQ-023", "REQ-024")
    def test_023_024_webui_e2e_exclusions_endpoints_and_viewports(self) -> None:
        """REQ-023, REQ-024: Login, tabs, exclusion_source modal+refresh, Cas B/C endpoint preview, 0 errors."""
        # Seed a banlist group + manual source so endpoint preview has blocked + excluded domains
        grp = self.client.json("POST", "/api/groups", {"name": f"ui-grp-{uuid.uuid4().hex[:6]}"})
        self.client.json(
            "POST",
            f"/api/groups/{grp['id']}/sources",
            {
                "name": "ui-ban-src",
                "source_kind": "MANUAL",
                "manual_content": "*.example.com\nui-ads.example.com\n",
            },
        )
        self.upstream.set_route(
            "/ui-excl-feed.txt",
            body="ui-safe.example.com\nui-other.example.org\n",
        )

        excl_name = f"ui-excl-{uuid.uuid4().hex[:6]}"
        xsrc_name = f"ui-xsrc-{uuid.uuid4().hex[:6]}"
        ep_name = f"ui-ep-{uuid.uuid4().hex[:6]}"

        with cdp_helper.HeadlessChromium() as page:
            page.set_viewport(2200, 1100)
            page.goto(self.daemon.base_url + "/")

            # 1. Login via #login-form
            page.wait_for("!!document.querySelector('#login-form')", desc="#login-form")
            page.evaluate(
                f"""(() => {{
                    document.querySelector('#login-api-key').value = {json.dumps(self.daemon.master_api_key)};
                    document.querySelector('#login-signing-secret').value = {json.dumps(self.daemon.master_signing_secret)};
                    document.querySelector('#login-form').dispatchEvent(new Event('submit', {{ cancelable: true, bubbles: true }}));
                }})()"""
            )
            page.wait_for(
                "document.querySelector('#dashboard-container') && !document.querySelector('#dashboard-container').classList.contains('hidden')",
                desc="dashboard visible after login",
            )
            tier = page.evaluate("document.querySelector('#identity-pill-tier').textContent.trim()")
            self.assertEqual(tier, "Master")

            # Verify desktop horizontal overflow invariant
            overflow_desktop = page.evaluate(
                "document.documentElement.scrollWidth <= window.innerWidth"
            )
            self.assertTrue(overflow_desktop, "Desktop viewport has horizontal overflow")

            # 2. Navigate all tabs
            for tab_btn, tab_panel in (
                ("#exclusions-tab-btn", "#tab-exclusions"),
                ("#endpoints-tab-btn", "#tab-endpoints"),
                ("#sync-logs-tab-btn", "#tab-sync-logs"),
                ("#keys-tab-btn", "#tab-keys"),
                ("#audit-tab-btn", "#tab-audit-logs"),
                ("#groups-tab-btn", "#tab-groups"),
            ):
                page.evaluate(f"document.querySelector({json.dumps(tab_btn)}).click()")
                page.wait_for(
                    f"(() => {{ const el = document.querySelector({json.dumps(tab_panel)}); return !!el && el.classList.contains('active') && getComputedStyle(el).display !== 'none'; }})()",
                    desc=f"tab {tab_panel} active",
                )

            # 3. Exclusions tab: create exclusion group, add & refresh remote exclusion_source via #exclusion-source-modal
            page.evaluate("document.querySelector('#exclusions-tab-btn').click()")
            page.wait_for("!!document.querySelector('#btn-open-create-exclusion')")
            page.evaluate("document.querySelector('#btn-open-create-exclusion').click()")
            page.wait_for(
                "!document.querySelector('#exclusion-modal').classList.contains('hidden')",
                desc="#exclusion-modal open",
            )
            page.evaluate(
                f"""(() => {{
                    document.querySelector('#xm-name').value = {json.dumps(excl_name)};
                    document.querySelector('#exclusion-form').dispatchEvent(new Event('submit', {{ cancelable: true, bubbles: true }}));
                }})()"""
            )
            page.wait_for(
                f"document.querySelector('#exclusions-body').textContent.includes({json.dumps(excl_name)})",
                desc="created exclusion group visible",
            )

            # Select the newly created exclusion group
            page.evaluate(
                f"""(() => {{
                    const rows = Array.from(document.querySelectorAll('#exclusions-body tr'));
                    const row = rows.find(r => r.textContent.includes({json.dumps(excl_name)}));
                    row.querySelector('[data-select-exclusion]').click();
                }})()"""
            )
            page.wait_for(
                "!document.querySelector('#selected-exclusion-sources-card').classList.contains('hidden')",
                desc="#selected-exclusion-sources-card visible",
            )

            # Open #exclusion-source-modal and add remote exclusion source
            page.evaluate("document.querySelector('#btn-open-add-exclusion-source').click()")
            page.wait_for(
                "!document.querySelector('#exclusion-source-modal').classList.contains('hidden')",
                desc="#exclusion-source-modal open",
            )
            xsrc_url = self.upstream.url("/ui-excl-feed.txt")
            page.evaluate(
                f"""(() => {{
                    document.querySelector('#xsm-name').value = {json.dumps(xsrc_name)};
                    document.querySelector('#xsm-url').value = {json.dumps(xsrc_url)};
                    document.querySelector('#exclusion-source-form').dispatchEvent(new Event('submit', {{ cancelable: true, bubbles: true }}));
                }})()"""
            )
            page.wait_for(
                f"document.querySelector('#exclusion-sources-body').textContent.includes({json.dumps(xsrc_name)})",
                desc="created exclusion source visible",
            )

            # Manually refresh the exclusion source and verify cached count "2" and "SUCCESS"
            page.evaluate(
                f"""(() => {{
                    const rows = Array.from(document.querySelectorAll('#exclusion-sources-body tr'));
                    const row = rows.find(r => r.textContent.includes({json.dumps(xsrc_name)}));
                    row.querySelector('[data-refresh-excl-source]').click();
                }})()"""
            )
            page.wait_for(
                f"""(() => {{
                    const rows = Array.from(document.querySelectorAll('#exclusion-sources-body tr'));
                    const row = rows.find(r => r.textContent.includes({json.dumps(xsrc_name)}));
                    const cells = row ? row.querySelectorAll('td') : [];
                    return cells.length >= 5 && cells[3].textContent.includes('SUCCESS') && cells[4].textContent.trim() === '2';
                }})()""",
                timeout=10.0,
                desc="exclusion source refreshed with SUCCESS and exact cached_count cell == 2",
            )

            # Bulk add manual exclusion entry and verify it renders in #exclusion-entries-body
            page.evaluate("document.querySelector('#btn-open-bulk-domains').click()")
            page.wait_for(
                "!document.querySelector('#bulk-domains-modal').classList.contains('hidden')",
                desc="#bulk-domains-modal open",
            )
            page.evaluate(
                """(() => {
                    document.querySelector('#bdm-domains').value = 'manual-ok.example.com';
                    document.querySelector('#bdm-match-subdomains').checked = false;
                    document.querySelector('#bdm-comment').value = 'operator allow';
                    document.querySelector('#bulk-domains-form').dispatchEvent(new Event('submit', { cancelable: true, bubbles: true }));
                })()"""
            )
            page.wait_for(
                "document.querySelector('#exclusion-entries-body').textContent.includes('manual-ok.example.com')",
                desc="manual exclusion entry visible in table",
            )

            # Dry-run Test URL + skip breakdown on Groups tab
            page.evaluate("document.querySelector('#groups-tab-btn').click()")
            page.wait_for(
                f"""(() => {{
                    const rows = Array.from(document.querySelectorAll('#groups-body tr'));
                    const row = rows.find(r => r.textContent.includes({json.dumps(grp['name'])}));
                    if (!row) return false;
                    row.querySelector('[data-select-group]').click();
                    return true;
                }})()""",
                desc="select seeded banlist group",
            )
            page.wait_for(
                "!document.querySelector('#selected-group-card').classList.contains('hidden')",
                desc="#selected-group-card visible",
            )
            self.upstream.set_route(
                "/ui-dryrun.txt",
                body="dry-bad.example.com\n127.0.0.1\nnot a domain\n",
            )
            dry_url = self.upstream.url("/ui-dryrun.txt")
            page.evaluate("document.querySelector('#btn-open-add-source').click()")
            page.wait_for(
                "!document.querySelector('#source-modal').classList.contains('hidden')",
                desc="#source-modal open",
            )
            page.evaluate(
                f"""(() => {{
                    const kind = document.querySelector('#sm-kind');
                    kind.value = 'REMOTE_URL';
                    kind.dispatchEvent(new Event('change', {{ bubbles: true }}));
                    document.querySelector('#sm-url').value = {json.dumps(dry_url)};
                    document.querySelector('#btn-source-test-fetch').click();
                }})()"""
            )
            page.wait_for(
                """(() => {
                    const panel = document.querySelector('#sm-test-panel');
                    const bd = document.querySelector('#sm-test-breakdown');
                    const ip = document.querySelector('#sm-skip-ip');
                    return panel && !panel.classList.contains('hidden') && bd && ip && parseInt(ip.textContent.trim(), 10) >= 1;
                })()""",
                timeout=10.0,
                desc="dry-run #sm-test-panel and #sm-skip-ip breakdown populated",
            )
            page.evaluate("document.querySelector('#source-modal-close').click()")

            # 4. Endpoints tab: create endpoint linked to group + exclusion, verify Cas B & Cas C links and preview
            page.evaluate("document.querySelector('#endpoints-tab-btn').click()")
            page.wait_for("!!document.querySelector('#btn-open-create-endpoint')")
            page.evaluate("document.querySelector('#btn-open-create-endpoint').click()")
            page.wait_for(
                "!document.querySelector('#endpoint-modal').classList.contains('hidden')",
                desc="#endpoint-modal open",
            )
            page.evaluate(
                f"""(() => {{
                    document.querySelector('#epm-name').value = {json.dumps(ep_name)};
                    document.querySelector('#epm-default-format').value = 'onlydomains';
                    const grpCb = document.querySelector('#epm-groups-list input[value="{grp["id"]}"]');
                    if (!grpCb) throw new Error('missing endpoint group checkbox');
                    grpCb.checked = true;
                    const exclCbs = Array.from(document.querySelectorAll('#epm-exclusions-list [data-epm-excl="1"]'));
                    let matchedExcl = false;
                    for (const cb of exclCbs) {{
                        if (cb.closest('label') && cb.closest('label').textContent.includes({json.dumps(excl_name)})) {{
                            cb.checked = true;
                            matchedExcl = true;
                        }}
                    }}
                    if (!matchedExcl) throw new Error('missing endpoint exclusion checkbox');
                    document.querySelector('#endpoint-form').dispatchEvent(new Event('submit', {{ cancelable: true, bubbles: true }}));
                }})()"""
            )
            page.wait_for(
                f"document.querySelector('#endpoints-body').textContent.includes({json.dumps(ep_name)})",
                desc="created endpoint visible",
            )

            # Verify Cas B exceptions.txt and Cas C ?mode=standalone links in table row
            companion_urls = page.evaluate(
                f"""(() => {{
                    const rows = Array.from(document.querySelectorAll('#endpoints-body tr'));
                    const row = rows.find(r => r.textContent.includes({json.dumps(ep_name)}));
                    const box = row.querySelector('[data-ep-companion-box]');
                    const exc = row.querySelector('[data-ep-exceptions-url]');
                    const sa = row.querySelector('[data-ep-standalone-url]');
                    return {{
                        visible: box && !box.classList.contains('hidden'),
                        exc: exc ? (exc.value || exc.textContent || '') : '',
                        sa: sa ? (sa.value || sa.textContent || '') : ''
                    }};
                }})()"""
            )
            self.assertTrue(companion_urls["visible"], "Cas B/C companion box should be visible")
            self.assertIn("exceptions.txt", companion_urls["exc"])
            self.assertIn("?mode=standalone", companion_urls["sa"])

            # Open preview modal and verify Cas B/C links + preview output
            page.evaluate(
                f"""(() => {{
                    const rows = Array.from(document.querySelectorAll('#endpoints-body tr'));
                    const row = rows.find(r => r.textContent.includes({json.dumps(ep_name)}));
                    row.querySelector('[data-preview-ep]').click();
                }})()"""
            )
            page.wait_for(
                "!document.querySelector('#preview-endpoint-modal').classList.contains('hidden')",
                desc="#preview-endpoint-modal open",
            )
            page.wait_for(
                "document.querySelector('#pm-output-pre').textContent.includes('ui-ads.example.com')",
                desc="preview output populated",
            )
            pm_exc = page.evaluate(
                "document.querySelector('#pm-exceptions-url').value || document.querySelector('#pm-exceptions-url').textContent || ''"
            )
            pm_sa = page.evaluate(
                "document.querySelector('#pm-standalone-url').value || document.querySelector('#pm-standalone-url').textContent || ''"
            )
            self.assertIn("exceptions.txt", pm_exc)
            self.assertIn("?mode=standalone", pm_sa)
            page.evaluate("document.querySelector('#pm-done-btn').click()")

            # Verify SquidGuard ListSource note when format selector switches to squidguard
            page.evaluate(
                f"""(() => {{
                    const rows = Array.from(document.querySelectorAll('#endpoints-body tr'));
                    const row = rows.find(r => r.textContent.includes({json.dumps(ep_name)}));
                    const sel = row.querySelector('[data-ep-format-select]');
                    sel.value = 'squidguard';
                    sel.dispatchEvent(new Event('change', {{ bubbles: true }}));
                }})()"""
            )
            sg_note = page.evaluate(
                f"""(() => {{
                    const rows = Array.from(document.querySelectorAll('#endpoints-body tr'));
                    const row = rows.find(r => r.textContent.includes({json.dumps(ep_name)}));
                    const note = row.querySelector('[data-ep-squidguard-note]');
                    return note && !note.classList.contains('hidden') ? note.textContent : '';
                }})()"""
            )
            self.assertIn("ListSource", sg_note)

            # Sync Logs & Audit Logs filter controls
            page.evaluate("document.querySelector('#sync-logs-tab-btn').click()")
            page.wait_for("!!document.querySelector('#sync-refresh-btn')")
            page.evaluate("document.querySelector('#sync-refresh-btn').click()")
            page.wait_for(
                "document.querySelector('#sync-logs-body').children.length >= 1",
                timeout=10.0,
                desc="sync logs table populated",
            )
            page.evaluate("document.querySelector('#audit-tab-btn').click()")
            page.wait_for("!!document.querySelector('#audit-search-btn')")
            page.evaluate("document.querySelector('#audit-search-btn').click()")
            page.wait_for(
                "document.querySelector('#audit-logs-body').children.length >= 1",
                timeout=10.0,
                desc="audit logs table populated",
            )

            # Create a Daughter API key via #create-key-modal, copy revealed credentials, and sign in with #login-api-base
            page.evaluate("document.querySelector('#keys-tab-btn').click()")
            page.wait_for("!!document.querySelector('#btn-open-create-key')")
            page.evaluate("document.querySelector('#btn-open-create-key').click()")
            page.wait_for(
                "!document.querySelector('#create-key-modal').classList.contains('hidden')",
                desc="#create-key-modal open",
            )
            daughter_name = f"ui-daughter-{uuid.uuid4().hex[:6]}"
            page.evaluate(
                f"""(() => {{
                    document.querySelector('#kf-name').value = {json.dumps(daughter_name)};
                    const grantCb = document.querySelector('#kf-initial-perms-list [data-init-export="{grp["id"]}"]');
                    if (!grantCb) throw new Error('missing daughter initial export grant checkbox');
                    grantCb.checked = true;
                    document.querySelector('#key-form').dispatchEvent(new Event('submit', {{ cancelable: true, bubbles: true }}));
                }})()"""
            )
            page.wait_for(
                "!document.querySelector('#secret-reveal-modal').classList.contains('hidden')",
                timeout=10.0,
                desc="#secret-reveal-modal visible",
            )
            minted = page.evaluate(
                """(() => ({
                    apiKey: document.querySelector('#minted-api-key').textContent.trim(),
                    secret: document.querySelector('#minted-signing-secret').textContent.trim()
                }))()"""
            )
            self.assertTrue(len(minted["apiKey"]) >= 12)
            self.assertTrue(len(minted["secret"]) >= 16)
            page.evaluate("document.querySelector('#minted-key-dismiss').click()")

            # Switch to mobile viewport while authenticated as Master before Daughter re-login
            page.set_viewport(390, 844)
            page.drain_events(0.2)
            overflow_mobile = page.evaluate(
                "document.documentElement.scrollWidth <= window.innerWidth"
            )
            self.assertTrue(overflow_mobile, "Mobile viewport (390x844) has horizontal overflow")

            # Logout and re-login as Daughter using explicit #login-api-base = '/api', verify Master-only tabs hidden
            page.evaluate("document.querySelector('#logout-btn').click()")
            page.wait_for(
                "!document.querySelector('#login-screen').classList.contains('hidden')",
                desc="#login-screen visible after logout",
            )
            page.evaluate(
                f"""(() => {{
                    document.querySelector('#login-api-key').value = {json.dumps(minted["apiKey"])};
                    document.querySelector('#login-signing-secret').value = {json.dumps(minted["secret"])};
                    document.querySelector('#login-api-base').value = '/api';
                    document.querySelector('#login-form').dispatchEvent(new Event('submit', {{ cancelable: true, bubbles: true }}));
                }})()"""
            )
            page.wait_for(
                "!document.querySelector('#dashboard-container').classList.contains('hidden')",
                timeout=10.0,
                desc="dashboard visible after Daughter login",
            )
            daughter_ui = page.evaluate(
                """(() => ({
                    tier: document.querySelector('#identity-pill-tier').textContent.trim(),
                    keysHidden: document.querySelector('#keys-tab-btn').classList.contains('hidden'),
                    auditHidden: document.querySelector('#audit-tab-btn').classList.contains('hidden')
                }))()"""
            )
            self.assertEqual(daughter_ui["tier"], "Daughter")
            self.assertTrue(daughter_ui["keysHidden"], "Master-only #keys-tab-btn should be hidden for Daughter")
            self.assertTrue(daughter_ui["auditHidden"], "Master-only #audit-tab-btn should be hidden for Daughter")

            page.drain_events(0.2)
            self.assertEqual(
                page.page_errors,
                [],
                f"Uncaught page errors occurred: {page.page_errors}",
            )
            self.assertEqual(
                page.console_errors,
                [],
                f"Console/CSP errors occurred: {page.console_errors}",
            )

    @req("REQ-016", "REQ-023")
    def test_016_023a_multi_source_exclusion_edit_preserves_interval(self) -> None:
        """REQ-016, REQ-023: Multi-source exclusion edit without legacy source_url preserves/defaults interval >= 60."""
        self.upstream.set_route("/ui-ms-excl.txt", body="ms-allow.example.com\n")
        with self._isolated_daemon() as (daemon, client):
            # Case A: active child exclusion_source, no legacy source_url, unset refresh_interval_seconds
            excl_active_unset = client.json(
                "POST",
                "/api/exclusions",
                {"name": f"ms-act-unset-{uuid.uuid4().hex[:6]}"},
            )
            client.json(
                "POST",
                f"/api/exclusions/{excl_active_unset['id']}/sources",
                {
                    "name": "ms-src-active",
                    "source_url": self.upstream.url("/ui-ms-excl.txt"),
                    "is_active": True,
                },
            )

            # Case B: inactive child exclusion_source, no legacy source_url, explicit 900s interval
            excl_inactive_900 = client.json(
                "POST",
                "/api/exclusions",
                {
                    "name": f"ms-inact-900-{uuid.uuid4().hex[:6]}",
                    "refresh_interval_seconds": 900,
                },
            )
            client.json(
                "POST",
                f"/api/exclusions/{excl_inactive_900['id']}/sources",
                {
                    "name": "ms-src-inactive-900",
                    "source_url": self.upstream.url("/ui-ms-excl.txt"),
                    "is_active": False,
                },
            )

            # Case C: inactive child exclusion_source, no legacy source_url, unset refresh_interval_seconds
            excl_inactive_unset = client.json(
                "POST",
                "/api/exclusions",
                {"name": f"ms-inact-unset-{uuid.uuid4().hex[:6]}"},
            )
            client.json(
                "POST",
                f"/api/exclusions/{excl_inactive_unset['id']}/sources",
                {
                    "name": "ms-src-inactive-unset",
                    "source_url": self.upstream.url("/ui-ms-excl.txt"),
                    "is_active": False,
                },
            )

            with cdp_helper.HeadlessChromium() as page:
                page.set_viewport(2200, 1100)
                page.goto(daemon.base_url + "/")
                page.wait_for("!!document.querySelector('#login-form')", desc="#login-form")
                page.evaluate(
                    f"""(() => {{
                        document.querySelector('#login-api-key').value = {json.dumps(daemon.master_api_key)};
                        document.querySelector('#login-signing-secret').value = {json.dumps(daemon.master_signing_secret)};
                        document.querySelector('#login-form').dispatchEvent(new Event('submit', {{ cancelable: true, bubbles: true }}));
                    }})()"""
                )
                page.wait_for(
                    "!document.querySelector('#dashboard-container').classList.contains('hidden')",
                    desc="dashboard visible after login",
                )

                page.evaluate("document.querySelector('#exclusions-tab-btn').click()")
                page.wait_for(
                    "(() => { const el = document.querySelector('#tab-exclusions'); return !!el && el.classList.contains('active') && getComputedStyle(el).display !== 'none'; })()",
                    desc="#tab-exclusions active",
                )

                cases = [
                    (excl_active_unset, 3600, "edited-active-unset"),
                    (excl_inactive_900, 900, "edited-inactive-900"),
                    (excl_inactive_unset, 3600, "edited-inactive-unset"),
                ]
                for excl_obj, expected_iv, new_desc in cases:
                    page.wait_for(
                        f"document.querySelector('#exclusions-body').textContent.includes({json.dumps(excl_obj['name'])})",
                        desc=f"exclusion row {excl_obj['name']} visible",
                    )
                    page.evaluate(
                        f"""(() => {{
                            const rows = Array.from(document.querySelectorAll('#exclusions-body tr'));
                            const row = rows.find(r => r.textContent.includes({json.dumps(excl_obj['name'])}));
                            row.querySelector('[data-edit-exclusion]').click();
                        }})()"""
                    )
                    page.wait_for(
                        "!document.querySelector('#exclusion-modal').classList.contains('hidden')",
                        desc="#exclusion-modal open",
                    )
                    modal_state = page.evaluate(
                        """(() => ({
                            url: document.querySelector('#xm-url').value,
                            intervalRaw: document.querySelector('#xm-interval-seconds').value,
                            intervalParsed: parseInt(document.querySelector('#xm-interval-seconds').value, 10)
                        }))()"""
                    )
                    self.assertEqual(modal_state["url"], "")
                    self.assertGreaterEqual(
                        modal_state["intervalParsed"] if modal_state["intervalParsed"] else 0,
                        60,
                        f"Exclusion modal for {excl_obj['name']} should preserve/default interval >= 60, got {modal_state}",
                    )
                    if expected_iv == 900:
                        self.assertEqual(modal_state["intervalParsed"], 900)

                    page.evaluate(
                        f"""(() => {{
                            document.querySelector('#xm-description').value = {json.dumps(new_desc)};
                            document.querySelector('#exclusion-form').dispatchEvent(new Event('submit', {{ cancelable: true, bubbles: true }}));
                        }})()"""
                    )
                    outcome = page.wait_for(
                        """(() => {
                            const modal = document.querySelector('#exclusion-modal');
                            const errEl = document.querySelector('#xm-error');
                            if (modal && modal.classList.contains('hidden')) return { closed: true, error: '' };
                            const errTxt = errEl && !errEl.classList.contains('hidden') ? errEl.textContent.trim() : '';
                            if (errTxt) return { closed: false, error: errTxt };
                            return false;
                        })()""",
                        timeout=6.0,
                        desc=f"exclusion save outcome for {excl_obj['name']}",
                    )
                    self.assertTrue(
                        outcome["closed"],
                        f"Saving multi-source exclusion group {excl_obj['name']} without legacy source_url failed: {outcome['error']}",
                    )
                    saved = client.json("GET", f"/api/exclusions/{excl_obj['id']}")
                    self.assertEqual(saved["description"], new_desc)
                    self.assertEqual(saved["refresh_interval_seconds"], expected_iv)

                page.drain_events(0.2)
                self.assertEqual(page.page_errors, [], f"Uncaught page errors: {page.page_errors}")
                self.assertEqual(page.console_errors, [], f"Console/CSP errors: {page.console_errors}")

    @req("REQ-023")
    def test_023b_global_modal_dismissal_closes_exclusion_source_modal(self) -> None:
        """REQ-023: Global modal dismissal closes #exclusion-source-modal without issuing state-changing API requests."""
        self.upstream.set_route("/ui-dismiss-excl.txt", body="dismiss-allow.example.com\n")
        with self._isolated_daemon() as (daemon, client):
            excl = client.json(
                "POST",
                "/api/exclusions",
                {"name": f"dismiss-excl-{uuid.uuid4().hex[:6]}"},
            )
            client.json(
                "POST",
                f"/api/exclusions/{excl['id']}/sources",
                {
                    "name": "dismiss-xsrc-existing",
                    "source_url": self.upstream.url("/ui-dismiss-excl.txt"),
                    "is_active": True,
                },
            )

            with cdp_helper.HeadlessChromium() as page:
                page.set_viewport(2200, 1100)
                page.goto(daemon.base_url + "/")
                page.wait_for("!!document.querySelector('#login-form')", desc="#login-form")
                page.evaluate(
                    f"""(() => {{
                        document.querySelector('#login-api-key').value = {json.dumps(daemon.master_api_key)};
                        document.querySelector('#login-signing-secret').value = {json.dumps(daemon.master_signing_secret)};
                        document.querySelector('#login-form').dispatchEvent(new Event('submit', {{ cancelable: true, bubbles: true }}));
                    }})()"""
                )
                page.wait_for(
                    "!document.querySelector('#dashboard-container').classList.contains('hidden')",
                    desc="dashboard visible after login",
                )
                page.evaluate("document.querySelector('#exclusions-tab-btn').click()")
                page.wait_for(
                    "(() => { const el = document.querySelector('#tab-exclusions'); return !!el && el.classList.contains('active') && getComputedStyle(el).display !== 'none'; })()",
                    desc="#tab-exclusions active",
                )
                page.wait_for(
                    f"document.querySelector('#exclusions-body').textContent.includes({json.dumps(excl['name'])})",
                    desc="exclusion row visible",
                )
                page.evaluate(
                    f"""(() => {{
                        const rows = Array.from(document.querySelectorAll('#exclusions-body tr'));
                        const row = rows.find(r => r.textContent.includes({json.dumps(excl['name'])}));
                        row.querySelector('[data-select-exclusion]').click();
                    }})()"""
                )
                page.wait_for(
                    "!document.querySelector('#selected-exclusion-sources-card').classList.contains('hidden')",
                    desc="#selected-exclusion-sources-card visible",
                )
                sources_before = client.json("GET", f"/api/exclusions/{excl['id']}/sources")

                # Non-destructive fetch observer to verify zero state-changing requests on dismissal
                page.evaluate(
                    """(() => {
                        window.__bbMutationCalls = [];
                        const origFetch = window.fetch.bind(window);
                        window.fetch = (...args) => {
                            const opts = args[1] || {};
                            const method = String(opts.method || 'GET').toUpperCase();
                            if (method !== 'GET' && method !== 'HEAD') {
                                window.__bbMutationCalls.push({ method, url: String(args[0]) });
                            }
                            return origFetch(...args);
                        };
                    })()"""
                )

                # 1) Dismiss #exclusion-source-modal via Escape key
                dismiss_failures: list[str] = []
                page.evaluate("document.querySelector('#btn-open-add-exclusion-source').click()")
                page.wait_for(
                    "!document.querySelector('#exclusion-source-modal').classList.contains('hidden')",
                    desc="#exclusion-source-modal open before Escape",
                )
                page.evaluate(
                    """(() => {
                        document.querySelector('#xsm-name').value = 'unsaved-escape-src';
                        document.querySelector('#xsm-url').value = 'http://127.0.0.1/unsaved.txt';
                        window.__bbMutationCalls = [];
                    })()"""
                )
                page.press_key("Escape", "Escape", 27)
                page.drain_events(0.2)
                closed_via_esc = page.evaluate(
                    "document.querySelector('#exclusion-source-modal').classList.contains('hidden')"
                )
                if not closed_via_esc:
                    dismiss_failures.append("#exclusion-source-modal did not close on Escape dismissal")
                self.assertEqual(page.evaluate("window.__bbMutationCalls"), [])

                # 2) Close via cancel button if still open, then re-open and dismiss via backdrop click
                if not closed_via_esc:
                    page.evaluate("document.querySelector('#xsm-cancel-btn').click()")
                    page.wait_for(
                        "document.querySelector('#exclusion-source-modal').classList.contains('hidden')",
                        desc="#exclusion-source-modal closed via cancel",
                    )
                page.evaluate("document.querySelector('#btn-open-add-exclusion-source').click()")
                page.wait_for(
                    "!document.querySelector('#exclusion-source-modal').classList.contains('hidden')",
                    desc="#exclusion-source-modal open before backdrop click",
                )
                page.evaluate("window.__bbMutationCalls = []")
                page.wait_for(
                    "document.elementFromPoint(5, 5) === document.querySelector('#exclusion-source-modal')",
                    timeout=3.0,
                    desc="#exclusion-source-modal backdrop hit-testable at (5, 5)",
                )
                page.click_at(5, 5)
                page.drain_events(0.2)
                closed_via_backdrop = page.evaluate(
                    "document.querySelector('#exclusion-source-modal').classList.contains('hidden')"
                )
                if not closed_via_backdrop:
                    dismiss_failures.append(
                        "#exclusion-source-modal did not close on backdrop click dismissal"
                    )
                self.assertEqual(page.evaluate("window.__bbMutationCalls"), [])

                self.assertEqual(dismiss_failures, [], "; ".join(dismiss_failures))

                sources_after = client.json("GET", f"/api/exclusions/{excl['id']}/sources")
                self.assertEqual(len(sources_after), len(sources_before))

                page.drain_events(0.2)
                self.assertEqual(page.page_errors, [], f"Uncaught page errors: {page.page_errors}")
                self.assertEqual(page.console_errors, [], f"Console/CSP errors: {page.console_errors}")

    @req("REQ-023", "REQ-024")
    def test_023_024_ui_accessibility_labels_viewports_and_contrast(self) -> None:
        """REQ-023, REQ-024: Accessible names on all filter/modal controls, 3 viewports overflow, Breeze Dark contrast, 0 errors."""
        self.upstream.set_route("/a11y-dryrun.txt", body="dry-a11y.example.com\n127.0.0.1\n")
        with self._isolated_daemon() as (daemon, client):
            grp = client.json("POST", "/api/groups", {"name": f"a11y-grp-{uuid.uuid4().hex[:6]}"})
            client.json(
                "POST",
                f"/api/groups/{grp['id']}/sources",
                {
                    "name": "a11y-ban",
                    "source_kind": "MANUAL",
                    "manual_content": "a11y-bad.example.com\n",
                },
            )
            excl = client.json("POST", "/api/exclusions", {"name": f"a11y-excl-{uuid.uuid4().hex[:6]}"})
            client.json(
                "POST",
                f"/api/exclusions/{excl['id']}/entries",
                {"domains": ["a11y-allow.example.com"], "is_wildcard": True},
            )
            client.json(
                "POST",
                "/api/endpoints",
                {
                    "name": f"a11y-ep-{uuid.uuid4().hex[:6]}",
                    "group_ids": [grp["id"]],
                    "exclusion_group_ids": [excl["id"]],
                },
            )

            label_failures: list[str] = []

            def _check_labels(page: cdp_helper.CDPPage, context_name: str, required_selectors: list[str]) -> None:
                res = page.evaluate(
                    f"""(() => {{
                        const selectors = {json.dumps(required_selectors)};
                        function accessibleName(el) {{
                            const aria = (el.getAttribute('aria-label') || '').trim();
                            if (aria) return aria;
                            const lby = (el.getAttribute('aria-labelledby') || '').trim();
                            if (lby) {{
                                const txt = lby.split(/\\s+/).map(id => {{
                                    const ref = document.getElementById(id);
                                    return ref ? ref.textContent.trim() : '';
                                }}).filter(Boolean).join(' ');
                                if (txt) return txt;
                            }}
                            const elId = el.getAttribute('id');
                            if (elId) {{
                                const lbl = document.querySelector('label[for="' + CSS.escape(elId) + '"]');
                                if (lbl && lbl.textContent.trim()) return lbl.textContent.trim();
                            }}
                            const wrap = el.closest('label');
                            if (wrap && wrap.textContent.trim()) return wrap.textContent.trim();
                            const title = (el.getAttribute('title') || '').trim();
                            if (title) return title;
                            return '';
                        }}
                        function isVisible(el) {{
                            if (el.type === 'hidden') return false;
                            if (el.closest('.hidden')) return false;
                            return el.offsetParent !== null && getComputedStyle(el).visibility !== 'hidden';
                        }}
                        const missing = [];
                        const unlabeledRequired = [];
                        for (const sel of selectors) {{
                            const el = document.querySelector(sel);
                            if (!el) {{
                                missing.push(sel);
                            }} else if (!accessibleName(el)) {{
                                unlabeledRequired.push(sel);
                            }}
                        }}
                        const unlabeledVisible = [...document.querySelectorAll('input, select, textarea')]
                            .filter(isVisible)
                            .filter(e => !accessibleName(e))
                            .map(ctrl => {{
                                const ctrlId = ctrl.getAttribute('id');
                                return ctrlId ? '#' + ctrlId : ctrl.tagName.toLowerCase();
                            }});
                        return {{ missing, unlabeledRequired, unlabeledVisible }};
                    }})()"""
                )
                if res["missing"]:
                    label_failures.append(f"[{context_name}] Missing selectors: {res['missing']}")
                if res["unlabeledRequired"]:
                    label_failures.append(
                        f"[{context_name}] Contracted controls missing accessible name: {res['unlabeledRequired']}"
                    )
                if res["unlabeledVisible"]:
                    label_failures.append(
                        f"[{context_name}] Visible controls missing accessible name: {res['unlabeledVisible']}"
                    )

            with cdp_helper.HeadlessChromium() as page:
                page.set_viewport(2200, 1100)
                page.goto(daemon.base_url + "/")
                page.wait_for("!!document.querySelector('#login-form')", desc="#login-form")
                _check_labels(page, "login-screen", ["#login-api-key", "#login-signing-secret", "#login-api-base"])

                page.evaluate(
                    f"""(() => {{
                        document.querySelector('#login-api-key').value = {json.dumps(daemon.master_api_key)};
                        document.querySelector('#login-signing-secret').value = {json.dumps(daemon.master_signing_secret)};
                        document.querySelector('#login-form').dispatchEvent(new Event('submit', {{ cancelable: true, bubbles: true }}));
                    }})()"""
                )
                page.wait_for(
                    "!document.querySelector('#dashboard-container').classList.contains('hidden')",
                    desc="dashboard visible",
                )

                # 1) Sources Dry-Run (#sm-test-view-mode) & Source Modal
                page.wait_for(
                    f"""(() => {{
                        const rows = Array.from(document.querySelectorAll('#groups-body tr'));
                        const row = rows.find(r => r.textContent.includes({json.dumps(grp['name'])}));
                        if (!row) return false;
                        row.querySelector('[data-select-group]').click();
                        return true;
                    }})()""",
                    desc="select seeded group in #groups-body",
                )
                page.wait_for("!document.querySelector('#selected-group-card').classList.contains('hidden')")
                page.evaluate("document.querySelector('#btn-open-add-source').click()")
                page.wait_for("!document.querySelector('#source-modal').classList.contains('hidden')")
                page.evaluate(
                    f"""(() => {{
                        const kind = document.querySelector('#sm-kind');
                        kind.value = 'REMOTE_URL';
                        kind.dispatchEvent(new Event('change', {{ bubbles: true }}));
                        document.querySelector('#sm-url').value = {json.dumps(self.upstream.url('/a11y-dryrun.txt'))};
                        document.querySelector('#btn-source-test-fetch').click();
                    }})()"""
                )
                page.wait_for(
                    "!document.querySelector('#sm-test-panel').classList.contains('hidden')",
                    timeout=10.0,
                    desc="#sm-test-panel visible",
                )
                _check_labels(page, "source-modal-dry-run", ["#sm-test-view-mode"])
                page.evaluate("document.querySelector('#source-modal-close').click()")

                # 2) Exclusions tab: #exclusion-entry-filter and #exclusion-modal (#xm-interval-preset, #xm-interval-seconds)
                page.evaluate("document.querySelector('#exclusions-tab-btn').click()")
                page.wait_for(
                    "(() => { const el = document.querySelector('#tab-exclusions'); return !!el && el.classList.contains('active') && getComputedStyle(el).display !== 'none'; })()",
                    desc="#tab-exclusions active",
                )
                page.wait_for(
                    f"""(() => {{
                        const rows = Array.from(document.querySelectorAll('#exclusions-body tr'));
                        const row = rows.find(r => r.textContent.includes({json.dumps(excl['name'])}));
                        if (!row) return false;
                        row.querySelector('[data-select-exclusion]').click();
                        return true;
                    }})()""",
                    desc="select seeded exclusion in #exclusions-body",
                )
                page.wait_for("!document.querySelector('#selected-exclusion-card').classList.contains('hidden')")
                _check_labels(page, "exclusion-entries-filter", ["#exclusion-entry-filter"])

                page.evaluate("document.querySelector('#btn-open-create-exclusion').click()")
                page.wait_for("!document.querySelector('#exclusion-modal').classList.contains('hidden')")
                _check_labels(page, "exclusion-modal", ["#xm-interval-preset", "#xm-interval-seconds"])
                page.evaluate("document.querySelector('#xm-cancel-btn').click()")

                # 3) Endpoints tab & Preview modal (#pm-format-select, #pm-limit-select)
                page.evaluate("document.querySelector('#endpoints-tab-btn').click()")
                page.wait_for(
                    "(() => { const el = document.querySelector('#tab-endpoints'); return !!el && el.classList.contains('active') && getComputedStyle(el).display !== 'none'; })()",
                    desc="#tab-endpoints active",
                )
                page.wait_for(
                    "!!document.querySelector('#endpoints-body [data-preview-ep]')",
                    desc="seeded endpoint preview button visible",
                )
                page.evaluate("document.querySelector('#endpoints-body [data-preview-ep]').click()")
                page.wait_for("!document.querySelector('#preview-endpoint-modal').classList.contains('hidden')")
                _check_labels(page, "preview-endpoint-modal", ["#pm-format-select", "#pm-limit-select"])
                page.evaluate("document.querySelector('#pm-done-btn').click()")

                # 4) Sync Logs tab (#sync-group-filter, #sync-status-filter, #sync-trigger-filter)
                page.evaluate("document.querySelector('#sync-logs-tab-btn').click()")
                page.wait_for(
                    "(() => { const el = document.querySelector('#tab-sync-logs'); return !!el && el.classList.contains('active') && getComputedStyle(el).display !== 'none'; })()",
                    desc="#tab-sync-logs active",
                )
                _check_labels(
                    page,
                    "sync-logs-tab",
                    ["#sync-group-filter", "#sync-status-filter", "#sync-trigger-filter"],
                )

                # 5) Audit Logs tab (#audit-key-filter, #audit-action-filter, #audit-target-filter, #audit-ip-filter, #audit-from-filter, #audit-until-filter)
                page.evaluate("document.querySelector('#audit-tab-btn').click()")
                page.wait_for(
                    "(() => { const el = document.querySelector('#tab-audit-logs'); return !!el && el.classList.contains('active') && getComputedStyle(el).display !== 'none'; })()",
                    desc="#tab-audit-logs active",
                )
                _check_labels(
                    page,
                    "audit-logs-tab",
                    [
                        "#audit-key-filter",
                        "#audit-action-filter",
                        "#audit-target-filter",
                        "#audit-ip-filter",
                        "#audit-from-filter",
                        "#audit-until-filter",
                    ],
                )

                # 6) Automated UX/WCAG checks across Desktop (2200x1100), Laptop (1440x900), Mobile (390x844)
                ux_script = """(() => {
                    function parseRgb(str) {
                        const m = /rgba?\\((\\d+),\\s*(\\d+),\\s*(\\d+)(?:,\\s*([\\d.]+))?\\)/.exec(str || '');
                        if (!m) return null;
                        return [Number(m[1]), Number(m[2]), Number(m[3]), m[4] === undefined ? 1 : Number(m[4])];
                    }
                    function relLum(rgb) {
                        return [0, 1, 2].reduce((acc, i) => {
                            let c = rgb[i] / 255;
                            c = c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
                            return acc + c * [0.2126, 0.7152, 0.0722][i];
                        }, 0);
                    }
                    function contrast(c1, c2) {
                        const l1 = relLum(c1), l2 = relLum(c2);
                        return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
                    }
                    function effectiveBg(el) {
                        let cur = el;
                        while (cur) {
                            const rgb = parseRgb(getComputedStyle(cur).backgroundColor);
                            if (rgb && rgb[3] > 0.1) return rgb;
                            cur = cur.parentElement;
                        }
                        return [255, 255, 255, 1];
                    }
                    function isVisible(el) {
                        if (el.type === 'hidden') return false;
                        if (el.closest('.hidden')) return false;
                        return el.offsetParent !== null && getComputedStyle(el).visibility !== 'hidden';
                    }
                    const cs = getComputedStyle(document.documentElement);
                    const bcs = getComputedStyle(document.body);
                    const bodyFg = parseRgb(bcs.color);
                    const bodyBg = effectiveBg(document.body);
                    const bodyContrast = (bodyFg && bodyBg) ? Number(contrast(bodyFg, bodyBg).toFixed(2)) : 0;
                    const inputs = [...document.querySelectorAll('input, select, textarea')]
                        .filter(e => isVisible(e) && e.type !== 'checkbox' && e.type !== 'radio');
                    const badInputContrast = inputs.filter(e => {
                        const s = getComputedStyle(e);
                        const fg = parseRgb(s.color), bg = effectiveBg(e);
                        return fg && bg ? contrast(fg, bg) < 3.0 : (s.color === s.backgroundColor);
                    }).map(ctrl => ctrl.getAttribute('id') || ctrl.tagName);
                    return {
                        scrollWidth: document.documentElement.scrollWidth,
                        innerWidth: window.innerWidth,
                        bgMain: cs.getPropertyValue('--bg-main').trim().toLowerCase(),
                        bodyContrast,
                        badInputContrast
                    };
                })()"""

                for vp_w, vp_h, vp_label in ((2200, 1100, "desktop"), (1440, 900, "laptop"), (390, 844, "mobile")):
                    page.set_viewport(vp_w, vp_h)
                    for tab_btn in ("#groups-tab-btn", "#endpoints-tab-btn", "#audit-tab-btn"):
                        page.evaluate(f"document.querySelector({json.dumps(tab_btn)}).click()")
                        page.drain_events(0.1)
                        metrics = page.evaluate(ux_script)
                        self.assertLessEqual(
                            metrics["scrollWidth"],
                            metrics["innerWidth"],
                            f"[{vp_label} {tab_btn}] horizontal overflow: {metrics}",
                        )
                        self.assertEqual(metrics["bgMain"], "#232629", f"[{vp_label}] missing Breeze Dark --bg-main")
                        self.assertGreaterEqual(metrics["bodyContrast"], 4.5, f"[{vp_label}] low body contrast: {metrics}")
                        self.assertEqual(metrics["badInputContrast"], [], f"[{vp_label}] low input contrast: {metrics}")

                page.drain_events(0.2)
                self.assertEqual(
                    label_failures,
                    [],
                    "Accessibility label violations:\n" + "\n".join(label_failures),
                )
                self.assertEqual(page.page_errors, [], f"Uncaught page errors: {page.page_errors}")
                self.assertEqual(page.console_errors, [], f"Console/CSP errors: {page.console_errors}")
