"""Black-box Headless Chromium CDP WebUI tests (REQ-023 & REQ-024).

Uses Python 3 stdlib + cdp_helper.py against the live simply_dns_list WebUI.
Strictly uses RFC 2606 placeholder domains only.
"""

from __future__ import annotations

import json
import unittest
import uuid
from typing import Any, Callable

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
        cls.client = cls.daemon.client()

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
                    f"!document.querySelector({json.dumps(tab_panel)}).classList.contains('hidden')",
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
                    if (grpCb) grpCb.checked = true;
                    const exclCbs = Array.from(document.querySelectorAll('#epm-exclusions-list [data-epm-excl="1"]'));
                    for (const cb of exclCbs) {{
                        if (cb.closest('label') && cb.closest('label').textContent.includes({json.dumps(excl_name)})) {{
                            cb.checked = true;
                        }}
                    }}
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
                    if (grantCb) grantCb.checked = true;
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
