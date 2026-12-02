# `simply_dns_list` — WebUI Contract (`UI_CONTRACT.md`)

Maps `REQ-023` and `REQ-024` to exact DOM `#id` / `[data-*]` selectors, user journeys, and expected HTTP calls. Use this contract for browser/QA automation without reading `static/`.

---

## 1. Authentication & Top Bar (`REQ-023`)

- **Login Screen (`#login-screen`, `#login-form`)**:
  - Inputs: `#login-api-key` (`X-API-Key`), `#login-signing-secret` (HMAC secret), `#login-api-base` (optional reverse-proxy prefix override, e.g. `/preserved/api` or `/api`).
  - Error banner: `#login-error` (`.hidden` removed on failure).
  - HTTP: `GET <api_base>/auth/me` signed with `CANONICAL_V1`.
- **Dashboard Shell (`#dashboard-container`)**:
  - Header: `#top-bar`, `#identity-pill`, `#identity-pill-tier` (`Master` / `Daughter`), `#identity-pill-name`, `#refresh-btn`, `#logout-btn`.
  - Tabs: `#groups-tab-btn` (`#tab-groups`), `#exclusions-tab-btn` (`#tab-exclusions`), `#endpoints-tab-btn` (`#tab-endpoints`), `#sync-logs-tab-btn` (`#tab-sync-logs`), `#keys-tab-btn` (`#tab-keys`, hidden for Daughter), `#audit-tab-btn` (`#tab-audit-logs`, hidden for Daughter).

---

## 2. Source Groups & Banlist Sources (`REQ-023`)

- **Groups Table & Stats**:
  - Tiles: `#stat-groups-count`, `#stat-sources-count`, `#stat-exact-count`, `#stat-wildcard-count`.
  - Actions: `#btn-open-create-group`, `#groups-body` rows with `[data-select-group]`, `[data-refresh-group]`, `[data-add-source]`, `[data-edit-group]`, `[data-delete-group]`.
  - Modal (`#group-modal`, `#group-form`): `#gm-id`, `#gm-name`, `#gm-description`, `#gm-interval-preset`, `#gm-interval-seconds`, `#gm-active`, `#gm-submit-btn`, `#gm-cancel-btn`, `#gm-error`, `#group-modal-close`.
  - HTTP: `GET /groups`, `POST /groups`, `PUT /groups/{id}`, `DELETE /groups/{id}`, `POST /groups/{id}/refresh`.
- **Sources Card (`#selected-group-card`)**:
  - Header: `#selected-group-title`, `#selected-group-meta`, `#btn-refresh-selected-group`, `#btn-open-add-source`.
  - Table: `#sources-body` rows with `[data-refresh-source]`, `[data-test-source]`, `[data-edit-source]`, `[data-delete-source]`.
  - Modal (`#source-modal`, `#source-form`): `#sm-group-id`, `#sm-source-id`, `#sm-name`, `#sm-kind` (`REMOTE_URL` | `MANUAL`), `#sm-url`, `#sm-manual-content`, `#sm-parser-mode`, `#sm-user-agent`, `#sm-parser-config`, `#sm-headers`, `#sm-clear-ua`, `#sm-active`, `#sm-submit-btn`, `#btn-source-test-fetch`, `#sm-cancel-btn`, `#sm-error`, `#source-modal-close`.
  - Dry-Run Panel (`#sm-test-panel`): `#sm-test-view-mode`, `#sm-test-http`, `#sm-test-format`, `#sm-test-exact`, `#sm-test-wildcard`, `#sm-test-skipped`, `#sm-test-duration`, `#sm-test-error`, `#sm-exact-sample-list`, `#sm-wildcard-sample-list`, and breakdown `#sm-test-breakdown` (`#sm-skip-ip`, `#sm-skip-local`, `#sm-skip-adblock`, `#sm-skip-controld`, `#sm-skip-malformed`, `#sm-skip-suffix`, `#sm-skip-duplicates`).
  - HTTP: `GET /groups/{id}/sources`, `POST /groups/{id}/sources`, `PUT /sources/{id}`, `DELETE /sources/{id}`, `POST /sources/{id}/refresh`, `POST /sources/test-fetch`.

---

## 3. Exclusions, Multi-Source Allowlists & Manual Entries (`REQ-023`)

- **Exclusion Groups**:
  - `#btn-open-create-exclusion`, `#exclusions-body` rows with `[data-select-exclusion]`, `[data-refresh-exclusion]`, `[data-bulk-add-exclusion]`, `[data-edit-exclusion]`, `[data-delete-exclusion]`.
  - Modal (`#exclusion-modal`, `#exclusion-form`): `#xm-id`, `#xm-name`, `#xm-description`, `#xm-global`, `#xm-url`, `#xm-clear-url`, `#xm-interval-preset`, `#xm-interval-seconds`, `#xm-test-panel`, `#xm-submit-btn`, `#btn-exclusion-test-url`, `#xm-cancel-btn`, `#xm-error`.
  - HTTP: `GET /exclusions`, `POST /exclusions`, `GET /exclusions/{id}`, `PUT /exclusions/{id}`, `DELETE /exclusions/{id}`, `POST /exclusions/{id}/refresh`.
- **Remote Exclusion Sources Card (`#selected-exclusion-sources-card`)**:
  - Header: `#selected-exclusion-sources-title`, `#selected-exclusion-sources-meta`, `#btn-refresh-selected-exclusion`, `#btn-open-add-exclusion-source`.
  - Table: `#exclusion-sources-body` rows with `[data-refresh-excl-source]`, `[data-edit-excl-source]`, `[data-delete-excl-source]`.
  - Modal (`#exclusion-source-modal`, `#exclusion-source-form`): `#xsm-id`, `#xsm-group-id`, `#xsm-name`, `#xsm-parser-mode`, `#xsm-url`, `#xsm-auth-header-name`, `#xsm-auth-header-value`, `#xsm-clear-auth`, `#xsm-parser-config`, `#xsm-active`, `#xsm-allow-empty`, `#xsm-submit-btn`, `#xsm-cancel-btn`, `#xsm-error`, `#exclusion-source-modal-close`.
  - HTTP: `GET /exclusions/{id}/sources`, `POST /exclusions/{id}/sources`, `PUT /exclusion-sources/{id}`, `DELETE /exclusion-sources/{id}`, `POST /exclusion-sources/{id}/refresh`.
- **Manual Exclusion Entries Card (`#selected-exclusion-card`)**:
  - `#selected-exclusion-title`, `#btn-open-bulk-domains`, `#exclusion-entry-filter`, `#exclusion-entry-count`, `#exclusion-entries-body` (`[data-delete-entry]`).
  - Bulk Modal (`#bulk-domains-modal`, `#bulk-domains-form`): `#bdm-exclusion-id`, `#bdm-domains`, `#bdm-match-subdomains`, `#bdm-comment`, `#bdm-submit-btn`, `#bdm-cancel-btn`, `#bdm-error`.
  - HTTP: `POST /exclusions/{id}/entries`, `DELETE /exclusions/{id}/entries/{entry_id}`.

---

## 4. Export Endpoints & Preview (`REQ-024`)

- **Endpoints Table**:
  - `#btn-open-create-endpoint`, `#endpoints-body` rows with `[data-ep-format-select]`, `[data-ep-url-display]`, `[data-copy-ep-url]`, `[data-ep-companion-box]`, `[data-ep-exceptions-url]`, `[data-copy-ep-exceptions]`, `[data-ep-standalone-url]`, `[data-copy-ep-standalone]`, `[data-ep-squidguard-note]`, `[data-preview-ep]`, `[data-rotate-ep]`, `[data-transfer-ep]`, `[data-edit-ep]`, `[data-delete-ep]`.
  - All 11 formats in `#epm-default-format`, `[data-ep-format-select]`, and `#pm-format-select`: `onlydomains`, `wildcard`, `adblock`, `dnsmasq`, `rpz`, `hosts`, `unbound`, `controld`, `squid`, `squiddot`, `squidguard`.
  - Selecting `onlydomains` or `wildcard` reveals `[data-ep-companion-box]` (`exceptions.txt` + `?mode=standalone`); selecting `squidguard` reveals `[data-ep-squidguard-note]` mentioning `ListSource`.
- **Endpoint Modal (`#endpoint-modal`, `#endpoint-form`)**:
  - `#epm-id`, `#epm-name`, `#epm-description`, `#epm-default-format`, `#epm-bound-ips`, `#epm-groups-list`, `#epm-exclusions-list` (`[data-epm-excl="1"]`), `#epm-dedupe-plain`, `#epm-header-comments`, `#epm-active`, `#epm-submit-btn`, `#epm-cancel-btn`, `#epm-error`.
  - HTTP: `GET /endpoints`, `POST /endpoints` (`201`), `PUT /endpoints/{id}`, `DELETE /endpoints/{id}`, `POST /endpoints/{id}/rotate`, `PUT /endpoints/{id}/owner`.
- **Preview Modal (`#preview-endpoint-modal`)**:
  - `#pm-format-select`, `#pm-limit-select`, `#pm-feed-url`, `#btn-pm-copy-url`, `#btn-pm-copy-body`, `#pm-companion-box` (`#pm-exceptions-url`, `#pm-standalone-url`), `#pm-squidguard-note`, `#pm-total-count`, `#pm-excluded-count`, `#pm-etag`, `#pm-output-pre`, `#pm-error`, `#pm-done-btn`.
  - HTTP: `GET /endpoints/{id}/preview?format=<tag>&limit=<n>`.

---

## 5. Sync Logs, API Keys & Audit Logs (`REQ-024`)

- **Sync Logs (`#tab-sync-logs`)**:
  - Filters: `#sync-group-filter`, `#sync-status-filter`, `#sync-trigger-filter`, `#sync-refresh-btn`, `#sync-clear-btn`.
  - Table & Pagination: `#sync-logs-body`, `#sync-btn-prev`, `#sync-page-indicator`, `#sync-btn-next`, `#sync-logs-error`.
  - HTTP: `GET /sync-logs`.
- **API Keys & Settings (`#tab-keys`, Master-only)**:
  - `#btn-open-create-key`, `#keys-body` (`[data-edit-key]`, `[data-perms-key]`, `[data-toggle-key]`, `[data-reveal-secret]`, `[data-rotate-key]`, `[data-rotate-secret]`, `[data-delete-key]`), `#settings-grid`.
  - Create/Edit Modal (`#create-key-modal`, `#key-form`): `#kf-id`, `#kf-name`, `#kf-bound-ips`, `#kf-active`, `#kf-master-note`, `#kf-initial-perms-list`, `#kf-submit-btn`, `#kf-cancel`, `#key-error`.
  - Secret Reveal Modal (`#secret-reveal-modal`): `#minted-api-key`, `#btn-copy-minted-key`, `#minted-signing-secret`, `#btn-copy-minted-secret`, `#minted-key-dismiss` (single-line ellipsis CSS, cleared on dismiss).
  - Permissions & Reassign Modals: `#key-permissions-modal` (`#kpm-list`, `#kpm-error`, `#kpm-done-btn`), `#reassign-key-modal` (`#rkm-endpoint-list`, `#rkm-target-select`, `#rkm-confirm-btn`, `#rkm-error`).
  - HTTP: `GET /keys`, `POST /keys`, `PUT /keys/{id}`, `DELETE /keys/{id}`, `POST /keys/{id}/rotate`, `POST /keys/{id}/rotate-secret`, `GET /keys/{id}/secret`, `POST /keys/{id}/permissions`, `DELETE /keys/{id}/permissions/{perm_id}`, `GET /settings`.
- **Audit Logs (`#tab-audit-logs`, Master-only)**:
  - Filters: `#audit-key-filter`, `#audit-action-filter` (`#audit-action-options`), `#audit-target-filter`, `#audit-ip-filter`, `#audit-from-filter`, `#audit-until-filter`, `#audit-search-btn`, `#audit-clear-btn`.
  - Table & Pagination: `#audit-logs-body`, `#audit-btn-prev`, `#audit-btn-next`, `#audit-page-indicator`, `#audit-error`.
  - HTTP: `GET /audit-logs`.

---

## 6. Subpath, Viewport & Error Invariants (`REQ-023`..`REQ-024`)

- Both stripping reverse proxies (e.g. `/stripped/` -> `/`, `#login-api-base` = `/api`) and prefix-preserving proxies (e.g. `/preserved` -> `/preserved/`, `#login-api-base` = `/preserved/api`) must render all assets and issue signed requests cleanly.
- Desktop (`2200x1100`) and mobile (`390x844`) viewports must keep `document.documentElement.scrollWidth <= innerWidth` with `0` uncaught JS exceptions, `0` console errors, and `0` CSP violations.
