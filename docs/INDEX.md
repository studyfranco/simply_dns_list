# `simply_dns_list` — Documentation Index (`docs/INDEX.md`)

Point d'entrée unique vers la documentation durable du dépôt (règle : **2 fichiers Markdown à la racine** [`README.md`](../README.md) et [`AGENT.MD`](../AGENT.MD), **zéro `.md` de travail dans Git**).

---

## Navigation par rôle

| Rôle | Fichiers à lire en priorité | Périmètre |
| :--- | :--- | :--- |
| **`scout-researcher`** | [`AGENT.MD`](../AGENT.MD) -> [`docs/specs/GOALS.md`](specs/GOALS.md) | Reconnaissance cross-repo/API/UI (sortie `RESEARCH_BRIEF.md` hors dépôt uniquement) |
| **`planner` & `spec-auditor`** | [`specs/GOALS.md`](specs/GOALS.md), [`specs/FEATURES.md`](specs/FEATURES.md) | Invariants `ext`/sécurité, exigences `REQ-001`..`REQ-024` + Gherkin |
| **`feature-design-back` & `dev-back`** | [`contracts/API_REFERENCE.md`](contracts/API_REFERENCE.md), [`contracts/RBAC_MODEL.md`](contracts/RBAC_MODEL.md), [`architecture/FILE_MAP.MD`](architecture/FILE_MAP.MD), [`specs/FEATURES.md`](specs/FEATURES.md) | Routes HTTP `/api/*` & `/feed/v1/*`, DTOs, HMAC `CANONICAL_V1`, RBAC `MasterPin`, 12 modes, 11 formats, cache |
| **`feature-design-front` & `dev-front`** | [`contracts/UI_CONTRACT.md`](contracts/UI_CONTRACT.md), [`contracts/API_REFERENCE.md`](contracts/API_REFERENCE.md) | WebUI KDE Breeze Dark (`static/`), sélecteurs `#id`/`[data-*]`, subpath proxy, viewports |
| **`dev-db`** | [`contracts/SCHEMA.MD`](contracts/SCHEMA.MD), `src/migration/` | 15 tables SeaORM, migrations portables SQLite/PostgreSQL/MySQL, blobs `LONGBLOB`/`BYTEA`/`BLOB` |
| **`contract-verifier`, `qa-test-author` & `feature-verifier`** *(boîte noire)* | [`specs/FEATURES.md`](specs/FEATURES.md), [`contracts/API_REFERENCE.md`](contracts/API_REFERENCE.md), [`contracts/SCHEMA.MD`](contracts/SCHEMA.MD), [`contracts/UI_CONTRACT.md`](contracts/UI_CONTRACT.md) | Tests d'acceptation `@req` (`tests_blackbox/`), bijection AST `verify_req_traceability.sh`, Stage 6a |
| **Opérateur / Intégrateur DNS & Proxy** | [`../.agents/skills/use-dns-list/SKILL.md`](../.agents/skills/use-dns-list/SKILL.md), [`../README.md`](../README.md) | Recettes Unbound, AdGuard, dnsmasq, RPZ, Control D, OPNsense Squid & SquidGuard |

---

## Inventaire des documents pérennes

- [`specs/GOALS.md`](specs/GOALS.md) — Mission, non-objectifs, frontière Docker `ext` uniquement, invariants sécurité/hygiène.
- [`specs/FEATURES.md`](specs/FEATURES.md) — Spécification fonctionnelle `REQ-001`..`REQ-024` avec scénarios Gherkin vérifiés par `tests_blackbox/`.
- [`contracts/API_REFERENCE.md`](contracts/API_REFERENCE.md) — Contrat HTTP complet `/api/*`, `/feed/v1/{token}/*`, `/health`, `/ready` et codes d'erreur.
- [`contracts/SCHEMA.MD`](contracts/SCHEMA.MD) — Modèle relationnel 15 tables SeaORM, index, PRAGMAs SQLite et snapshots Gzip binaires (`Vec<u8>`).
- [`contracts/RBAC_MODEL.md`](contracts/RBAC_MODEL.md) — Hiérarchie `Master`/`Daughter`, invariants `MasterPin`, matrice d'autorisation HTTP et revérification temps réel `/feed/v1/*`.
- [`contracts/UI_CONTRACT.md`](contracts/UI_CONTRACT.md) — Sélecteurs DOM stables et parcours opérateur de la WebUI embarquée.
- [`architecture/FILE_MAP.MD`](architecture/FILE_MAP.MD) — Cartographie concise des modules `src/`, actifs `static/`, tests, scripts, workflows et documentation.
