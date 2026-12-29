#!/usr/bin/env bash
set -uo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

passed=0
failed=0
skipped=0
check() {
    local label="$1"
    shift
    if "$@"; then
        printf 'PASS %s\n' "$label"
        ((passed += 1))
    else
        printf 'FAIL %s\n' "$label"
        ((failed += 1))
    fi
}

work="$(mktemp -d "${TMPDIR:-/tmp}/simply_dns_list-convergence.XXXXXX")" || exit 1
trap 'rm -rf "$work"' EXIT
test_summaries() {
    cargo test "$@" >"$work/test.log" 2>&1 &&
        awk '/^test result:/ { seen++; if ($0 !~ /ok\. [1-9][0-9]* passed; 0 failed; 0 ignored;/) bad=1 }
             END { exit !(seen && !bad) }' "$work/test.log" ||
        { cat "$work/test.log"; return 1; }
}

manifest_policy() {
    [ -f "$1/Cargo.lock" ] || (cd "$1" && cargo generate-lockfile --quiet)
    python3 - "$1" <<'PY'
from pathlib import Path
import sys
import tomllib

root = Path(sys.argv[1])
manifest = tomllib.loads((root / "Cargo.toml").read_text())
packages = tomllib.loads((root / "Cargo.lock").read_text())["package"]
names = {p["name"] for p in packages}
assert not names.intersection({"chrono-tz", "sea-orm-migration", "tokio-cron-scheduler"})
assert manifest["package"]["edition"] == "2024" and "rust-version" not in manifest["package"]
assert manifest["lints"]["rust"]["unsafe_code"] == "forbid"
for lint, priority in (("all", -2), ("pedantic", -1)):
    assert manifest["lints"]["clippy"][lint] == {"level": "warn", "priority": priority}
assert all(value != "allow" for value in manifest["lints"]["clippy"].values())
for crate in ("sea-orm", "sea-schema"):
    dep = manifest["dependencies"][crate]
    assert dep["default-features"] is False
    assert {"sqlx-sqlite", "sqlx-postgres", "sqlx-mysql"} <= set(dep["features"])
assert {"with-time", "schema-sync"} <= set(manifest["dependencies"]["sea-orm"]["features"])
assert "patch" not in manifest
assert "local-offset" not in manifest["dependencies"]["time"]["features"]
assert not tomllib.loads((root / ".cargo/audit.toml").read_text())["advisories"]
PY
}

pre_push_policy() {
    local script="$1/scripts/pre_push.sh"
    grep -Eq 'cargo fmt( --all)? -- --check' "$script" &&
        grep -Eq 'cargo clippy --all-targets -- -D warnings' "$script" &&
        grep -Eq 'cargo test([[:space:]]|$)' "$script" &&
        grep -Fq 'cargo audit --deny warnings --ignore RUSTSEC-2026-0543' "$script" &&
        grep -Fq "cargo tree --prefix none --format '{p}' --target all -i chrono" "$script" &&
        grep -Fq "cargo tree --prefix none --format '{p}' --target all -i arrow" "$script" &&
        grep -Fq '0 failed; 0 ignored' "$script" &&
        grep -Fq 'bash -n scripts/test_e2e.sh' "$script"
}

dns_gate_delegation() {
    local entry
    for entry in .githooks/pre-push .github/workflows/ci.yml .github/workflows/docker-publish.yml scripts/test_e2e.sh; do
        grep -Fq 'scripts/pre_push.sh' "$entry" || return 1
    done
    for entry in .forgejo/workflows/ci-fmt.yml .forgejo/workflows/ci-audit.yml .forgejo/workflows/ci-web.yml .forgejo/workflows/ci-rust.yml .forgejo/workflows/ci-e2e.yml .forgejo/workflows/github-ci-feedback.yml scripts/ci-dispatch.mjs; do
        test -f "$entry" || return 1
    done
    grep -Fq 'cargo clippy --all-targets --offline -- -D warnings' .forgejo/workflows/ci-rust.yml &&
        grep -Fq 'cargo test --offline --all-targets' .forgejo/workflows/ci-rust.yml &&
        grep -Fq 'cargo build --release --offline --bins' .forgejo/workflows/ci-rust.yml &&
        grep -Fq 'cargo audit --deny warnings --ignore RUSTSEC-2026-0543' .forgejo/workflows/ci-audit.yml &&
        grep -Fq "cargo tree --prefix none --format '{p}' --target all -i chrono" .forgejo/workflows/ci-audit.yml &&
        grep -Fq "cargo tree --prefix none --format '{p}' --target all -i arrow" .forgejo/workflows/ci-audit.yml
}

locked_release_policy() {
    grep -Fxq 'COPY Cargo.toml ./' Dockerfile &&
        grep -Fxq 'RUN cargo build --release' Dockerfile &&
        ! grep -Fq 'Cargo.lock' Dockerfile .dockerignore &&
        ! grep -Eq '^[[:space:]]*USER[[:space:]]+' Dockerfile &&
        grep -Fxq '*' .dockerignore &&
        ! grep -Eq '^!(data|secrets|target|\.git)(/|$)' .dockerignore &&
        grep -Fxq 'FROM rust:slim AS builder' Dockerfile &&
        grep -Fxq 'FROM ghcr.io/studyfranco/docker-baseimages-debian:testing-minimal' Dockerfile &&
        ! grep -Eq '^FROM .*@sha256:' Dockerfile &&
        [ "$(grep -c '^FROM ' Dockerfile)" -eq 2 ]
}

monthly_workflow='.forgejo/workflows/update-readme-each-month.yml'
monthly_workflow_is_idempotent() {
    local fixture="$work/monthly"
    mkdir -p "$fixture/repo" || return
    awk '/name: Update Last Update date/{step=1; next}
         /name: Commit changes if needed/{step=2; next}
         /^          / && step { print substr($0, 11) > ("'"$fixture"'/step-" step ".sh") }' "$monthly_workflow" &&
    (
        cd "$fixture/repo" || exit
        git init -q && git init -q --bare "$fixture/remote" &&
        git config user.name automation && git config user.email automation@example.invalid &&
        git remote add origin "$fixture/remote" &&
        printf '## Last Update\n2000-01-01\n' >README.md &&
        git add README.md && git commit -qm initial &&
        git push -qu origin HEAD &&
        bash "$fixture/step-1.sh" && bash "$fixture/step-2.sh" &&
        [ "$(git rev-list --count HEAD)" = 2 ] &&
        grep -Fxq "$(date -u +'%Y-%m-%d')" README.md &&
        ln README.md "$fixture/readme-link" &&
        bash "$fixture/step-1.sh" && bash "$fixture/step-2.sh" &&
        [ README.md -ef "$fixture/readme-link" ] &&
        [ "$(git rev-list --count HEAD)" = 2 ] &&
        git diff --exit-code --quiet HEAD -- README.md
    ) &&
    grep -Eq 'uses: actions/checkout@[a-f0-9]{40}([[:space:]]|$)' "$monthly_workflow"
}

peer_workflow() {
    local peer_file="$1/$monthly_workflow"
    if cmp -s "$monthly_workflow" "$peer_file"; then
        return 0
    fi
    # Byte-exact pre-convergence peer workflow. Remove after both peers adopt the pinned job.
    local legacy='7a8818194b733f9ea1493271307750a8b59d8feb121170ba8c4ed8536c4ee2f2'
    if printf '%s  %s\n' "$legacy" "$peer_file" | sha256sum --check --status; then
        printf '  Peer retains the shared legacy Forgejo bytes pending its own upgrade\n'
        return 0
    fi
    return 1
}

report_revision() {
    local repo="$1" revision state
    revision=$(git -C "$repo" rev-parse --short HEAD 2>/dev/null) || revision='no Git HEAD'
    state=clean
    if [ -n "$(git -C "$repo" status --porcelain 2>/dev/null)" ]; then
        state=dirty
    fi
    printf '%s (%s, %s)\n' "$repo" "$revision" "$state"
}

report_revision .
check 'DNS manifest and resolved dependency invariants' manifest_policy .
check 'DNS pre-push quality and audit policy' pre_push_policy .
check 'DNS hook, CI, release and E2E delegate to pre-push' dns_gate_delegation
check 'Release limits the build context without Cargo.lock, uses unpinned base images and rootless-compatible Dockerfile' locked_release_policy
check 'Forgejo updates once and safely repeats on the same UTC date' monthly_workflow_is_idempotent
check 'Source hygiene and strict placeholder policy' test_summaries --test source_hygiene
check 'CANONICAL_V1 signs the original target and raw bytes' test_summaries --test rbac_and_api_tests canonical_v1_verifies_original_uri_timestamp_bounds_and_single_use_anti_replay
check 'Committed requests retain consumed signatures on 5xx' test_summaries --test rbac_and_api_tests consumed_signature_survives_a_failure_after_mutation_commit
check 'Daughter source and endpoint denial bodies match missing IDs' test_summaries --test rbac_and_api_tests daughter_source_and_endpoint_denials_match_for_missing_and_out_of_scope_ids
check 'Source credential writes are sealed and reads redacted' test_summaries --test rbac_and_api_tests source_credentials_are_write_only_and_omitted_edits_preserve_them
check 'Feed lookup admission is bounded ahead of database access' test_summaries --test rbac_and_api_tests feed_admission_bounds_concurrent_database_lookups_and_sequential_probes
check 'Successful pulls have separate endpoint and format quotas' test_summaries --test rbac_and_api_tests scoped_rate_limiter_allows_eight_format_burst_and_throttles_floods_and_probes
check 'UI, admin and failed feed responses carry security policies' test_summaries --test rbac_and_api_tests browser_and_signed_api_apply_cache_and_security_headers
check 'Feed 200 and 304 responses support private revalidation' test_summaries --test rbac_and_api_tests public_feed_sets_nosniff_and_etag_304_across_statuses
check 'Typed migrations preserve legacy data and support large source and snapshot storage' test_summaries --lib portable_migrations_cover_clean_install_upgrade_interruption_and_storage
check 'Retention bounds purge indexed backlogs in batches' test_summaries --test query_plan_tests retention_uses_bounded_indexed_batches

for peer in simply_ip_sync simply_ip_exporter; do
    peer_path="../$peer"
    if [ ! -d "$peer_path" ]; then
        case " ${CONVERGENCE_REQUIRED_PEERS:-} " in
            *" $peer "*) printf 'FAIL required local checkout %s is missing\n' "$peer"; ((failed += 1)) ;;
            *) printf 'SKIP optional local checkout %s is offline\n' "$peer"; ((skipped += 1)) ;;
        esac
        continue
    fi
    report_revision "$peer_path"
    check "$peer manifest and resolved dependency invariants" manifest_policy "$peer_path"
    check "$peer pre-push lint, audit and zero-ignored gates" pre_push_policy "$peer_path"
    check "$peer shared Forgejo workflow bytes" peer_workflow "$peer_path"
done

printf '%s\n' 'DNS keeps its ext-only gateway topology, decoding and archive dependencies, interval scheduling, persisted snapshots, separate pre-lookup admission and per-endpoint/format quotas.'
printf 'Convergence checks: %d passed, %d failed, %d skipped\n' "$passed" "$failed" "$skipped"
((failed == 0))
