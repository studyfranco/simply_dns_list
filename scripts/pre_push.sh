#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

rustc --version
cargo clippy --version

cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings

test_log="$(mktemp "${TMPDIR:-/tmp}/simply_dns_list-tests.XXXXXX")"
trap 'rm -f "$test_log"' EXIT
cargo test "$@" 2>&1 | tee "$test_log"
awk '
    /^test result:/ {
        summaries++
        if ($0 !~ /; 0 failed; 0 ignored;/) failed = 1
    }
    END {
        if (!summaries || failed) {
            print "Expected test summaries with zero failed and zero ignored tests." > "/dev/stderr"
            exit 1
        }
    }
' "$test_log"

rm -f Cargo.lock
cargo generate-lockfile --quiet
python3 -B - <<'PY'
from pathlib import Path
import sys
import tomllib

packages = tomllib.loads(Path("Cargo.lock").read_text())["package"]
forbidden = sorted(
    {
        pkg["name"]
        for pkg in packages
        if pkg["name"] in {"chrono-tz", "sea-orm-migration", "tokio-cron-scheduler"}
    }
)
if forbidden:
    print(f"ERROR: forbidden crate(s) detected in Cargo.lock: {', '.join(forbidden)}", file=sys.stderr)
    sys.exit(1)
PY
[ -f Cargo.lock ] || cargo generate-lockfile --quiet
check_uncompiled() {
    local label="$1"; shift
    local out err_file err rc=0
    err_file="$(mktemp)"
    out="$(CARGO_TERM_COLOR=never "$@" 2>"$err_file")" || rc=$?
    err="$(cat "$err_file")"
    rm -f -- "$err_file"
    if [[ "$rc" -eq 0 ]]; then
        if [[ -n "$out" ]]; then
            echo "ERROR: unallowed compiled dependency '${label}': $out" >&2
            exit 1
        fi
        if [[ "$err" != *"warning: nothing to print."* ]]; then
            echo "ERROR: unexpected empty output from '$*' (stderr: $err)" >&2
            exit 1
        fi
    elif [[ "$rc" -eq 101 ]]; then
        if [[ "$err" != *"did not match any packages"* ]]; then
            echo "ERROR: unexpected '$*' failure (rc=$rc): $err" >&2
            exit 1
        fi
    else
        echo "ERROR: unexpected '$*' exit code $rc: $err" >&2
        exit 1
    fi
}
check_uncompiled chrono cargo tree --prefix none --format '{p}' --target all -i chrono
check_uncompiled arrow cargo tree --prefix none --format '{p}' --target all -i arrow
# cargo#10801 / sea-orm 2.0.4 weak edge, uncompiled
cargo audit --deny warnings --ignore RUSTSEC-2026-0543
bash -n scripts/test_e2e.sh
bash -n scripts/verify_req_traceability.sh
PYTHONDONTWRITEBYTECODE=1 python3 -B -m py_compile tests_blackbox/*.py
./scripts/verify_req_traceability.sh
