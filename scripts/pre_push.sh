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

[ -f Cargo.lock ] || cargo generate-lockfile --quiet
cargo audit --deny warnings
bash -n scripts/test_e2e.sh
bash -n scripts/verify_req_traceability.sh
PYTHONDONTWRITEBYTECODE=1 python3 -B -m py_compile tests_blackbox/*.py
./scripts/verify_req_traceability.sh
