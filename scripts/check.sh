#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Run the checks of the CI lint, test, advisories and coverage jobs, and two
# more: advisory suppressions past their review date, and a release build
# with a fresh CARGO_HOME. Exit non-zero on the first failure. Requires:
# rustup with rustfmt and clippy, cargo-audit, cargo-deny and cargo-llvm-cov.
set -euo pipefail
cd "$(dirname "$0")/.."
# The ssh-keygen fingerprint test fails, rather than skips, without ssh-keygen.
export EIC_REQUIRE_SSH_KEYGEN=1

step() { printf '\n==> %s\n' "$*"; }

step "format"
cargo fmt --all --check

step "clippy, warnings are errors"
cargo clippy --locked --all-targets -- -D warnings

step "unit tests"
cargo test --locked

step "advisory suppressions: none past their review date"
today="$(date -u +%Y-%m-%d)"
expired="$({ grep -ohE 'eview by [0-9]{4}-[0-9]{2}-[0-9]{2}' deny.toml .cargo/audit.toml || [ $? -eq 1 ]; } |
  awk -v today="$today" '{ if ($3 < today) print $3 }')"
if [ -n "$expired" ]; then
  echo "advisory suppression past its review date: $expired" >&2
  exit 1
fi

step "advisories: cargo audit"
cargo audit ${CARGO_AUDIT_ARGS:-}

step "advisories, licenses, bans, sources: cargo deny"
cargo deny --locked check

step "coverage, minimum 74 percent line coverage"
cargo llvm-cov --locked --fail-under-lines 74 --summary-only

step "release build with a fresh CARGO_HOME"
CLEAN_HOME="$(mktemp -d)"
trap 'rm -rf "$CLEAN_HOME"' EXIT
CARGO_HOME="$CLEAN_HOME" cargo build --locked --release --target-dir "$CLEAN_HOME/target"

printf '\nall gates passed\n'
