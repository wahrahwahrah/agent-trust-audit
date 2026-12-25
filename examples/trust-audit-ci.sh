#!/usr/bin/env bash
# CI helper: create/refresh the baseline first (`--update-baseline`), then run the regression gate.
# Only findings that are NOT in the baseline and at/above --fail-on fail (exit code 1).
set -euo pipefail

MODE="${1:-gate}"

case "$MODE" in
  update)
    agent-trust-audit scan . --update-baseline --reason "accepted at baseline"
    ;;
  gate)
    agent-trust-audit scan . --baseline .trust-audit-baseline.json --fail-on high \
      --format sarif --output trust-audit.sarif
    agent-trust-audit scan . --baseline .trust-audit-baseline.json --format html --output trust-audit-report.html
    ;;
  report)
    agent-trust-audit scan . --suggest-fix
    ;;
  *)
    echo "usage: $0 [update|gate|report]" >&2
    exit 2
    ;;
esac
