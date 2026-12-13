#!/usr/bin/env bash

# Regression coverage for expected-failure status and diagnostic validation.

set -euo pipefail

case "${1:-}" in
  fake-expected)
    echo "expected diagnostic"
    exit 1
    ;;
  fake-signal)
    echo "expected diagnostic"
    exit 139
    ;;
  fake-wrong-status)
    echo "expected diagnostic"
    exit 55
    ;;
  fake-timeout)
    echo "expected diagnostic"
    exit 124
    ;;
  fake-clean)
    echo "expected diagnostic"
    exit 0
    ;;
  fake-wrong-diagnostic)
    echo "different diagnostic"
    exit 1
    ;;
esac

if [[ $# -ne 1 ]]; then
  echo "usage: $0 <expected-failure-runner>" >&2
  exit 2
fi

expected_failure_runner=$1

# Rejected children retain captures. The enclosing self-test owns them all.
source "$(dirname "$(realpath "$0")")/support/shell/runner.lib.sh"
test_root=$(mktemp -d "${TMPDIR:-/tmp}/waterwall-expected-runner-XXXXXX")
echo "Run artifacts: $test_root" >&2
trap 'status=$?; ww_test_finish_directory "$test_root" "$status"; exit "$status"' EXIT
export TMPDIR="$test_root"

if ! bash "$expected_failure_runner" "$0" fake-expected unused 1 "expected diagnostic" >/dev/null 2>&1; then
  echo "Expected-failure runner rejected the expected status and diagnostic." >&2
  exit 1
fi

if ! bash "$expected_failure_runner" "$0" fake-timeout unused 1 "expected diagnostic" 124 >/dev/null 2>&1; then
  echo "Expected-failure runner rejected an explicitly expected non-signal status." >&2
  exit 1
fi

for rejected_mode in fake-signal fake-wrong-status fake-timeout fake-clean fake-wrong-diagnostic; do
  if bash "$expected_failure_runner" "$0" "$rejected_mode" unused 1 "expected diagnostic" >/dev/null 2>&1; then
    echo "Expected-failure runner accepted invalid result: $rejected_mode" >&2
    exit 1
  fi
done

for reserved_status in 125 126 127; do
  if bash "$expected_failure_runner" "$0" fake-expected unused 1 "expected diagnostic" "$reserved_status" \
    >/dev/null 2>&1; then
    echo "Expected-failure runner accepted reserved expected status: $reserved_status" >&2
    exit 1
  fi
done

echo "Expected-failure runner tests passed."
