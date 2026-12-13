#!/usr/bin/env bash

# CTest roundtrips require a TesterClient success marker and exit 0 or 143.
# WATERWALL_TEST_REQUIRE_NATURAL_EXIT=1 also requires unassisted exit 0 before
# the original case deadline, as in waterwall.shutdown_production_sequence.

set -euo pipefail
shopt -s nullglob

readonly TESTER_SUCCESS_REGEX='TesterClient: all [0-9]+ worker lines completed successfully'
readonly DEFAULT_TEST_WORKERS=4
readonly TEST_RAM_PROFILE='client'
readonly DEFAULT_SUCCESS_EXIT_GRACE_SECONDS=0.5
readonly SUCCESS_EXIT_GRACE_POLL_SECONDS=0.05
readonly SIGTERM_EXIT_STATUS=$((128 + 15))
readonly TEST_TIMEOUT_EXIT_STATUS=124
readonly TEST_RUNNER_FAILURE_EXIT_STATUS=125

if [[ $# -lt 3 ]]; then
  echo "usage: $0 <waterwall-binary> <case-dir> <timeout-seconds>" >&2
  exit 2
fi

binary_path=$(realpath "$1")
case_dir=$(realpath "$2")
timeout_seconds=$3
require_natural_exit=${WATERWALL_TEST_REQUIRE_NATURAL_EXIT:-0}
if [[ $require_natural_exit != 0 && $require_natural_exit != 1 ]]; then
  echo "WATERWALL_TEST_REQUIRE_NATURAL_EXIT must be 0 or 1." >&2
  exit 2
fi

source "$(dirname "$(realpath "$0")")/case_run_dir.lib.sh"
source "$(dirname "$(realpath "$0")")/support/shell/runner.lib.sh"

trap 'status=$?; remove_case_run_dir "$status"; exit "$status"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
prepare_case_run_dir "$case_dir"
run_dir=$case_run_dir
generated_core_json="$run_dir/core.json"
success_exit_grace_seconds=${WATERWALL_TEST_SUCCESS_EXIT_GRACE_SECONDS:-$DEFAULT_SUCCESS_EXIT_GRACE_SECONDS}
pid=""
success_seen=0

calculate_success_exit_grace_checks() {
  local seconds=$1

  awk -v seconds="$seconds" -v interval="$SUCCESS_EXIT_GRACE_POLL_SECONDS" '
    BEGIN {
      if (seconds !~ /^[0-9]+([.][0-9]+)?$/) {
        exit 1
      }

      printf "%d\n", int((seconds / interval) + 0.999999)
    }
  '
}

if [[ $require_natural_exit == 0 ]] && ! success_exit_grace_checks=$(calculate_success_exit_grace_checks "$success_exit_grace_seconds"); then
  echo "Invalid WATERWALL_TEST_SUCCESS_EXIT_GRACE_SECONDS: expected a non-negative number, got '$success_exit_grace_seconds'" >&2
  exit 2
fi

dump_logs() {
  ww_test_dump_logs "$run_dir/stdout.log" "$run_dir"/log/internal*.log "$run_dir"/log/core*.log "$run_dir"/log/network*.log "$run_dir"/log/dns*.log
}

show_stdout_on_success() {
  ww_test_show_stdout_on_success
}

finish_success() {
  if show_stdout_on_success; then
    dump_logs
  fi

  exit 0
}

finish_after_success_exit_status() {
  local status=$1

  if [[ $status -eq 0 || ($require_natural_exit == 0 && $status -eq $SIGTERM_EXIT_STATUS) ]]; then
    finish_success
  fi

  echo "Waterwall exited after the success marker with non-zero status=$status." >&2
  dump_logs
  exit "$status"
}

# Linux reports monotonic boot time with two fractional digits. Read it
# directly so an integer wall-clock tick cannot cut a short timeout in half.
read_clock() {
  local uptime
  read -r uptime _ < /proc/uptime
  now_cs=$((10#${uptime/./}))
}

wait_for_success_graceful_exit() {
  local i
  local status

  for ((i = 0; i < success_exit_grace_checks; i++)); do
    if ! kill -0 "$pid" 2>/dev/null; then
      set +e
      wait "$pid"
      status=$?
      set -e
      pid=""
      finish_after_success_exit_status "$status"
    fi

    sleep "$SUCCESS_EXIT_GRACE_POLL_SECONDS"
  done
}

cleanup() {
  local cleanup_status=$?
  if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
    ww_test_stop_child "$pid" || true
  fi

  # The run directory is a private copy, so files Waterwall mutates in place
  # (users.json and its backup) die with it and never touch the case directory.
  remove_case_run_dir "$cleanup_status"
  exit "$cleanup_status"
}

trap cleanup EXIT

test_workers=$DEFAULT_TEST_WORKERS
if [[ -f "$run_dir/workers.txt" ]]; then
  test_workers=$(tr -d '[:space:]' < "$run_dir/workers.txt")
  if [[ ! "$test_workers" =~ ^[1-9][0-9]*$ ]]; then
    echo "Invalid workers.txt in case directory: expected a positive integer, got '$test_workers'" >&2
    exit 2
  fi
fi

test_splice=${WATERWALL_TEST_SPLICE:-true}
if [[ "$test_splice" != true && "$test_splice" != false ]]; then
  echo "Invalid WATERWALL_TEST_SPLICE: expected true or false" >&2
  exit 2
fi

ww_test_write_core "$generated_core_json" "$test_workers" "$TEST_RAM_PROFILE" true "$test_splice"

read_clock
deadline_cs=$((now_cs + timeout_seconds * 100))
(
  cd "$run_dir"
  exec "$binary_path" >stdout.log 2>&1
) &
pid=$!

while true; do
  if (( ! success_seen )) && grep -Eq "$TESTER_SUCCESS_REGEX" "$run_dir"/log/network*.log /dev/null 2>/dev/null; then
    success_seen=1
  fi

  # A late exit must not win merely because it happened between polls.
  read_clock
  if (( now_cs >= deadline_cs )); then
    if (( success_seen )); then
      echo "Timed out after ${timeout_seconds}s waiting for Waterwall to exit after tester success." >&2
    else
      echo "Timed out after ${timeout_seconds}s waiting for tester success marker matching: $TESTER_SUCCESS_REGEX" >&2
    fi
    dump_logs
    exit "$TEST_TIMEOUT_EXIT_STATUS"
  fi
  if (( success_seen && ! require_natural_exit )); then break; fi

  if ! kill -0 "$pid" 2>/dev/null; then
    set +e
    wait "$pid"
    status=$?
    set -e
    pid=""

    # The marker can arrive between the first grep and process exit.
    if (( success_seen )) || grep -Eq "$TESTER_SUCCESS_REGEX" "$run_dir"/log/network*.log /dev/null 2>/dev/null; then
      finish_after_success_exit_status "$status"
    fi

    echo "Waterwall exited before the expected success marker was observed (exit=$status)." >&2
    dump_logs
    if [[ $status -eq 0 ]]; then
      # Distinguish a clean but semantically incomplete run from Waterwall's
      # own failure status so expected-failure tests cannot accept it.
      exit "$TEST_RUNNER_FAILURE_EXIT_STATUS"
    fi
    exit "$status"
  fi

  # Poll more closely at the end so we can observe a timely exit.
  if (( deadline_cs - now_cs <= 25 )); then
    sleep 0.01
  else
    sleep 0.2
  fi
done

wait_for_success_graceful_exit

set +e
ww_test_stop_child "$pid"
status=$?
set -e
pid=""

finish_after_success_exit_status "$status"
