#!/usr/bin/env bash

# Shared run-directory helper for the Waterwall case runners.
# This file is meant to be sourced, not executed.
#
# Purpose:
# - treat tests/cases/<name> as read-only input and run each test in its own
#   private directory outside the repository
# - keep generated artifacts (core.json, stdout.log, log/) out of the source tree
# - let tests that share a case directory run concurrently without fighting over
#   the same generated files
#
# The run directory mirrors the layout of the real tests tree:
#
#   <run-root>/tests/<group>/<case>   <- writable copy of the case under test
#   <run-root>/tests/<group>/<other>  -> symlink to the real sibling case
#   <run-root>/tests/<file>           -> symlink to the real tests/ entry
#
# Mirroring rather than flattening keeps every upward reference working: config
# entries such as "../tls_roundtrip/server.crt" and probe scripts that load a
# shared module through Path(__file__).resolve().parents[2] both still resolve.
#
# Usage:
#   source "$(dirname "$0")/case_run_dir.lib.sh"
#   trap 'status=$?; remove_case_run_dir "$status"; exit "$status"' EXIT
#   prepare_case_run_dir "$case_dir"
#   run_dir=$case_run_dir
#   # replace the early trap with the runner's full cleanup trap after setup
#
# prepare_case_run_dir publishes its result through case_run_dir rather than
# stdout on purpose: command substitution would run it in a subshell and the
# run root needed for cleanup would never reach the caller.
#
# The early trap must be installed before prepare_case_run_dir: setup failures
# after mktemp retain diagnostics. Cleanup receives the enclosing verdict, not
# the status of its last kill/wait command. Failures, skips and interruptions
# retain artifacts; successes remove them unless WATERWALL_TEST_KEEP_RUN_DIR=1.

case_run_root=""
case_run_dir=""

# Pass each level to ln as a batch. Keep the selected directory real so
# the runner never writes through a symlink to its original inputs.
ww_test_link_siblings() {
  local source_dir=$1 excluded=$2 destination=$3 entry
  local -a siblings=()
  for entry in "$source_dir"/*; do
    if [[ "$entry" != "$excluded" ]]; then
      siblings+=("$entry")
    fi
  done
  if (( ${#siblings[@]} )); then
    ln -s -- "${siblings[@]}" "$destination/"
  fi
}

prepare_case_run_dir() {
  local case_dir
  local case_name
  local group_dir
  local group_name
  local tests_dir
  local run_tests_dir
  local run_group_dir
  local run_dir

  case_dir=$(realpath "$1")
  case_name=$(basename "$case_dir")
  group_dir=$(dirname "$case_dir")
  group_name=$(basename "$group_dir")
  tests_dir=$(dirname "$group_dir")

  case_run_root=$(mktemp -d "${TMPDIR:-/tmp}/waterwall-case-XXXXXX")
  echo "Run artifacts: $case_run_root" >&2
  # An expected-failure wrapper owns the final verdict. This explicit receipt
  # transfers directory cleanup to it, including partially completed setup.
  if [[ -n "${WATERWALL_TEST_RUN_ROOT_FILE:-}" ]]; then
    printf '%s\n' "$case_run_root" >"$WATERWALL_TEST_RUN_ROOT_FILE"
  fi
  run_tests_dir="$case_run_root/$(basename "$tests_dir")"
  run_group_dir="$run_tests_dir/$group_name"
  run_dir="$run_group_dir/$case_name"
  mkdir -p "$run_group_dir"

  ww_test_link_siblings "$tests_dir" "$group_dir" "$run_tests_dir"
  ww_test_link_siblings "$group_dir" "$case_dir" "$run_group_dir"
  cp -R "$case_dir" "$run_dir"

  # A dirty source tree must not leak into the run: drop anything an older
  # in-place run may have left behind so log greps only see this run's output.
  rm -rf "$run_dir/core.json" "$run_dir/stdout.log" "$run_dir/log"

  # The sourcing runner reads this output variable after setup returns.
  # shellcheck disable=SC2034
  case_run_dir=$run_dir
  export WATERWALL_TEST_SUPPORT_DIR="$tests_dir/support/python"
}

remove_case_run_dir() {
  local status=${1:-$?}
  if [[ -z "$case_run_root" ]]; then
    return 0
  fi

  if [[ -n "${WATERWALL_TEST_RUN_ROOT_FILE:-}" ]]; then
    # The enclosing expected-failure runner now owns this root.
    case_run_root=""
    return 0
  fi
  if [[ "$status" -ne 0 ]]; then
    echo "Retained run directory (status=$status): $case_run_root" >&2
    case_run_root=""
    return 0
  fi

  case "${WATERWALL_TEST_KEEP_RUN_DIR:-}" in
    1|true|TRUE|True|yes|YES|Yes|on|ON|On)
      echo "Keeping run directory: $case_run_root" >&2
      ;;
    *)
      rm -rf "$case_run_root"
      ;;
  esac

  case_run_root=""
}
