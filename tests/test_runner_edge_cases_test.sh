#!/usr/bin/env bash

# waterwall.test_runner_edge_cases uses synthetic children to exercise report
# verdicts, shutdown, deadlines and private artifact ownership without a runtime.

set -euo pipefail
source "$(dirname "$(realpath "$0")")/support/shell/runner.lib.sh"

case "${WATERWALL_RUNNER_EDGE_CHILD:-}" in
  speedtest)
    [[ ../_shared -ef "$EXPECTED_SPEEDTEST_SHARED" ]]
    cmp server.crt ../_shared/server.crt
    cmp server.key ../_shared/server.key
    printf '%s\n' "$SPEED_OUTPUT"
    exit 0
    ;;
  packet)
    printf '%s\n' "$PACKET_REPORT" >packet-counter-report.txt
    exit 0
    ;;
  shutdown)
    mkdir log
    if [[ $SHUTDOWN_RESULT == overdue ]]; then sleep 0.5; fi
    echo "TesterClient: all 4 worker lines completed successfully" >log/network.log
    case "$SHUTDOWN_RESULT" in
      delayed) exec sleep 0.6 ;;
      overdue) exec sleep 0.8 ;;
      stuck) exec sleep 30 ;;
      *) exit "$SHUTDOWN_RESULT" ;;
    esac
    ;;
  probe)
    trap '' TERM
    exec sleep 30
    ;;
  expected)
    echo "expected diagnostic"
    exit 1
    ;;
esac

if [[ $# -lt 5 || $# -gt 6 ]]; then
  echo "usage: $0 <case-runner> <speedtest-runner> <probe-runner> <packet-runner> <case-run-dir-helper> [python3]" >&2
  exit 2
fi

case_runner=$1
speedtest_runner=$2
probe_runner=$3
packet_runner=$4
case_run_dir_helper=$5
python_path=${6:-python3}
script_path=$(realpath "$0")
test_root=$(mktemp -d "${TMPDIR:-/tmp}/waterwall-runner-edge-test-XXXXXX")
echo "Run artifacts: $test_root" >&2


cleanup() {
  local status=$?
  ww_test_finish_directory "$test_root" "$status"
  exit "$status"
}
trap cleanup EXIT

fixture_tests_dir="$test_root/tests"
case_dir="$fixture_tests_dir/cases/probe_case"
speedtest_dir="$fixture_tests_dir/speedtests/tls_case"
shared_dir="$fixture_tests_dir/speedtests/_shared"
mkdir -p "$case_dir" "$speedtest_dir" "$shared_dir"

cat >"$case_dir/probe.py" <<'PY'
import signal
import time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
time.sleep(30)
PY
printf '%s\n' 'stale certificate' >"$speedtest_dir/server.crt"
printf '%s\n' 'stale key' >"$speedtest_dir/server.key"
printf '%s\n' 'canonical certificate' >"$shared_dir/server.crt"
printf '%s\n' 'canonical key' >"$shared_dir/server.key"

check_runner() {
  local name=$1 expected=$2 status=0
  shift 2
  TMPDIR="$test_root" "$@" >"$test_root/$name.log" 2>&1 || status=$?
  if [[ $status -ne $expected ]]; then
    echo "$name returned $status instead of $expected." >&2
    cat "$test_root/$name.log" >&2
    exit 1
  fi
}

for result in 0 143 stuck; do
  expected=$result
  timeout=5
  if [[ $result == stuck ]]; then
    expected=124
    timeout=1
  fi
  WATERWALL_RUNNER_EDGE_CHILD=shutdown SHUTDOWN_RESULT=$result WATERWALL_TEST_REQUIRE_NATURAL_EXIT=1 \
    check_runner "shutdown-$result" "$expected" bash "$case_runner" "$script_path" "$case_dir" "$timeout"
done
# Cross a wall-clock second during a valid shutdown. An integer SECONDS
# deadline can expire less than half a second into this one-second allowance.
"$python_path" -c 'import time; time.sleep((0.7 - time.time()) % 1)'
WATERWALL_RUNNER_EDGE_CHILD=shutdown SHUTDOWN_RESULT=delayed WATERWALL_TEST_REQUIRE_NATURAL_EXIT=1 \
  check_runner shutdown-delayed 0 bash "$case_runner" "$script_path" "$case_dir" 1
# Neither phase takes a full second alone. The marker must not reset the clock.
WATERWALL_RUNNER_EDGE_CHILD=shutdown SHUTDOWN_RESULT=overdue WATERWALL_TEST_REQUIRE_NATURAL_EXIT=1 \
  check_runner shutdown-overdue 124 bash "$case_runner" "$script_path" "$case_dir" 1
WATERWALL_RUNNER_EDGE_CHILD=shutdown SHUTDOWN_RESULT=143 WATERWALL_TEST_REQUIRE_NATURAL_EXIT=0 \
  check_runner ordinary-transfer 0 bash "$case_runner" "$script_path" "$case_dir" 5

cat >"$speedtest_dir/config.json" <<'JSON'
{"nodes":[{"type":"SpeedTestClient","settings":{"json-summary":true,"direction":"bidirectional","verify-payload":true}}]}
JSON
summary='SpeedTestClient: json-summary {"success":true,"streams":1,"failed":0,"sent_bytes":8,"received_bytes":8,"lost_packets":0,"validation_errors":0,"verification_enabled":true}'
speedtest_tmp="$test_root/speedtest-tmp"
mkdir -p "$speedtest_tmp"
export EXPECTED_SPEEDTEST_SHARED="$shared_dir"
WATERWALL_TEST_KEEP_RUN_DIR='' \
  WATERWALL_RUNNER_EDGE_CHILD=speedtest \
  SPEED_OUTPUT="$summary" \
  TMPDIR="$speedtest_tmp" \
  bash "$speedtest_runner" "$script_path" "$speedtest_dir" 5 "$python_path"

[[ "$(<"$speedtest_dir/server.crt")" == 'stale certificate' && "$(<"$speedtest_dir/server.key")" == 'stale key' ]]
if compgen -G "$speedtest_tmp/waterwall-case-*" >/dev/null; then
  echo "Speedtest runner leaked its private run directory." >&2
  exit 1
fi

loss="${summary/lost_packets\":0/lost_packets\":1}"
for bad in '' "$summary"$'\n'"$summary" "$loss" "${summary/streams\":1/streams\":2}" \
    "${summary/verification_enabled\":true/verification_enabled\":false}" \
    "${summary/received_bytes\":8/received_bytes\":0}"; do
  WATERWALL_RUNNER_EDGE_CHILD=speedtest SPEED_OUTPUT="$bad" \
    check_runner bad-speed 1 bash "$speedtest_runner" "$script_path" "$speedtest_dir" 5 "$python_path"
done
WATERWALL_RUNNER_EDGE_CHILD=speedtest SPEED_OUTPUT="$loss" \
  check_runner udp-loss 0 bash "$speedtest_runner" "$script_path" "$speedtest_dir" 5 "$python_path" --allow-packet-loss

cat >"$case_dir/expected-report.txt" <<'REPORT'
received-total-packets: 6
198.51.100.0 | total | 6 | 6 | 0
| [####]
REPORT
packet=$'received-total-packets: 6\n198.51.100.0 | total | 6 | 6 | 0 | 0.00% | [####]'
WATERWALL_RUNNER_EDGE_CHILD=packet PACKET_REPORT="$packet" \
  check_runner good-packet 0 bash "$packet_runner" "$script_path" "$case_dir" 5 "$python_path"
for bad in "${packet/packets: 6/packets: 60}" "${packet/| 0 |/| 01 |}"; do
  WATERWALL_RUNNER_EDGE_CHILD=packet PACKET_REPORT="$bad" \
    check_runner bad-packet 1 bash "$packet_runner" "$script_path" "$case_dir" 5 "$python_path"
done

probe_tmp="$test_root/probe-tmp"
mkdir -p "$probe_tmp"
if TMPDIR="$probe_tmp" PYTHONOPTIMIZE=1 bash "$probe_runner" "$script_path" "$case_dir" 1 "$python_path" \
    >"$test_root/optimized.log" 2>&1 || compgen -G "$probe_tmp/waterwall-case-*" >/dev/null; then
  echo "Probe runner did not reject optimized Python before setup." >&2
  exit 1
fi

set +e
probe_output=$(
  WATERWALL_TEST_KEEP_RUN_DIR='' \
    WATERWALL_RUNNER_EDGE_CHILD=probe \
    TMPDIR="$probe_tmp" \
    bash "$probe_runner" "$script_path" "$case_dir" 1 "$python_path" 2>&1
)
probe_status=$?
set -e

if [[ $probe_status -ne 124 ]]; then
  echo "Probe runner returned $probe_status instead of timeout status 124." >&2
  printf '%s\n' "$probe_output" >&2
  exit 1
fi
if [[ "$probe_output" != *"Timed out after 1s waiting for probe completion."* ]]; then
  echo "Probe runner did not report its requested timeout." >&2
  printf '%s\n' "$probe_output" >&2
  exit 1
fi
if ! compgen -G "$probe_tmp/waterwall-case-*" >/dev/null; then
  echo "Probe runner removed its private run directory after timeout." >&2
  exit 1
fi

fake_bin="$test_root/fake-bin"
mkdir -p "$fake_bin"
ln -s "$script_path" "$fake_bin/mkdir"

assert_setup_failure_is_retained() {
  local label=$1
  local tmp_dir=$2
  shift 2

  mkdir -p "$tmp_dir"
  if WATERWALL_TEST_KEEP_RUN_DIR='' TMPDIR="$tmp_dir" PATH="$fake_bin:$PATH" "$@" >/dev/null 2>&1; then
    echo "$label unexpectedly succeeded with a failing mkdir." >&2
    exit 1
  fi

  if ! compgen -G "$tmp_dir/waterwall-case-*" >/dev/null; then
    echo "$label removed its private run directory after setup failure." >&2
    exit 1
  fi
}

assert_setup_failure_is_retained \
  "Case runner" "$test_root/case-setup-tmp" \
  bash "$case_runner" "$script_path" "$case_dir" 1
assert_setup_failure_is_retained \
  "Speedtest runner" "$test_root/speedtest-setup-tmp" \
  bash "$speedtest_runner" "$script_path" "$speedtest_dir" 1
assert_setup_failure_is_retained \
  "Probe runner" "$test_root/probe-setup-tmp" \
  bash "$probe_runner" "$script_path" "$case_dir" 1 "$python_path"
assert_setup_failure_is_retained \
  "Packet-analysis runner" "$test_root/packet-setup-tmp" \
  bash "$packet_runner" "$script_path" "$case_dir" 1

# The argument also ensures CTest fails if this helper is moved or omitted.
[[ -f "$case_run_dir_helper" ]]

for verdict in 0 7 77; do
  for keep in '' 1; do
    retention_tmp="$test_root/retention-$verdict-${keep:-default}"
    mkdir -p "$retention_tmp"
    set +e
    TMPDIR="$retention_tmp" WATERWALL_TEST_KEEP_RUN_DIR="$keep" \
      bash -c 'set -euo pipefail; source "$1";
        trap '\''status=$?; remove_case_run_dir "$status"; exit "$status"'\'' EXIT;
        prepare_case_run_dir "$2"; printf artifact >"$case_run_dir/result"; exit "$3"' \
        unused "$case_run_dir_helper" "$case_dir" "$verdict" >/dev/null 2>&1
    status=$?
    set -e
    [[ $status -eq $verdict ]]
    if [[ $verdict -ne 0 || "$keep" == 1 ]]; then
      compgen -G "$retention_tmp/waterwall-case-*" >/dev/null
    elif compgen -G "$retention_tmp/waterwall-case-*" >/dev/null; then
      echo "Successful shell run retained artifacts without an override." >&2
      exit 1
    fi
  done
done

# The wrapper owns cleanup until its status/diagnostic checks accept the failure.
expected_runner="$(dirname "$case_runner")/run_waterwall_expected_failure_case.sh"
for diagnostic in 'expected diagnostic' 'wrong diagnostic'; do
  expected_tmp="$test_root/expected-${diagnostic// /-}"
  mkdir -p "$expected_tmp"
  set +e
  WATERWALL_RUNNER_EDGE_CHILD=expected WATERWALL_TEST_KEEP_RUN_DIR='' TMPDIR="$expected_tmp" \
    bash "$expected_runner" "$case_runner" "$script_path" "$case_dir" 5 "$diagnostic" >/dev/null 2>&1
  status=$?
  set -e
  if [[ "$diagnostic" == 'expected diagnostic' ]]; then
    [[ $status -eq 0 ]]
    if compgen -G "$expected_tmp/waterwall-case-*" >/dev/null; then
      echo "Accepted expected failure retained artifacts as a failed run." >&2
      exit 1
    fi
  else
    [[ $status -ne 0 ]]
    compgen -G "$expected_tmp/waterwall-case-*" >/dev/null
  fi
done

echo "Test-runner edge-case tests passed."
