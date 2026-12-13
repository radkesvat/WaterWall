#!/usr/bin/env bash
# CMake 3.25 script mode cannot return the child's skip status. Only forward
# a successful runner's receipt. Build errors, timeouts and crashes still fail.
set -euo pipefail
cmake=$1
shift
receipt=$(mktemp "${TMPDIR:-/tmp}/waterwall-native-result.XXXXXXXX")
trap 'rm -f -- "$receipt"' EXIT
"$cmake" "-DUNIT_TEST_RESULT_FILE=$receipt" "$@" || exit 1
read -r status < "$receipt"
exit "$status"
