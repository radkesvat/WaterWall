#!/usr/bin/env bash

# Covers: namespace wrapper command/loopback behavior, non-root mapping, fixed-port concurrent
# isolation and unavailable-tool diagnostics. Setup: real/fake wrapper commands and private
# readiness receipts. Limits: unavailable host namespaces remain explicit. CTest: namespace
# wrapper harness registration.


# Harness test for run_in_network_namespace.sh

set -euo pipefail
source "$(dirname "$(realpath "$0")")/support/shell/runner.lib.sh"

if [[ $# -ne 2 ]]; then
  echo "usage: $0 <wrapper-script> <python3>" >&2
  exit 2
fi

wrapper_script=$(realpath "$1")
python_bin=$(realpath "$2")
ww_test_require_python_assertions "$python_bin"

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "Skipping network namespace test on non-Linux platform."
  exit 77
fi

tmp_dir=$(mktemp -d)
echo "Run artifacts: $tmp_dir" >&2
trap 'status=$?; ww_test_finish_directory "$tmp_dir" "$status"; exit "$status"' EXIT

# An ineffective unshare and direct calls outside the private namespace must
# fail before even attempting network setup or cleanup. Never use real tools.
tests_dir=$(dirname "$wrapper_script")
mkdir "$tmp_dir/bin"
cat >"$tmp_dir/bin/ip" <<'STUB'
#!/usr/bin/env bash
echo "$*" >>"$NETWORK_COMMANDS"
exit 1
STUB
cat >"$tmp_dir/bin/unshare" <<'STUB'
#!/usr/bin/env bash
while [[ $# -gt 0 && $1 != -- ]]; do shift; done
shift
exec "$@"
STUB
chmod +x "$tmp_dir/bin/"*
expect_refused() {
  local status=0
  "$@" >"$tmp_dir/refusal.log" 2>&1 || status=$?
  if [[ $status != 1 || -e $NETWORK_COMMANDS ]]; then
    echo "FAIL: expected namespace refusal before network changes for $*" >&2
    exit 1
  fi
}
parent_network_namespace=$(readlink /proc/self/ns/net)
(
  export PATH="$tmp_dir/bin:$PATH" NETWORK_COMMANDS="$tmp_dir/network-commands"
  export WATERWALL_IP="$tmp_dir/bin/ip" WATERWALL_UNSHARE="$tmp_dir/bin/unshare"
  expect_refused "$wrapper_script" /bin/true
  export WATERWALL_IPTABLES_NETNS_INNER=1 WATERWALL_REAL_IPTABLES="$WATERWALL_IP" WATERWALL_REAL_IP6TABLES="$WATERWALL_IP"
  for marker in "" "$parent_network_namespace"; do
    unset WATERWALL_TEST_PARENT_NETNS
    if [[ -n "$marker" ]]; then export WATERWALL_TEST_PARENT_NETNS=$marker; fi
    expect_refused bash "$tests_dir/run_waterwall_privileged_probe_case.sh" \
      /bin/true "$tests_dir/cases/tundevice_write_mtu" 1 "$python_bin"
    expect_refused bash "$tests_dir/cases/tundevice_gso_live/run.sh" \
      /bin/true "$tests_dir/cases/tundevice_gso_live" "$python_bin"
    expect_refused bash "$tests_dir/run_iptables_crash_recovery_test.sh" /bin/true "$python_bin"
  done
)

# 1. Reject empty command with exit status 2
set +e
"$wrapper_script" >/dev/null 2>&1
status=$?
set -e
if [[ $status -ne 2 ]]; then
  echo "FAIL: Expected exit status 2 on empty invocation, got $status" >&2
  exit 1
fi

# 2. Child exit status is returned unchanged
for test_exit in 0 7 42 123; do
  set +e
  "$wrapper_script" bash -c "exit $test_exit"
  status=$?
  set -e
  if [[ $status -ne $test_exit ]]; then
    echo "FAIL: Expected exit status $test_exit, got $status" >&2
    exit 1
  fi
done

# The wrapper publishes its caller's namespace without inspecting host PID 1.
# A stale marker from an outer wrapper must not bypass the isolation check.
WATERWALL_TEST_PARENT_NETNS=stale "$wrapper_script" "$python_bin" -c '
import os, sys
assert os.environ["WATERWALL_TEST_PARENT_NETNS"] == sys.argv[1]
assert os.readlink("/proc/self/ns/net") != sys.argv[1]
' "$parent_network_namespace"

# 3. Root callers retain their user namespace so runner-owned workspace paths
# remain accessible from the isolated network namespace.
if ((EUID == 0)); then
  parent_user_namespace=$(readlink /proc/self/ns/user)
  child_user_namespace=$("$wrapper_script" "$python_bin" -c '
import os
print(os.readlink("/proc/self/ns/user"))
')

  if [[ "$child_user_namespace" != "$parent_user_namespace" ]]; then
    echo "FAIL: Root caller unexpectedly entered a nested user namespace" >&2
    exit 1
  fi
fi

# 4. Arguments containing spaces remain separate and intact
out=$("$wrapper_script" "$python_bin" -c '
import sys
assert len(sys.argv) == 4, f"expected 4 argv items, got {len(sys.argv)}: {sys.argv}"
assert sys.argv[1] == "first argument with spaces", sys.argv[1]
assert sys.argv[2] == "second   argument", sys.argv[2]
assert sys.argv[3] == "third\nwith\nnewlines", sys.argv[3]
print("args_ok")
' "first argument with spaces" "second   argument" $'third\nwith\nnewlines')

if [[ "$out" != "args_ok" ]]; then
  echo "FAIL: Argument handling failed: $out" >&2
  exit 1
fi

# 5. Loopback is usable and both IPv4 and IPv6 sockets can bind
"$wrapper_script" "$python_bin" -c '
import socket
# IPv4 TCP bind & connect
s4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s4.bind(("127.0.0.1", 0))
port4 = s4.getsockname()[1]
s4.listen(1)
c4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
c4.connect(("127.0.0.1", port4))
conn4, _ = s4.accept()
c4.sendall(b"ping4")
received4 = conn4.recv(5)
assert received4 == b"ping4"
c4.close()
conn4.close()
s4.close()

# IPv6 TCP bind & connect (if IPv6 supported in kernel)
try:
    s6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s6.bind(("::1", 0))
    port6 = s6.getsockname()[1]
    s6.listen(1)
    c6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    c6.connect(("::1", port6))
    conn6, _ = s6.accept()
    c6.sendall(b"ping6")
    received6 = conn6.recv(5)
    assert received6 == b"ping6"
    c6.close()
    conn6.close()
    s6.close()
except OSError:
    pass # IPv6 disabled in container/kernel is tolerated
'

# 6. Two concurrent wrappers can bind the same fixed port without collision
test_port=47891
ready1="$tmp_dir/ready1"
ready2="$tmp_dir/ready2"
done1="$tmp_dir/done1"
done2="$tmp_dir/done2"

"$wrapper_script" "$python_bin" -c "
import socket, time, os, pathlib
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
s.bind(('127.0.0.1', $test_port))
s.listen(1)
pathlib.Path('$ready1').touch()
for _ in range(50):
    if os.path.exists('$ready2'):
        break
    time.sleep(0.05)
assert os.path.exists('$ready2'), 'peer wrapper did not become ready'
time.sleep(0.2)
s.close()
pathlib.Path('$done1').touch()
" &
pid1=$!

"$wrapper_script" "$python_bin" -c "
import socket, time, os, pathlib
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
s.bind(('127.0.0.1', $test_port))
s.listen(1)
pathlib.Path('$ready2').touch()
for _ in range(50):
    if os.path.exists('$ready1'):
        break
    time.sleep(0.05)
assert os.path.exists('$ready1'), 'peer wrapper did not become ready'
time.sleep(0.2)
s.close()
pathlib.Path('$done2').touch()
" &
pid2=$!

wait "$pid1"
wait "$pid2"

if [[ ! -f "$done1" || ! -f "$done2" ]]; then
  echo "FAIL: Concurrent fixed-port bind in separate namespaces failed" >&2
  exit 1
fi

echo "run_in_network_namespace tests passed."
