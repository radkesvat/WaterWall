# Test registration and execution

[TestHelpers.cmake](TestHelpers.cmake) captures absolute test/unit/support roots
at its definition site. Included fragments do not change
`CMAKE_CURRENT_SOURCE_DIR`. Both the Linux subtree and root platform entries
use the same functions; registration remains explicit CMake, with no source
wildcards or second registry.

`waterwall_add_native_executable` accepts explicit `SOURCES`, optional private
`INCLUDES`, `LIBRARIES`, `DEFINITIONS`, `EXCLUDE_FROM_ALL`, and opt-in `SUPPORT`.
`waterwall_register_native_test` registers an existing target with labels,
an optional execution `TIMEOUT` (default 120 seconds), selected `AGGREGATE`,
and `SOURCE_DIR` (default `CMAKE_SOURCE_DIR`). Standalone fixture projects pass
the repository root explicitly when their project root differs. The fixture
input root remains the captured native-test root. `waterwall_native_aggregate`
attaches a target once. The established `add_waterwall_unit_test` positional
interface selects the Linux aggregate. Portable/platform entries choose their
existing aggregate explicitly. Ordinary creation does not hide special build
properties: keep linker wraps, implementation substitutions, no-splice
variants, PCH/Unity exclusions, sanitizer flags and dependencies beside targets.

Use `NETWORK_NAMESPACE` for native socket peers. For a host tool inspecting
a target artifact, pass `EXECUTABLE` and `ARGUMENTS` and let the runner build
the target under its lock. Keep `BUILD_TIMEOUT` separate from the execution
allowance. Use `SKIP_CODE 77` for a genuine prerequisite skip. Pass paths to
auto-built artifacts as separate `$<TARGET_FILE_DIR:...>` and
`$<TARGET_FILE_NAME:...>` expressions. A whole target-file expression can make
CTest require the file to exist before the runner gets to build it.

`native/` holds subsystem/family registrations, included in dependency order by
[unittests/CMakeLists.txt](../unittests/CMakeLists.txt). Root-only registrations
live in `native/platform.cmake`. Public portable/Windows and hard-abort entry
files remain under `unittests/` for their existing callers. `integration/`
holds explicit case families and [Helpers.cmake](integration/Helpers.cmake),
which retain namespace, prerequisite, marker and serial benchmark policies.
[tests/CMakeLists.txt](../CMakeLists.txt) owns configuration, global check
targets and includes. Put a new case with its subsystem, such as DNS in
`integration/dns.cmake` and TUN cases in `integration/devices.cmake`.
Use the production support lane for configuration-independent harness checks.

Use `add_waterwall_host_port_lock` with `add_waterwall_isolated_test` when
only loopback ports collide. DNS transport, framed TCP and HTTP proxy client
fixtures use this rule. Keep unconditional resource locks for shared files,
devices and other resources that survive network isolation.

[NativeRun.cmake](NativeRun.cmake) owns portable build/run locking, distinct
build/child capture, private CWDs and failure retention. The public native
runner and special abort/DNS controllers compose that boundary without nested
lock acquisition. Do not replace the exact-exit abort verdict with a signal or
turn missing prerequisites into success.

The prebuilt native CI path requires every selected fixture to have an
aggregate build dependency. `WATERWALL_CI_PREBUILT_DIR` identifies that
absolute tree for one invocation. Preserve local auto-build, the cooperative
lock and the per-test resource locks when changing registrations.

Use `ctest --test-dir build/linux -C Release --show-only=json-v1` for the
complete production list, including speed and stress. Inspect the two unit
presets separately. When moving a registration, compare names, commands,
environment, labels, timeouts, skip conditions, fixtures and locks. Check
the build dependencies and feature conditions in CMake.
The [main workflow](../README.md) and [support contracts](../support/README.md)
explain authoring and execution.
