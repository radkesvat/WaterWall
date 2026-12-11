/*
 * Covers: Linux Capture firewall command construction, lifecycle and sysctl settings.
 * Setup: The process-runner wrap records argv and deadlines and injects command results
 * and raw-table listings. Protocol-filter cases attach generated cBPF to local datagram sockets.
 * Cases: Q=3 shared trees, guarded admission, goto/leaf order, actual queue IDs, queue selection,
 * operation-class failure matrices, reconciliation barriers, reader failure, protocol exclusions and sysctl policy.
 * Checks: Exact predicates and ordering, exclusion of stale queues, preservation of unresolved
 * ownership and continued reader service during supervised commands.
 * Limits: The kernel firewall and packet throughput are exercised separately.
 * CTest: waterwall.capture_linux_command_unit
 */

#include "devices/capture/capture_linux_internal.h"
#include "devices/capture/capture_linux_rules.h"

#include "test_assert.h"

#define require(condition, message)             TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)
#define requireEqStr(actual, expected, message) TEST_EQUAL_TEXT(TEST_FAILURE_EXIT, actual, expected, message)
#include "wwapi.h"
#include <linux/filter.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>

enum
{
    kMaxRecordedCalls = 256,
    kMaxRecordedArgs  = 40,
    kMaxArgLength     = kCaptureLinuxSteeringFilterSize,
    // Capture's own policy constants, duplicated here so the test fails if the
    // production values drift without anyone noticing.
    kExpectedTimeoutMs                = 7000,
    kExpectedGraceMs                  = 250,
    kExpectedMutationMaxOutputBytes   = 64 * 1024,
    kExpectedInspectionMaxOutputBytes = 1024 * 1024
};

typedef enum fake_outcome_e
{
    kFakeOutcomeSuccess = 0,
    kFakeOutcomeNonzeroExit,
    kFakeOutcomeSignaled,
    kFakeOutcomeTimeout,
    kFakeOutcomeSpawnFailure,
    kFakeOutcomeOutputTooLarge
} fake_outcome_t;

typedef struct recorded_call_s
{
    char                   file[kMaxArgLength];
    char                   argv[kMaxRecordedArgs][kMaxArgLength];
    size_t                 argc;
    proc_command_options_t options;
} recorded_call_t;

static recorded_call_t recorded_calls[kMaxRecordedCalls];
static size_t          recorded_call_count  = 0;
static size_t          dropped_result_count = 0;

// Outcome starts at `fail_from_call`; fail_once confines it to that call.
static fake_outcome_t fake_outcome   = kFakeOutcomeSuccess;
static size_t         fail_from_call = SIZE_MAX;
static bool           fail_once;
static const char    *fake_success_output;
static const char    *fake_raw_output;
static size_t         fake_success_output_len;
static bool           fake_reader_operational   = true;
static size_t         reader_failure_after_call = SIZE_MAX;

bool __wrap_procRunArgvWithDeadline(const char *file, const char *const argv[], const proc_command_options_t *options,
                                    proc_command_result_t *out);
void __real_procCommandResultDrop(proc_command_result_t *out);
void __wrap_procCommandResultDrop(proc_command_result_t *out);
bool __wrap_capturedeviceReaderOperational(capture_device_t *cdev);

bool __wrap_capturedeviceReaderOperational(capture_device_t *cdev)
{
    require(cdev != NULL, "reader operational check lost its device");
    return fake_reader_operational;
}

static bool completeSuccessfulCommand(proc_command_result_t *out, bool raw_table)
{
    out->exit_code = 0;
    const char *output = raw_table && fake_raw_output != NULL ? fake_raw_output : fake_success_output;
    if (output != NULL)
    {
        const size_t length = output == fake_success_output ? fake_success_output_len : stringLength(output);
        out->output         = memoryAllocate(length + 1U);
        memoryCopy(out->output, output, length);
        out->output[length] = '\0';
        out->output_len     = length;
    }
    return true;
}

bool __wrap_procRunArgvWithDeadline(const char *file, const char *const argv[], const proc_command_options_t *options,
                                    proc_command_result_t *out)
{
    require(file != NULL && argv != NULL && options != NULL && out != NULL,
            "Capture must pass a complete request to the process runner");
    require(recorded_call_count < kMaxRecordedCalls, "too many recorded command calls");

    recorded_call_t *call = &recorded_calls[recorded_call_count];
    memset(call, 0, sizeof(*call));
    require(snprintf(call->file, sizeof(call->file), "%s", file) < (int) sizeof(call->file),
            "recorded command executable was truncated");
    call->options = *options;
    while (argv[call->argc] != NULL)
    {
        require(call->argc < kMaxRecordedArgs, "too many recorded command arguments");
        require(snprintf(call->argv[call->argc], sizeof(call->argv[call->argc]), "%s", argv[call->argc]) <
                    (int) sizeof(call->argv[call->argc]),
                "recorded command argument was truncated");
        ++call->argc;
    }

    const bool   raw_table  = call->argc > 5 && strcmp(argv[4], "raw") == 0 && strcmp(argv[5], "-S") == 0;
    const size_t call_index = recorded_call_count++;
    if (recorded_call_count >= reader_failure_after_call)
    {
        fake_reader_operational = false;
    }

    memset(out, 0, sizeof(*out));
    out->exit_code = -1;

    if (call_index < fail_from_call || (fail_once && call_index > fail_from_call))
    {
        return completeSuccessfulCommand(out, raw_table);
    }

    switch (fake_outcome)
    {
    case kFakeOutcomeNonzeroExit:
        out->exit_code = 1;
        return false;
    case kFakeOutcomeSignaled:
        out->exit_code = 128 + SIGTERM;
        return false;
    case kFakeOutcomeTimeout:
        out->timed_out = true;
        return false;
    case kFakeOutcomeSpawnFailure:
        out->spawn_failed = true;
        return false;
    case kFakeOutcomeOutputTooLarge:
        out->output_too_large = true;
        return false;
    case kFakeOutcomeSuccess:
    default:
        return completeSuccessfulCommand(out, raw_table);
    }
}

// Counting wrapper proving every result Capture receives is dropped exactly once.
void __wrap_procCommandResultDrop(proc_command_result_t *out)
{
    if (out != NULL)
    {
        ++dropped_result_count;
    }
    __real_procCommandResultDrop(out);
}

static void resetRecording(fake_outcome_t outcome, size_t first_failing_call)
{
    recorded_call_count       = 0;
    dropped_result_count      = 0;
    fake_outcome              = outcome;
    fail_from_call            = first_failing_call;
    fail_once                 = false;
    fake_success_output       = NULL;
    fake_raw_output           = NULL;
    fake_success_output_len   = 0;
    fake_reader_operational   = true;
    reader_failure_after_call = SIZE_MAX;
}

static void requireMutationOptions(const recorded_call_t *call, const char *message)
{
    require(call->options.timeout_ms == kExpectedTimeoutMs, message);
    require(call->options.terminate_grace_ms == kExpectedGraceMs, message);
    require(call->options.max_output_bytes == kExpectedMutationMaxOutputBytes, message);
}

static void requireInspectionOptions(const recorded_call_t *call, const char *message)
{
    require(call->options.timeout_ms == kExpectedTimeoutMs, message);
    require(call->options.terminate_grace_ms == kExpectedGraceMs, message);
    require(call->options.max_output_bytes == kExpectedInspectionMaxOutputBytes, message);
}

static const char kPrivateChain[] = "WWCAP_1234567890ABCDEF";

static void requireIptablesArgv(const recorded_call_t *call, const char *operation, const char *chain, const char *cidr,
                                const char *queue_number, const char *rule_comment)
{
    const char *const expected[] = {"iptables",   "-w",
                                    "5",          "-t",
                                    "raw",        operation,
                                    chain,        "-s",
                                    cidr,         "-m",
                                    "addrtype",   "--dst-type",
                                    "LOCAL",      "-m",
                                    "comment",    "--comment",
                                    rule_comment, "-j",
                                    "NFQUEUE",    "--queue-num",
                                    queue_number, "--queue-bypass"};
    requireEqStr(call->file, "iptables", "iptables must be executed directly");
    require(call->argc == ARRAY_SIZE(expected), "capture rule argument count mismatch");
    for (size_t i = 0; i < ARRAY_SIZE(expected); ++i)
        requireEqStr(
            call->argv[i], expected[i], "capture rule must use its selected raw chain and local-unicast scope");
}

// Nothing Capture runs may be handed to a shell: neither the executable nor any
// argument may be a shell or a reconstructed command string.
static void requireNoShellInvocation(void)
{
    for (size_t i = 0; i < recorded_call_count; ++i)
    {
        const recorded_call_t *call = &recorded_calls[i];
        require(strstr(call->file, "/bin/sh") == NULL && strcmp(call->file, "sh") != 0,
                "Capture must never execute a shell");
        for (size_t a = 0; a < call->argc; ++a)
        {
            require(strcmp(call->argv[a], "-c") != 0, "Capture must never pass a shell command string");
        }
    }
}

static void testInsertBuildsExactArgv(void)
{
    resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
    require(capturedeviceRunIptablesQueueRule("-I", kPrivateChain, "10.0.0.0/8", 7, "WWCAP_TEST_INSERT", "") ==
                kCapturedeviceCommandOk,
            "a clean iptables insertion must succeed");
    require(recorded_call_count == 1, "insertion must run exactly one command");
    requireIptablesArgv(&recorded_calls[0], "-I", kPrivateChain, "10.0.0.0/8", "7", "WWCAP_TEST_INSERT");
    requireMutationOptions(&recorded_calls[0],
                           "insertion must use Capture's configured deadline, grace, and mutation output cap");
    requireNoShellInvocation();
    require(dropped_result_count == 1, "insertion must drop its command result exactly once");
}

static void testDeleteBuildsExactArgv(void)
{
    resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
    require(capturedeviceRunIptablesQueueRule("-D", kPrivateChain, "192.168.1.0/24", 12, "WWCAP_TEST_DELETE", "") ==
                kCapturedeviceCommandOk,
            "a clean iptables deletion must succeed");
    require(recorded_call_count == 1, "deletion must run exactly one command");
    requireIptablesArgv(&recorded_calls[0], "-D", kPrivateChain, "192.168.1.0/24", "12", "WWCAP_TEST_DELETE");
    requireMutationOptions(&recorded_calls[0], "deletion must use the same wait and deadline policy as insertion");
    requireNoShellInvocation();
    require(dropped_result_count == 1, "deletion must drop its command result exactly once");
}

static void testQueueInspectionUsesWholeRawTable(void)
{
    resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
    fake_success_output     = "-P PREROUTING ACCEPT\n";
    fake_success_output_len = strlen(fake_success_output);
    char *rules             = NULL;
    require(capturedeviceReadIptablesRawRules(&rules) == kCapturedeviceCommandOk, "early queue rule inspection failed");
    requireEqStr(rules, fake_success_output, "early queue inspection lost its snapshot");
    memoryFree(rules);

    const char *const expected[] = {"iptables", "-w", "5", "-t", "raw", "-S"};
    require(recorded_call_count == 1, "early queue inspection must issue exactly one command");
    require(recorded_calls[0].argc == sizeof(expected) / sizeof(expected[0]),
            "early queue inspection argument count mismatch");
    for (size_t i = 0; i < recorded_calls[0].argc; ++i)
    {
        requireEqStr(recorded_calls[0].argv[i], expected[i], "early queue inspection queried the wrong chain/table");
    }
    requireInspectionOptions(&recorded_calls[0], "early queue inspection used the wrong command bounds");
    require(dropped_result_count == 1, "early queue inspection leaked its command result");

    resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
    rules = NULL;
    require(capturedeviceReadIptablesRawRules(&rules) == kCapturedeviceCommandFailed && rules == NULL,
            "early queue inspection must reject a lost snapshot");
}

static void testIptablesTimeoutIsDistinctFromNonzeroExit(void)
{
    resetRecording(kFakeOutcomeNonzeroExit, 0);
    require(capturedeviceRunIptablesQueueRule("-D", kPrivateChain, "10.0.0.0/8", 1, "WWCAP_TEST_STATUS", "") ==
                kCapturedeviceCommandFailed,
            "a nonzero iptables exit must report a plain command failure");
    require(dropped_result_count == 1, "a failed command must still drop its result exactly once");

    resetRecording(kFakeOutcomeTimeout, 0);
    require(capturedeviceRunIptablesQueueRule("-D", kPrivateChain, "10.0.0.0/8", 1, "WWCAP_TEST_STATUS", "") ==
                kCapturedeviceCommandTimedOut,
            "an iptables timeout must be distinguishable from a nonzero exit");
    require(dropped_result_count == 1, "a timed-out command must still drop its result exactly once");

    resetRecording(kFakeOutcomeSpawnFailure, 0);
    require(capturedeviceRunIptablesQueueRule("-I", kPrivateChain, "10.0.0.0/8", 1, "WWCAP_TEST_STATUS", "") ==
                kCapturedeviceCommandSpawnFailed,
            "a spawn failure must be distinguishable from a nonzero exit");
    require(dropped_result_count == 1, "a spawn-failed command must still drop its result exactly once");

    resetRecording(kFakeOutcomeOutputTooLarge, 0);
    require(capturedeviceRunIptablesQueueRule("-I", kPrivateChain, "10.0.0.0/8", 1, "WWCAP_TEST_STATUS", "") ==
                kCapturedeviceCommandOutputTooLarge,
            "output-limit termination must be distinguishable from a nonzero exit");
    require(dropped_result_count == 1, "an output-limited command must still drop its result exactly once");
}

static void testInputInspectionUsesLargeSnapshotCap(void)
{
    static const char rule[]         = "-A INPUT -j ACCEPT\n";
    const size_t      target_size    = 80U * 1024U;
    char             *large_snapshot = memoryAllocate(target_size + 1U);
    size_t            length         = 0;
    while (length + sizeof(rule) - 1U <= target_size)
    {
        memoryCopy(large_snapshot + length, rule, sizeof(rule) - 1U);
        length += sizeof(rule) - 1U;
    }
    large_snapshot[length] = '\0';

    resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
    fake_success_output     = large_snapshot;
    fake_success_output_len = length;

    char *captured = NULL;
    require(capturedeviceReadIptablesInputRules(&captured) == kCapturedeviceCommandOk,
            "a valid INPUT snapshot larger than the mutation cap must be accepted");
    require(captured != NULL && stringLength(captured) > kExpectedMutationMaxOutputBytes,
            "the large INPUT snapshot was not transferred intact");
    require(recorded_call_count == 1, "INPUT inspection must run exactly one command");
    requireInspectionOptions(&recorded_calls[0], "INPUT inspection did not use its separate one-megabyte cap");
    require(recorded_calls[0].argc == 7, "INPUT inspection argv must be `iptables -w 5 -t filter -S INPUT`");
    requireEqStr(recorded_calls[0].argv[5], "-S", "INPUT inspection must use the list-rules operation");
    requireEqStr(recorded_calls[0].argv[6], "INPUT", "INPUT inspection must target the INPUT chain");
    require(dropped_result_count == 1, "INPUT inspection must drop its transferred command result exactly once");

    memoryFree(captured);
    memoryFree(large_snapshot);
    fake_success_output     = NULL;
    fake_success_output_len = 0;
}

static void testInputInspectionRejectsEmptySnapshot(void)
{
    resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
    fake_success_output     = "";
    fake_success_output_len = 0;

    char *captured = NULL;
    require(capturedeviceReadIptablesInputRules(&captured) == kCapturedeviceCommandFailed,
            "a clean empty INPUT snapshot must be rejected as lost output");
    require(captured == NULL, "a rejected empty INPUT snapshot must not transfer ownership");
    require(recorded_call_count == 1, "empty INPUT inspection must run exactly one command");
    requireInspectionOptions(&recorded_calls[0], "empty INPUT inspection must retain the inspection output cap");
    require(dropped_result_count == 1, "empty INPUT inspection must drop its command result exactly once");
}

static void testQueueSelectionAvoidsReferencedNumbers(void)
{
    const char *snapshot = "-A INPUT -j NFQUEUE --queue-num 7 --queue-bypass\n"
                           "-A INPUT -j NFQUEUE --queue-balance 10:12 --queue-bypass\n"
                           "-A INPUT -j NFQUEUE --queue-num 65535 --queue-bypass\n"
                           "-A INPUT -j NFQUEUE --queue-num 0 --queue-bypass\n";
    uint16_t    selected = 0;

    require(capturedeviceSelectUnusedQueueNumber(snapshot, "", 7, &selected) && selected == 8,
            "queue selection did not skip an exact stale queue reference");
    require(capturedeviceSelectUnusedQueueNumber(snapshot, "", 10, &selected) && selected == 13,
            "queue selection did not skip an existing queue-balance range");
    require(capturedeviceSelectUnusedQueueNumber(snapshot, "", UINT16_MAX, &selected) && selected == 1,
            "queue selection did not skip stale queue references across uint16 wraparound");
}

static void testQueueRangeSelection(void)
{
    const char *snapshot = "-A INPUT -j NFQUEUE --queue-num 0\n"
                           "-A INPUT -j NFQUEUE --queue-num 8\n"
                           "-A INPUT -j NFQUEUE --queue-balance 12:14\n";
    uint16_t    selected = 0;
    require(capturedeviceSelectUnusedQueueRange(snapshot, "", 7, 3, &selected) && selected == 9,
            "queue range selection did not skip an overlapping single queue");
    require(capturedeviceSelectUnusedQueueRange(snapshot, "", 10, 3, &selected) && selected == 15,
            "queue range selection did not skip an overlapping balanced range");
    require(capturedeviceSelectUnusedQueueRange(snapshot, "", UINT16_MAX - 1, 3, &selected) && selected == 1,
            "queue range wrapped across 65535 instead of selecting a contiguous range");
    require(capturedeviceSelectUnusedQueueRange("-P INPUT ACCEPT\n", "", UINT16_MAX - 2, 3, &selected) &&
                selected == UINT16_MAX - 2,
            "queue range ending exactly at 65535 was rejected");
    selected = 123;
    require(
        ! capturedeviceSelectUnusedQueueRange("-A INPUT -j NFQUEUE --queue-balance 0:65534\n", "", 0, 2, &selected) &&
            selected == 123,
        "queue range exhaustion changed the caller's selection or accepted a partial range");
    const char *early = "-A PREROUTING -j NFQUEUE --queue-num 9\n"
                        "-A WWCAP_STALE -j NFQUEUE --queue-balance 15:17\n";
    require(capturedeviceSelectUnusedQueueRange(snapshot, early, 7, 3, &selected) && selected == 18,
            "selection reused an INPUT or raw PREROUTING reference");
    require(capturedeviceSelectUnusedQueueNumber("", early, 15, &selected) && selected == 18,
            "selection ignored an early balanced queue range");
}

static void testQueueSelectionInspectsBothHooks(void)
{
    const uint16_t saved_start              = GSTATE.capturedevice_queue_start_number;
    GSTATE.capturedevice_queue_start_number = 7;
    resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
    fake_success_output     = "-A INPUT -j NFQUEUE --queue-num 7\n";
    fake_success_output_len = stringLength(fake_success_output);
    fake_raw_output         = "-A WWCAP_STALE -j NFQUEUE --queue-num 8\n";
    uint16_t selected       = 123;
    require(capturedeviceChooseQueueRange(1, &selected) && selected == 9,
            "queue setup did not exclude both hooks' stale rules");
    require(recorded_call_count == 2 && dropped_result_count == 2, "queue setup did not inspect both hooks once");
    requireEqStr(recorded_calls[0].argv[6], "INPUT", "queue setup did not inspect INPUT");
    requireEqStr(recorded_calls[1].argv[4], "raw", "queue setup did not inspect raw");
    require(recorded_calls[1].argc == 6, "queue setup restricted inspection to one raw chain");
    for (size_t failure = 0; failure < 2; ++failure)
    {
        resetRecording(kFakeOutcomeTimeout, failure);
        fake_success_output     = "-P INPUT ACCEPT\n";
        fake_success_output_len = stringLength(fake_success_output);
        selected                = 123;
        require(! capturedeviceChooseQueueRange(1, &selected) && selected == 123,
                "queue selection used incomplete firewall evidence");
        require(recorded_call_count == failure + 1 && dropped_result_count == failure + 1,
                "failed queue inspection leaked its result or continued");
    }
    resetRecording(kFakeOutcomeOutputTooLarge, 1);
    fake_success_output     = "-P INPUT ACCEPT\n";
    fake_success_output_len = stringLength(fake_success_output);
    selected                = 123;
    require(! capturedeviceChooseQueueRange(1, &selected) && selected == 123,
            "a truncated raw table made occupied queues appear available");
    GSTATE.capturedevice_queue_start_number = saved_start;
}

enum
{
    kRuleTestRanges             = 2,
    kRuleTestQueues             = 3,
    kRuleTestTreeChains         = kRuleTestQueues - 1,
    kRuleTestSpreadChains       = kRuleTestTreeChains + 1,
    kRuleTestDeterministicRules = 2 * kRuleTestTreeChains,
    kRuleTestSpreadRules        = kRuleTestDeterministicRules + 1 + kRuleTestQueues + kRuleTestRanges,
    kRuleTestSpreadCommands     = kRuleTestSpreadChains + kRuleTestSpreadRules
};

typedef struct capture_rule_fixture_s
{
    capture_device_t      device;
    capture_linux_queue_t queues[kRuleTestQueues];
    char                 *cidrs[kRuleTestRanges];
} capture_rule_fixture_t;

static void prepareRuleFixture(capture_rule_fixture_t *fixture)
{
    memoryZero(fixture, sizeof(*fixture));
    fixture->cidrs[0]        = (char *) "192.0.2.0/24";
    fixture->cidrs[1]        = (char *) "198.51.100.0/24";
    fixture->device          = (capture_device_t) {.queue_count         = kRuleTestQueues,
                                                   .opaque_flow_mode    = kDeviceOpaqueFlowSpread,
                                                   .queues              = fixture->queues,
                                                   .capture_cidrs       = fixture->cidrs,
                                                   .capture_range_count = kRuleTestRanges,
                                                   .rule_token          = UINT64_C(0x1234567890ABCDEF)};
    const uint16_t numbers[] = {70, 91, 137};
    for (uint16_t lane = 0; lane < kRuleTestQueues; ++lane)
    {
        fixture->queues[lane].fd     = -1;
        fixture->queues[lane].number = numbers[lane];
    }
    capture_protocol_filter_t protocol_filter = {0};
    captureProtocolFilterExclude(&protocol_filter, 6);
    captureLinuxBuildProtocolFilter(&protocol_filter, fixture->device.protocol_filter);
}

static void releaseRuleFixture(capture_rule_fixture_t *fixture)
{
    require(! capturedeviceFirewallCleanupPending(&fixture->device), "fixture discarded unresolved firewall ownership");
    capturedeviceReleaseFirewallPlan(&fixture->device);
    require(fixture->device.firewall_plan == NULL, "release retained local firewall storage");
}

static const char *callArgument(const recorded_call_t *call, const char *option)
{
    for (size_t arg = 0; arg + 1 < call->argc; ++arg)
        if (strcmp(call->argv[arg], option) == 0)
            return call->argv[arg + 1];
    return NULL;
}

static size_t callArgumentCount(const recorded_call_t *call, const char *argument)
{
    size_t count = 0;
    for (size_t arg = 0; arg < call->argc; ++arg)
        count += strcmp(call->argv[arg], argument) == 0;
    return count;
}

static void requireChainCommand(const recorded_call_t *call, const char *operation, const char *name)
{
    const char *const expected[] = {"iptables", "-w", "5", "-t", "raw", operation, name};
    require(call->argc == ARRAY_SIZE(expected), "chain command has unexpected arguments");
    for (size_t arg = 0; arg < ARRAY_SIZE(expected); ++arg)
        requireEqStr(call->argv[arg], expected[arg], "wrong private-chain mutation");
}

static void requireRawSnapshot(const recorded_call_t *call)
{
    require(call->argc == 6 && strcmp(call->argv[4], "raw") == 0 && strcmp(call->argv[5], "-S") == 0,
            "reconciliation did not inspect the whole raw table");
    requireInspectionOptions(call, "reconciliation lost its bounded inspection policy");
}

static void requireRuleProgress(const recorded_call_t *call, capture_device_t *device)
{
    require(call->options.progress == captureReaderService && call->options.progress_context == device,
            "owned firewall command lost inactive queue service");
}

static void requireMatchingDelete(const recorded_call_t *insert, const recorded_call_t *remove, size_t operation)
{
    require(insert->argc == remove->argc, "rule deletion changed its predicate argument count");
    requireEqStr(remove->argv[operation], "-D", "cleanup did not delete the owned rule");
    for (size_t arg = 0; arg < insert->argc; ++arg)
        if (arg != operation)
            requireEqStr(insert->argv[arg], remove->argv[arg], "rule deletion changed its owned identity or predicate");
}

static size_t fixtureChainIndex(const capture_linux_firewall_plan_t *plan, const char *name)
{
    require(name != NULL, "missing chain action");
    for (size_t i = 0; i < plan->chain_count; ++i)
        if (strcmp(plan->chains[i].name, name) == 0)
            return i;
    require(false, "rule referenced a chain outside the device's owned graph");
    return 0;
}

static void requireQueueAction(const recorded_call_t *call, uint16_t number)
{
    char expected[16];
    stringNPrintf(expected, sizeof(expected), "%u", number);
    requireEqStr(callArgument(call, "-j"), "NFQUEUE", "leaf must jump to the NFQUEUE target");
    requireEqStr(callArgument(call, "--queue-num"), expected, "logical lane did not use its allocated queue ID");
    require(callArgumentCount(call, "--queue-bypass") == 1, "leaf lost no-listener bypass");
    require(callArgument(call, "-g") == NULL, "NFQUEUE must never be a goto target");
}

static void requireInstalledGraph(capture_rule_fixture_t *fixture)
{
    const capture_device_t              *device = &fixture->device;
    const capture_linux_firewall_plan_t *plan   = device->firewall_plan;
    const bool                           spread = device->opaque_flow_mode == kDeviceOpaqueFlowSpread;
    const size_t internal_count                 = kRuleTestDeterministicRules + (spread ? kRuleTestQueues + 1U : 0U);
    require(plan != NULL && plan->chain_count == kRuleTestTreeChains + (spread ? 1U : 0U) &&
                plan->rule_count == internal_count + kRuleTestRanges && plan->entry_count == kRuleTestRanges,
            "shared Q=3 tree has the wrong resource geometry");
    require(recorded_call_count == plan->chain_count + plan->rule_count, "tree installation lost an owned object");
    requireEqStr(device->chain_name, kPrivateChain, "root chain lost its device identity");
    size_t                 incoming[kRuleTestSpreadChains] = {0};
    const recorded_call_t *root[3]                         = {0};
    size_t                 root_count                      = 0;

    for (size_t i = 0; i < plan->chain_count; ++i)
    {
        requireChainCommand(&recorded_calls[i], "-N", plan->chains[i].name);
        require(plan->chains[i].state == kCaptureRuleInstalled, "chain success was not recorded");
        require(strlen(plan->chains[i].name) < kCaptureLinuxChainNameSize, "private chain name was truncated");
        for (size_t prior = 0; prior < i; ++prior)
            require(strcmp(plan->chains[i].name, plan->chains[prior].name) != 0, "private chain names collided");
    }
    for (size_t i = 0; i < plan->rule_count; ++i)
    {
        const recorded_call_t *call = &recorded_calls[plan->chain_count + i];
        require(plan->rules[i].state == kCaptureRuleInstalled, "rule success was not recorded");
        const char *comment = callArgument(call, "--comment");
        require(comment != NULL && comment[0] != '\0', "rule lost its ownership identity");
        for (size_t prior = 0; prior < i; ++prior)
            require(strcmp(comment, callArgument(&recorded_calls[plan->chain_count + prior], "--comment")) != 0,
                    "two graph edges share an ownership comment");
        if (i < internal_count)
        {
            requireEqStr(call->argv[5], "-A", "private rules must append in branch order");
            fixtureChainIndex(plan, call->argv[6]);
            require(callArgument(call, "-s") == NULL && callArgument(call, "--dst-type") == NULL,
                    "inner selector unexpectedly repeated admission predicates");
            require(callArgumentCount(call, "--bytecode") <= 1,
                    "inner rule repeated classification or protocol matching");
            if (strcmp(call->argv[6], device->chain_name) == 0)
            {
                require(root_count < ARRAY_SIZE(root), "root has an extra fallthrough action");
                root[root_count++] = call;
            }
            const char *target = callArgument(call, "-g");
            if (target != NULL)
            {
                ++incoming[fixtureChainIndex(plan, target)];
                require(callArgument(call, "-j") == NULL, "child transition used both jump and goto");
                bool populated = false;
                for (size_t child = 0; child < internal_count; ++child)
                {
                    const recorded_call_t *contents = &recorded_calls[plan->chain_count + child];
                    if (strcmp(contents->argv[6], target) == 0)
                    {
                        require(child < i, "parent referenced a child before its contents were complete");
                        populated = true;
                    }
                }
                require(populated, "parent referenced an empty child");
            }
            else
            {
                const char *queue = callArgument(call, "--queue-num");
                require(queue != NULL, "internal action has neither child nor queue");
                bool allocated = false;
                for (uint16_t lane = 0; lane < kRuleTestQueues; ++lane)
                    allocated = allocated || strtoul(queue, NULL, 10) == fixture->queues[lane].number;
                require(allocated, "internal leaf invented a queue ID");
                requireQueueAction(call, (uint16_t) strtoul(queue, NULL, 10));
            }
        }
        else
        {
            const size_t range = i - internal_count;
            char         comment_expected[48];
            stringNPrintf(comment_expected, sizeof(comment_expected), "WWCAP_ENTRY_1234567890ABCDEF_%016zX", i);
            const char *const expected[] = {"iptables",
                                            "-w",
                                            "5",
                                            "-t",
                                            "raw",
                                            "-I",
                                            "PREROUTING",
                                            "-s",
                                            fixture->cidrs[range],
                                            "-m",
                                            "addrtype",
                                            "--dst-type",
                                            "LOCAL",
                                            "-m",
                                            "comment",
                                            "--comment",
                                            comment_expected,
                                            "-j",
                                            device->chain_name,
                                            "-m",
                                            "bpf",
                                            "--bytecode",
                                            device->protocol_filter};
            require(call->argc == ARRAY_SIZE(expected), "entry must contain exactly the complete admission predicate");
            for (size_t arg = 0; arg < ARRAY_SIZE(expected); ++arg)
                requireEqStr(
                    call->argv[arg], expected[arg], "entry lost admission scope, insertion precedence or identity");
            ++incoming[fixtureChainIndex(plan, callArgument(call, "-j"))];
        }
        requireMutationOptions(call, "owned graph mutation lost its deadline");
    }
    for (size_t i = 0; i < plan->chain_count; ++i)
        require(incoming[i] == (strcmp(plan->chains[i].name, device->chain_name) == 0 ? kRuleTestRanges : 1U),
                "private chain has an unguarded, missing or duplicate incoming path");

    require(root_count == (spread ? 3U : 2U), "root does not have its exact ordered branch actions");
    const size_t upper = spread ? 1U : 0U;
    char         threshold[kCaptureLinuxSteeringFilterSize];
    captureLinuxBuildSteeringThresholdFilter(kRuleTestQueues, 1, device->opaque_flow_mode, threshold);
    requireEqStr(callArgument(root[upper], "--bytecode"), threshold, "root threshold used the wrong total Q or split");
    const char *upper_name = callArgument(root[upper], "-g");
    require(upper_name != NULL, "Q=3 upper interval must goto its child");
    requireQueueAction(root[upper + 1], fixture->queues[0].number);
    require(callArgument(root[upper + 1], "--bytecode") == NULL, "lower root action must be unconditional");

    const recorded_call_t *child_rules[2] = {0};
    size_t                 child_count    = 0;
    for (size_t i = 0; i < internal_count; ++i)
    {
        const recorded_call_t *call = &recorded_calls[plan->chain_count + i];
        if (strcmp(call->argv[6], upper_name) == 0)
        {
            require(child_count < ARRAY_SIZE(child_rules), "upper interval has extra siblings");
            child_rules[child_count++] = call;
        }
    }
    require(child_count == 2, "upper interval lost a branch");
    captureLinuxBuildSteeringThresholdFilter(kRuleTestQueues, 2, device->opaque_flow_mode, threshold);
    requireEqStr(callArgument(child_rules[0], "--bytecode"), threshold, "child used a subtree modulo or wrong split");
    requireQueueAction(child_rules[0], fixture->queues[2].number);
    requireQueueAction(child_rules[1], fixture->queues[1].number);
    require(callArgument(child_rules[1], "--bytecode") == NULL, "lower child action must be unconditional");

    if (spread)
    {
        char opaque[kCaptureLinuxSteeringFilterSize];
        captureLinuxBuildOpaqueFilter(opaque);
        requireEqStr(callArgument(root[0], "--bytecode"), opaque, "opaque guard must precede deterministic traversal");
        const char *opaque_name = callArgument(root[0], "-g");
        require(opaque_name != NULL && strcmp(opaque_name, upper_name) != 0,
                "opaque and deterministic children overlap");
        size_t opaque_count = 0;
        for (size_t i = 0; i < internal_count; ++i)
        {
            const recorded_call_t *call = &recorded_calls[plan->chain_count + i];
            if (strcmp(call->argv[6], opaque_name) != 0)
                continue;
            require(opaque_count < kRuleTestQueues, "opaque distribution has extra leaves");
            const size_t lane = kRuleTestQueues - 1U - opaque_count++;
            requireQueueAction(call, fixture->queues[lane].number);
            require(callArgument(call, "--bytecode") == NULL, "opaque classification was repeated per leaf");
            if (lane != 0)
            {
                requireEqStr(callArgument(call, "--mode"), "random", "opaque distribution must use random statistics");
                requireEqStr(callArgument(call, "--probability"),
                             lane == 2 ? "0.333333333333" : "0.500000000000",
                             "opaque probabilities do not match descending append order");
                require(callArgumentCount(call, "statistic") == 1, "opaque leaf lost its statistic matcher");
            }
            else
                require(callArgument(call, "--probability") == NULL && callArgumentCount(call, "statistic") == 0,
                        "opaque tail must be unconditional inside its own chain");
        }
        require(opaque_count == kRuleTestQueues, "opaque distribution lost a lane");
    }
    else
        for (size_t i = 0; i < recorded_call_count; ++i)
            require(callArgumentCount(&recorded_calls[i], "statistic") == 0,
                    "deterministic mode acquired a statistic dependency");
}

static void requireSuccessfulCleanup(capture_rule_fixture_t *fixture, size_t installed_commands)
{
    const capture_linux_firewall_plan_t *plan = fixture->device.firewall_plan;
    require(capturedeviceRemoveInstalledRules(&fixture->device), "owned graph cleanup failed");
    require(recorded_call_count == 2 * installed_commands && ! capturedeviceFirewallCleanupPending(&fixture->device),
            "cleanup did not retire exactly the installed graph");
    for (size_t removed = 0; removed < plan->rule_count; ++removed)
        requireMatchingDelete(
            &recorded_calls[installed_commands - 1U - removed], &recorded_calls[installed_commands + removed], 5);
    bool deleted[kRuleTestSpreadChains] = {0};
    for (size_t i = 0; i < plan->chain_count; ++i)
    {
        const recorded_call_t *call  = &recorded_calls[installed_commands + plan->rule_count + i];
        const size_t           chain = fixtureChainIndex(plan, call->argv[6]);
        require(! deleted[chain], "chain was deleted twice");
        deleted[chain] = true;
        requireChainCommand(call, "-X", plan->chains[chain].name);
    }
    require(capturedevicePendingRangeCount(&fixture->device) == 0, "cleanup retained a published range");
    for (size_t call = 0; call < recorded_call_count; ++call)
        requireRuleProgress(&recorded_calls[call], &fixture->device);
    require(dropped_result_count == recorded_call_count, "graph command results were not dropped exactly once");
    requireNoShellInvocation();
    releaseRuleFixture(fixture);
}

static void testDeterministicModesInstallOnlyOwnedFlowRules(void)
{
    for (device_opaque_flow_mode_t mode = kDeviceOpaqueFlowPrefix; mode <= kDeviceOpaqueFlowPeer; ++mode)
    {
        capture_rule_fixture_t fixture;
        prepareRuleFixture(&fixture);
        fixture.device.opaque_flow_mode = mode;
        resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
        require(capturedeviceInstallRules(&fixture.device), "deterministic tree installation failed");
        requireInstalledGraph(&fixture);
        requireSuccessfulCleanup(&fixture, recorded_call_count);
    }
}

static void testMultiqueueRulesRetainExactLifecycle(void)
{
    capture_rule_fixture_t fixture;
    prepareRuleFixture(&fixture);
    resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
    require(capturedeviceInstallRules(&fixture.device), "spread tree installation failed");
    requireInstalledGraph(&fixture);
    require(capturedevicePendingRangeCount(&fixture.device) == kRuleTestRanges, "published range accounting changed");
    requireSuccessfulCleanup(&fixture, recorded_call_count);
}

static void testSingleQueueWithoutProtocolExclusions(void)
{
    capture_rule_fixture_t fixture;
    prepareRuleFixture(&fixture);
    fixture.device.queue_count        = 1;
    fixture.device.protocol_filter[0] = '\0';
    resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
    require(capturedeviceInstallRules(&fixture.device), "single-queue installation failed");
    require(fixture.device.firewall_plan->chain_count == 0 && recorded_call_count == kRuleTestRanges,
            "single queue acquired a private tree or extra commands");
    for (size_t range = 0; range < kRuleTestRanges; ++range)
    {
        char comment[48];
        stringNPrintf(comment, sizeof(comment), "WWCAP_1234567890ABCDEF_%016zX", range);
        requireIptablesArgv(&recorded_calls[range], "-I", "PREROUTING", fixture.cidrs[range], "70", comment);
    }
    requireSuccessfulCleanup(&fixture, recorded_call_count);
}

/* Exact comment matching must ignore another chain, suffixes and strings hidden
 * inside a quoted comment. Only the final quoted exact comment can own a rule. */
static void snapshotForRule(const recorded_call_t *call, bool present, char *snapshot, size_t capacity)
{
    const char *chain   = call->argv[6];
    const char *comment = callArgument(call, "--comment");
    require(comment != NULL, "cannot inspect a rule without ownership");
    const int written = snprintf(snapshot,
                                 capacity,
                                 "-P PREROUTING ACCEPT\n"
                                 "-A ADMIN -m comment --comment %s -j NFQUEUE\n"
                                 "-A %s -m comment --comment %s_extra -j NFQUEUE\n"
                                 "-A %s -m comment --comment \"retired --comment %s\" -j NFQUEUE\n"
                                 "-A %s -m comment --comment \"%s\" -j NFQUEUE\n",
                                 comment,
                                 chain,
                                 comment,
                                 chain,
                                 comment,
                                 present ? chain : "ADMIN",
                                 comment);
    require(written >= 0 && (size_t) written < capacity, "fixture rule snapshot was truncated");
}

static void testSingleQueueUncertainInsertion(void)
{
    for (unsigned present = 0; present < 2; ++present)
    {
        capture_rule_fixture_t fixture;
        prepareRuleFixture(&fixture);
        fixture.device.queue_count = 1;
        resetRecording(kFakeOutcomeTimeout, 1);
        require(! capturedeviceInstallRules(&fixture.device) && capturedevicePendingRangeCount(&fixture.device) == 2,
                "partial direct insertion lost installed or uncertain ownership");
        requireEqStr(callArgument(&recorded_calls[1], "--bytecode"),
                     fixture.device.protocol_filter,
                     "direct rule lost exact protocol selection");
        recorded_call_t uncertain = recorded_calls[1];
        char            snapshot[1024];
        snapshotForRule(&uncertain, present != 0, snapshot, sizeof(snapshot));
        resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
        fake_raw_output = snapshot;
        require(capturedeviceRemoveInstalledRules(&fixture.device), "direct insertion could not be reconciled");
        require(recorded_call_count == 2U + present, "direct cleanup counted comments outside the source chain");
        requireRawSnapshot(&recorded_calls[0]);
        if (present)
            requireMatchingDelete(&uncertain, &recorded_calls[1], 5);
        releaseRuleFixture(&fixture);
    }
}

static bool outcomeUnknown(fake_outcome_t outcome)
{
    return outcome != kFakeOutcomeNonzeroExit && outcome != kFakeOutcomeSuccess;
}

static void requireInstallBoundary(const capture_linux_firewall_plan_t *plan, size_t successful, bool uncertain)
{
    for (size_t i = 0; i < plan->chain_count + plan->rule_count; ++i)
    {
        const capture_rule_state_t actual =
            i < plan->chain_count ? plan->chains[i].state : plan->rules[i - plan->chain_count].state;
        const capture_rule_state_t expected = i < successful                 ? kCaptureRuleInstalled
                                              : i == successful && uncertain ? kCaptureRuleOutcomeUnknown
                                                                             : kCaptureRuleAbsent;
        require(actual == expected, "failed setup lost its exact committed/unknown/absent boundary");
    }
}

static void requireNoChainRemoval(const char *name)
{
    for (size_t call = 0; call < recorded_call_count; ++call)
        require(strcmp(recorded_calls[call].argv[5], "-X") != 0 || strcmp(recorded_calls[call].argv[6], name) != 0,
                "same-named chain was deleted without established ownership");
}

static void settleAmbiguousChain(capture_rule_fixture_t *fixture, const char *name)
{
    char snapshot[128];
    stringNPrintf(snapshot, sizeof(snapshot), "-P PREROUTING ACCEPT\n-N %s\n", name);
    resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
    fake_raw_output = snapshot;
    require(! capturedeviceRemoveInstalledRules(&fixture->device) &&
                capturedeviceFirewallCleanupPending(&fixture->device),
            "an ambiguous empty chain did not block cleanup and fallback");
    requireRawSnapshot(&recorded_calls[0]);
    requireNoChainRemoval(name);

    /* A similarly prefixed declaration is not the owned chain. */
    stringNPrintf(snapshot, sizeof(snapshot), "-P PREROUTING ACCEPT\n-N %s0\n", name);
    resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
    fake_raw_output = snapshot;
    require(capturedeviceRemoveInstalledRules(&fixture->device), "confirmed chain absence did not settle ownership");
    requireRawSnapshot(&recorded_calls[0]);
    requireNoChainRemoval(name);
}

static void testInstallFailureAtEveryOperation(void)
{
    const fake_outcome_t outcomes[] = {kFakeOutcomeNonzeroExit,
                                       kFakeOutcomeTimeout,
                                       kFakeOutcomeSignaled,
                                       kFakeOutcomeSpawnFailure,
                                       kFakeOutcomeOutputTooLarge};
    /* Includes each chain, opaque leaf, child branch, parent/opaque guard and
     * each entry publication. The fixture never truncates the recorded history. */
    for (size_t outcome = 0; outcome < ARRAY_SIZE(outcomes); ++outcome)
        for (size_t operation = 0; operation < kRuleTestSpreadCommands; ++operation)
        {
            capture_rule_fixture_t fixture;
            prepareRuleFixture(&fixture);
            resetRecording(outcomes[outcome], operation);
            require(! capturedeviceInstallRules(&fixture.device), "failed graph mutation was accepted");
            require(recorded_call_count == operation + 1U && dropped_result_count == recorded_call_count,
                    "setup continued after refusal or leaked the command result");
            const capture_linux_firewall_plan_t *plan      = fixture.device.firewall_plan;
            const bool                           uncertain = outcomeUnknown(outcomes[outcome]);
            requireInstallBoundary(plan, operation, uncertain);
            require(capturedeviceFirewallCleanupPending(&fixture.device) == (operation != 0 || uncertain),
                    "cleanup-pending ignored a committed or unresolved object");
            recorded_call_t failed = recorded_calls[operation];

            if (operation < plan->chain_count && uncertain)
                settleAmbiguousChain(&fixture, failed.argv[6]);
            else
            {
                char snapshot[1024];
                if (uncertain)
                    snapshotForRule(&failed, true, snapshot, sizeof(snapshot));
                resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
                fake_raw_output = uncertain ? snapshot : "-P PREROUTING ACCEPT\n";
                require(capturedeviceRemoveInstalledRules(&fixture.device), "partial graph rollback failed");
                if (uncertain)
                {
                    requireRawSnapshot(&recorded_calls[0]);
                    requireMatchingDelete(&failed, &recorded_calls[1], 5);
                }
            }
            releaseRuleFixture(&fixture);
        }
}

static void requireDeleteBoundary(const capture_linux_firewall_plan_t *plan, size_t successful, bool uncertain)
{
    for (size_t removed = 0; removed < plan->rule_count; ++removed)
    {
        const size_t               index    = plan->rule_count - 1U - removed;
        const capture_rule_state_t expected = removed < successful                 ? kCaptureRuleAbsent
                                              : removed == successful && uncertain ? kCaptureRuleOutcomeUnknown
                                                                                   : kCaptureRuleInstalled;
        require(plan->rules[index].state == expected, "cleanup crossed its unresolved rule boundary");
    }
    if (successful < plan->rule_count)
        for (size_t i = 0; i < plan->chain_count; ++i)
            require(plan->chains[i].state == kCaptureRuleInstalled, "rule deletion failure permitted chain removal");
    else
        for (size_t i = 0; i < plan->chain_count; ++i)
        {
            const capture_rule_state_t expected = i < successful - plan->rule_count ? kCaptureRuleAbsent
                                                  : uncertain                       ? kCaptureRuleOutcomeUnknown
                                                                                    : kCaptureRuleInstalled;
            require(plan->chains[i].state == expected, "independent chain deletion lost its ownership outcome");
        }
}

static void testDeleteFailureAtEveryOperation(void)
{
    const fake_outcome_t outcomes[] = {kFakeOutcomeNonzeroExit,
                                       kFakeOutcomeTimeout,
                                       kFakeOutcomeSignaled,
                                       kFakeOutcomeSpawnFailure,
                                       kFakeOutcomeOutputTooLarge};
    for (size_t outcome = 0; outcome < ARRAY_SIZE(outcomes); ++outcome)
        for (size_t operation = 0; operation < kRuleTestSpreadCommands; ++operation)
        {
            capture_rule_fixture_t fixture;
            prepareRuleFixture(&fixture);
            resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
            require(capturedeviceInstallRules(&fixture.device), "could not prepare deletion fixture");
            const capture_linux_firewall_plan_t *plan = fixture.device.firewall_plan;
            resetRecording(outcomes[outcome], operation);
            require(! capturedeviceRemoveInstalledRules(&fixture.device), "failed cleanup was accepted");
            const size_t expected_calls =
                operation < plan->rule_count ? operation + 1U : plan->rule_count + plan->chain_count;
            require(recorded_call_count == expected_calls && dropped_result_count == recorded_call_count,
                    "cleanup crossed a rule barrier, skipped independent chains or leaked its result");
            require(capturedeviceFirewallCleanupPending(&fixture.device), "failed cleanup allowed fallback");
            const bool uncertain = outcomeUnknown(outcomes[outcome]);
            requireDeleteBoundary(plan, operation, uncertain);
            recorded_call_t failed = recorded_calls[operation];
            if (operation >= plan->rule_count && uncertain)
                settleAmbiguousChain(&fixture, failed.argv[6]);
            else
            {
                char snapshot[1024];
                if (uncertain)
                    snapshotForRule(&failed, true, snapshot, sizeof(snapshot));
                resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
                fake_raw_output = uncertain ? snapshot : "-P PREROUTING ACCEPT\n";
                require(capturedeviceRemoveInstalledRules(&fixture.device), "cleanup retry did not settle ownership");
                if (uncertain)
                {
                    requireRawSnapshot(&recorded_calls[0]);
                    requireMatchingDelete(&failed, &recorded_calls[1], 5);
                }
            }
            releaseRuleFixture(&fixture);
        }
}

static void testBusyRootDoesNotStrandEmptyChildren(void)
{
    capture_rule_fixture_t fixture;
    prepareRuleFixture(&fixture);
    capture_linux_queue_t queues[4] = {{.number = 70}, {.number = 91}, {.number = 137}, {.number = 202}};
    fixture.device.queues           = queues;
    fixture.device.queue_count      = ARRAY_SIZE(queues);
    fixture.device.opaque_flow_mode = kDeviceOpaqueFlowPrefix;
    resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
    require(capturedeviceInstallRules(&fixture.device), "could not prepare busy-root cleanup");
    const capture_linux_firewall_plan_t *plan = fixture.device.firewall_plan;
    require(plan->chain_count == 3, "four-queue tree lost its two independent children");

    /* A foreign root reference refuses its -X only. Every owned rule has
     * already gone, so the two unreferenced children remain safe to remove. */
    resetRecording(kFakeOutcomeNonzeroExit, plan->rule_count);
    fail_once = true;
    require(! capturedeviceRemoveInstalledRules(&fixture.device), "busy root was reported cleaned");
    require(recorded_call_count == plan->rule_count + plan->chain_count,
            "busy root stranded independently removable empty children");
    for (size_t i = 0; i < plan->rule_count; ++i)
        require(plan->rules[i].state == kCaptureRuleAbsent, "chain cleanup began before all owned rules disappeared");
    for (size_t i = 0; i < plan->chain_count; ++i)
    {
        requireChainCommand(&recorded_calls[plan->rule_count + i], "-X", plan->chains[i].name);
        require(plan->chains[i].state == (i == 0 ? kCaptureRuleInstalled : kCaptureRuleAbsent),
                "busy-root cleanup retained an unrelated empty chain or forgot the referenced root");
    }
    require(capturedeviceFirewallCleanupPending(&fixture.device), "busy root no longer blocked fallback");
    resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
    require(capturedeviceRemoveInstalledRules(&fixture.device) && recorded_call_count == 1,
            "cleanup retry did not retain exactly the referenced root");
    requireChainCommand(&recorded_calls[0], "-X", plan->chains[0].name);
    releaseRuleFixture(&fixture);
}

static void testUnknownChainDoesNotStrandConfirmedChains(void)
{
    capture_rule_fixture_t fixture;
    prepareRuleFixture(&fixture);
    resetRecording(kFakeOutcomeTimeout, kRuleTestSpreadChains - 1U);
    require(! capturedeviceInstallRules(&fixture.device), "uncertain final chain creation was accepted");
    const capture_linux_firewall_plan_t *plan      = fixture.device.firewall_plan;
    const size_t                         uncertain = plan->chain_count - 1U;
    char                                 snapshot[128];
    stringNPrintf(snapshot, sizeof(snapshot), "-P PREROUTING ACCEPT\n-N %s\n", plan->chains[uncertain].name);
    resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
    fake_raw_output = snapshot;
    require(! capturedeviceRemoveInstalledRules(&fixture.device), "uncertain chain lost its ownership barrier");
    require(recorded_call_count == plan->chain_count, "uncertain chain stranded other confirmed-owned empty chains");
    requireRawSnapshot(&recorded_calls[0]);
    for (size_t i = 0; i < uncertain; ++i)
    {
        requireChainCommand(&recorded_calls[i + 1U], "-X", plan->chains[i].name);
        require(plan->chains[i].state == kCaptureRuleAbsent, "confirmed empty chain was not removed independently");
    }
    require(plan->chains[uncertain].state == kCaptureRuleOutcomeUnknown &&
                capturedeviceFirewallCleanupPending(&fixture.device),
            "same-named uncertain chain allowed fallback");
    requireNoChainRemoval(plan->chains[uncertain].name);
    resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
    fake_raw_output = "-P PREROUTING ACCEPT\n-N\n";
    require(! capturedeviceRemoveInstalledRules(&fixture.device) && recorded_call_count == 1 &&
                plan->chains[uncertain].state == kCaptureRuleOutcomeUnknown,
            "malformed chain listing erased uncertain ownership");
    requireRawSnapshot(&recorded_calls[0]);
    resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
    fake_raw_output = "-P PREROUTING ACCEPT\n";
    require(capturedeviceRemoveInstalledRules(&fixture.device), "uncertain chain absence did not settle cleanup");
    require(recorded_call_count == 1, "cleanup retried already deleted confirmed chains");
    releaseRuleFixture(&fixture);
}

static void testLiteralNamesDoNotHideOwnedEntry(void)
{
    const char *prefixes[] = {"-N ADMIN'LANE\n",
                              "-A ADMIN'LANE -j RETURN\n",
                              "-A PREROUTING -j ADMIN'LANE\n",
                              "-A PREROUTING -g ADMIN'LANE\n",
                              "-N ADMIN\"LANE\n",
                              "-A ADMIN\\LANE -j RETURN\n",
                              "-A PREROUTING -j ADMIN\"LANE\n",
                              "-A PREROUTING -g ADMIN\\LANE\n",
                              "-A PREROUTING -i 'wan -j ACCEPT\n",
                              "-A OUTPUT ! -o \"wan -j ACCEPT\n",
                              "-A PREROUTING --in-interface \"wan -j ACCEPT\n",
                              "-A OUTPUT --out-interface 'wan -j ACCEPT\n",
                              "-A PREROUTING -i --comment -j ACCEPT\n"};
    for (size_t shape = 0; shape < ARRAY_SIZE(prefixes); ++shape)
    {
        capture_rule_fixture_t fixture;
        prepareRuleFixture(&fixture);
        resetRecording(kFakeOutcomeTimeout, kRuleTestSpreadCommands - 1U);
        require(! capturedeviceInstallRules(&fixture.device), "uncertain entry publication was accepted");
        recorded_call_t entry = recorded_calls[kRuleTestSpreadCommands - 1U];
        char            snapshot[512];
        const int       length = snprintf(snapshot,
                                    sizeof(snapshot),
                                    "-P PREROUTING ACCEPT\n%s-A PREROUTING -m comment --comment \"%s\" -j %s\n",
                                    prefixes[shape],
                                    callArgument(&entry, "--comment"),
                                    kPrivateChain);
        require(length >= 0 && (size_t) length < sizeof(snapshot), "literal-name fixture snapshot was truncated");
        resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
        fake_raw_output = snapshot;
        require(capturedeviceRemoveInstalledRules(&fixture.device), "literal name blocked valid reconciliation");
        requireRawSnapshot(&recorded_calls[0]);
        require(recorded_call_count > 1 &&
                    strcmp(callArgument(&recorded_calls[1], "--comment"), callArgument(&entry, "--comment")) == 0,
                "a literal name in an unrelated rule hid the live owned entry");
        requireMatchingDelete(&entry, &recorded_calls[1], 5);
        releaseRuleFixture(&fixture);
    }
}

static void testMultilineCommentDoesNotInventOwnership(void)
{
    capture_rule_fixture_t fixture;
    prepareRuleFixture(&fixture);
    resetRecording(kFakeOutcomeTimeout, kRuleTestSpreadCommands - 1U);
    require(! capturedeviceInstallRules(&fixture.device), "uncertain entry publication was accepted");
    recorded_call_t entry = recorded_calls[kRuleTestSpreadCommands - 1U];
    char            snapshot[512];
    const int       length = snprintf(snapshot,
                                sizeof(snapshot),
                                "-P PREROUTING ACCEPT\n-A PREROUTING -m comment --comment \"administrator note\n"
                                      "-A PREROUTING -m comment --comment %s -j %s\n\" -j ACCEPT\n",
                                callArgument(&entry, "--comment"),
                                kPrivateChain);
    require(length >= 0 && (size_t) length < sizeof(snapshot), "multiline fixture snapshot was truncated");
    resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
    fake_raw_output = snapshot;
    require(capturedeviceRemoveInstalledRules(&fixture.device), "valid multiline comment blocked absence proof");
    requireRawSnapshot(&recorded_calls[0]);
    for (size_t i = 1; i < recorded_call_count; ++i)
    {
        const char *comment = callArgument(&recorded_calls[i], "--comment");
        require(comment == NULL || strcmp(comment, callArgument(&entry, "--comment")) != 0,
                "rule-looking text inside a multiline comment invented ownership");
    }
    releaseRuleFixture(&fixture);
}

static void testMalformedSnapshotRetainsUnknownEntry(void)
{
    const char *snapshots[] = {
        "-P PREROUTING ACCEPT\n-A PREROUTING -m comment --comment \"unterminated\n",
        "-P PREROUTING ACCEPT\n-A PREROUTING -m comment --comment\n",
        "-P PREROUTING ACCEPT\n-A PREROUTING -m comment --comment ",
        "-P PREROUTING ACCEPT\n-A PREROUTING -i\n",
        "-P PREROUTING ACCEPT\n-A OUTPUT -o\n",
        "-P PREROUTING ACCEPT\n-A PREROUTING -m other --value \"one\ntwo\"\n",
        "-P PREROUTING ACCEPT\n-A PREROUTING -m other --value \"one\\\ntwo\"\n",
        "-P PREROUTING ACCEPT\n-A\n",
        "-P PREROUTING ACCEPT\n-N\n",
    };
    for (size_t shape = 0; shape < ARRAY_SIZE(snapshots); ++shape)
    {
        capture_rule_fixture_t fixture;
        prepareRuleFixture(&fixture);
        resetRecording(kFakeOutcomeTimeout, kRuleTestSpreadCommands - 1U);
        require(! capturedeviceInstallRules(&fixture.device), "uncertain entry publication was accepted");
        recorded_call_t entry = recorded_calls[kRuleTestSpreadCommands - 1U];
        resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
        fake_raw_output = snapshots[shape];
        require(! capturedeviceRemoveInstalledRules(&fixture.device) && recorded_call_count == 1,
                "malformed snapshot established absence and dismantled a possibly published graph");
        requireRawSnapshot(&recorded_calls[0]);
        requireInstallBoundary(fixture.device.firewall_plan, kRuleTestSpreadCommands - 1U, true);
        require(capturedeviceFirewallCleanupPending(&fixture.device), "malformed listing erased cleanup ownership");
        char snapshot[1024];
        snapshotForRule(&entry, true, snapshot, sizeof(snapshot));
        resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
        fake_raw_output = snapshot;
        require(capturedeviceRemoveInstalledRules(&fixture.device), "valid retry could not settle retained ownership");
        requireMatchingDelete(&entry, &recorded_calls[1], 5);
        releaseRuleFixture(&fixture);
    }
}

static void testUnknownDeleteConfirmedAbsent(void)
{
    /* An uncertain entry and an uncertain parent edge may already have been
     * removed. Reconciliation must not delete that rule a second time. */
    const size_t operations[] = {0, kRuleTestRanges, kRuleTestRanges + 1U};
    for (size_t case_index = 0; case_index < ARRAY_SIZE(operations); ++case_index)
    {
        capture_rule_fixture_t fixture;
        prepareRuleFixture(&fixture);
        resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
        require(capturedeviceInstallRules(&fixture.device), "could not prepare uncertain cleanup");
        const size_t operation = operations[case_index];
        resetRecording(kFakeOutcomeTimeout, operation);
        require(! capturedeviceRemoveInstalledRules(&fixture.device), "unknown deletion was accepted");
        recorded_call_t failed = recorded_calls[operation];
        char            snapshot[1024];
        snapshotForRule(&failed, false, snapshot, sizeof(snapshot));
        resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
        fake_raw_output = snapshot;
        require(capturedeviceRemoveInstalledRules(&fixture.device), "absent uncertain rule did not reconcile");
        requireRawSnapshot(&recorded_calls[0]);
        for (size_t call = 1; call < recorded_call_count; ++call)
            if (strcmp(recorded_calls[call].argv[5], "-D") == 0)
                require(strcmp(callArgument(&recorded_calls[call], "--comment"), callArgument(&failed, "--comment")) !=
                            0,
                        "cleanup retried a rule proved absent");
        releaseRuleFixture(&fixture);
    }
}

static void testInspectionFailurePreservesReachableGraph(void)
{
    const fake_outcome_t outcomes[]     = {kFakeOutcomeNonzeroExit,
                                           kFakeOutcomeTimeout,
                                           kFakeOutcomeSignaled,
                                           kFakeOutcomeSpawnFailure,
                                           kFakeOutcomeOutputTooLarge};
    const size_t uncertain_operations[] = {kRuleTestSpreadChains + kRuleTestQueues, kRuleTestSpreadCommands - 1U};
    for (size_t target = 0; target < ARRAY_SIZE(uncertain_operations); ++target)
        for (size_t outcome = 0; outcome < ARRAY_SIZE(outcomes); ++outcome)
        {
            capture_rule_fixture_t fixture;
            prepareRuleFixture(&fixture);
            const size_t operation = uncertain_operations[target];
            resetRecording(kFakeOutcomeTimeout, operation);
            require(! capturedeviceInstallRules(&fixture.device), "uncertain setup was accepted");
            resetRecording(outcomes[outcome], 0);
            require(! capturedeviceRemoveInstalledRules(&fixture.device) && recorded_call_count == 1,
                    "incomplete inspection allowed graph mutation");
            requireRawSnapshot(&recorded_calls[0]);
            requireInstallBoundary(fixture.device.firewall_plan, operation, true);
            require(capturedeviceFirewallCleanupPending(&fixture.device),
                    "inspection failure erased pending ownership");
            resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
            fake_raw_output = "-P PREROUTING ACCEPT\n";
            require(capturedeviceRemoveInstalledRules(&fixture.device), "inspection retry did not settle the graph");
            releaseRuleFixture(&fixture);
        }
}

static void testChainCollisionsAndUncertainOwnership(void)
{
    /* A clean creation refusal never authorizes adopting an existing name.
     * Each ambiguous creation/deletion is covered by the operation matrices. */
    capture_rule_fixture_t fixture;
    prepareRuleFixture(&fixture);
    resetRecording(kFakeOutcomeNonzeroExit, 0);
    require(! capturedeviceInstallRules(&fixture.device), "a colliding private chain was adopted");
    require(capturedevicePendingRangeCount(&fixture.device) == 0 &&
                ! capturedeviceFirewallCleanupPending(&fixture.device),
            "refused creation invented ownership");
    require(capturedeviceRemoveInstalledRules(&fixture.device) && recorded_call_count == 1,
            "cleanup mutated the colliding foreign chain");
    releaseRuleFixture(&fixture);

    prepareRuleFixture(&fixture);
    resetRecording(kFakeOutcomeTimeout, 0);
    require(! capturedeviceInstallRules(&fixture.device) && capturedevicePendingRangeCount(&fixture.device) == 0 &&
                capturedeviceFirewallCleanupPending(&fixture.device),
            "chain-only uncertainty did not block fallback without published ranges");
    settleAmbiguousChain(&fixture, kPrivateChain);
    releaseRuleFixture(&fixture);
}

static void testRuleInstallationStopsWhenReaderFails(void)
{
    for (size_t completed = 0; completed <= kRuleTestSpreadCommands; ++completed)
    {
        capture_rule_fixture_t fixture;
        prepareRuleFixture(&fixture);
        resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
        fake_reader_operational   = completed != 0;
        reader_failure_after_call = completed;
        require(! capturedeviceInstallRules(&fixture.device) && recorded_call_count == completed,
                "setup continued after the inactive reader failed");
        if (fixture.device.firewall_plan != NULL)
            requireInstallBoundary(fixture.device.firewall_plan, completed, false);
        resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
        require(capturedeviceRemoveInstalledRules(&fixture.device),
                "reader failure rollback lost its committed inventory");
        releaseRuleFixture(&fixture);
    }
}

static void testRuleCleanupBeforeQueueConstruction(void)
{
    capture_device_t device = {.capture_range_count = kRuleTestRanges};
    resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
    require(capturedevicePendingRangeCount(&device) == 0 && ! capturedeviceFirewallCleanupPending(&device) &&
                capturedeviceRemoveInstalledRules(&device),
            "early rollback did not recognize an unconstructed plan");
    require(recorded_call_count == 0, "early rollback mutated an unconstructed graph");
    capturedeviceReleaseFirewallPlan(&device);
}

static void testSysctlUsesDirectArgvWithGroupedValues(void)
{
    static const char *const buffer_settings[] = {
        "net.core.rmem_max=", "net.core.wmem_max=", "net.ipv4.tcp_rmem=", "net.ipv4.tcp_wmem="};
    resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
    capturedeviceApplySysctls(false);
    require(recorded_call_count > 1, "the sysctl batch must apply every setting");
    require(dropped_result_count == recorded_call_count, "every sysctl result must be dropped exactly once");
    requireNoShellInvocation();

    bool found_multi_value = false;
    for (size_t i = 0; i < recorded_call_count; ++i)
    {
        const recorded_call_t *call = &recorded_calls[i];
        requireEqStr(call->file, "sysctl", "sysctl must be executed by name through execvp");
        require(call->argc == 3, "each sysctl command must be exactly `sysctl -w <setting>`");
        requireEqStr(call->argv[0], "sysctl", "sysctl argv[0] mismatch");
        requireEqStr(call->argv[1], "-w", "sysctl must use the -w write flag");
        requireMutationOptions(call, "sysctl must use Capture's configured deadline, grace, and output cap");

        for (size_t setting = 0; setting < ARRAY_SIZE(buffer_settings); ++setting)
        {
            require(strncmp(call->argv[2], buffer_settings[setting], strlen(buffer_settings[setting])) != 0,
                    "Capture must not change global socket or TCP buffer settings");
        }

        if (strcmp(call->argv[2], "net.ipv4.ip_local_port_range=10000 65535") == 0)
        {
            found_multi_value = true;
        }
    }
    require(found_multi_value, "a multi-value sysctl setting must arrive as one argv element after -w");
    require(recorded_call_count == 10, "Capture must retain the ten remaining sysctl settings");
}

static void testSysctlNonzeroExitStaysBestEffort(void)
{
    resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
    capturedeviceApplySysctls(false);
    const size_t total_settings = recorded_call_count;

    // Fail the very first setting with an ordinary nonzero exit: the batch must
    // still attempt every remaining setting.
    resetRecording(kFakeOutcomeNonzeroExit, 0);
    capturedeviceApplySysctls(false);
    require(recorded_call_count == total_settings, "a normal sysctl failure must remain best-effort");
    require(dropped_result_count == recorded_call_count, "every sysctl result must be dropped exactly once");
}

static void testSysctlTimeoutStopsTheRestOfTheBatch(void)
{
    resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
    capturedeviceApplySysctls(false);
    const size_t total_settings = recorded_call_count;
    require(total_settings > 2, "the sysctl batch must contain enough settings for this test");

    // Time out on the second setting: the first is attempted, the second hangs,
    // and nothing after it is retried.
    resetRecording(kFakeOutcomeTimeout, 1);
    capturedeviceApplySysctls(false);
    require(recorded_call_count == 2, "a sysctl timeout must stop the rest of the tuning batch");
    require(dropped_result_count == recorded_call_count, "every sysctl result must be dropped exactly once");

    // A parent-side spawn failure stops the batch for the same reason.
    resetRecording(kFakeOutcomeSpawnFailure, 0);
    capturedeviceApplySysctls(false);
    require(recorded_call_count == 1, "a sysctl spawn failure must stop the rest of the tuning batch");
    require(dropped_result_count == recorded_call_count, "every sysctl result must be dropped exactly once");

    resetRecording(kFakeOutcomeOutputTooLarge, 0);
    capturedeviceApplySysctls(false);
    require(recorded_call_count == 1, "a sysctl output-limit termination must stop the rest of the tuning batch");
    require(dropped_result_count == recorded_call_count, "every sysctl result must be dropped exactly once");
}

static void testSysctlSkipRunsNoCommands(void)
{
    resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
    capturedeviceApplySysctls(true);
    require(recorded_call_count == 0, "skip-sysctl must suppress every sysctl command");
    require(dropped_result_count == 0, "skip-sysctl unexpectedly produced a command result");
}

static void testProtocolFilterUsesTheSamePredicateForEveryRule(void)
{
    capture_protocol_filter_t filter = {0};
    char                      bytecode[kCaptureLinuxProtocolFilterSize];
    captureLinuxBuildProtocolFilter(&filter, bytecode);
    require(bytecode[0] == '\0', "empty exclusions unnecessarily enabled a BPF match");
    captureProtocolFilterExclude(&filter, 0);
    captureProtocolFilterExclude(&filter, 6);
    captureLinuxBuildProtocolFilter(&filter, bytecode);

    resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
    const char *const operations[] = {"-I", "-D"};
    for (size_t i = 0; i < ARRAY_SIZE(operations); ++i)
    {
        require(capturedeviceRunIptablesQueueRule(
                    operations[i], kPrivateChain, "192.0.2.0/24", 77, "WWCAP_TEST", bytecode) ==
                    kCapturedeviceCommandOk,
                "filtered NFQUEUE mutation failed");
    }
    require(recorded_call_count == 2, "filtered rules changed the number of mutations");
    for (size_t i = 0; i < recorded_call_count; ++i)
    {
        const recorded_call_t *call   = &recorded_calls[i];
        const size_t           offset = 22;
        require(call->argc == offset + 4, "protocol match has the wrong argument count");
        requireEqStr(call->argv[offset], "-m", "protocol matcher lost its module flag");
        requireEqStr(call->argv[offset + 1], "bpf", "protocol matcher uses the wrong module");
        requireEqStr(call->argv[offset + 2], "--bytecode", "protocol matcher lost its bytecode flag");
        requireEqStr(call->argv[offset + 3], bytecode, "insertion/deletion protocol predicates differ");
        requireMutationOptions(call, "filtered mutation lost its deadline");
    }
    requireNoShellInvocation();
}

static void openBytecodeSockets(const char *bytecode, int sockets[2])
{
    char               *cursor;
    const unsigned long count = strtoul(bytecode, &cursor, 10);
    struct sock_filter  instructions[64];
    require(count > 0 && count <= ARRAY_SIZE(instructions), "cBPF program exceeds xt_bpf's limit");
    for (unsigned long i = 0; i < count; ++i)
    {
        int consumed = 0;
        require(sscanf(cursor,
                       ",%hu %hhu %hhu %u%n",
                       &instructions[i].code,
                       &instructions[i].jt,
                       &instructions[i].jf,
                       &instructions[i].k,
                       &consumed) == 4 &&
                    consumed > 0,
                "invalid generated cBPF instruction");
        cursor += consumed;
    }
    require(*cursor == '\0', "trailing bytes in generated cBPF program");
    struct sock_fprog program = {.len = (unsigned short) count, .filter = instructions};
    require(socketpair(AF_UNIX, SOCK_DGRAM, 0, sockets) == 0, "unable to create cBPF test sockets");
    require(setsockopt(sockets[1], SOL_SOCKET, SO_ATTACH_FILTER, &program, sizeof(program)) == 0,
            "the kernel rejected the generated cBPF program");
}

static void requireBytecodeResult(const int sockets[2], const uint8_t *packet, size_t length, bool expected,
                                  const char *message)
{
    require(send(sockets[0], packet, length, 0) == (ssize_t) length, "filter test send failed");
    uint8_t       received_byte;
    const ssize_t received = recv(sockets[1], &received_byte, sizeof(received_byte), MSG_DONTWAIT);
    require(expected ? received == 1 : received == -1 && (errno == EAGAIN || errno == EWOULDBLOCK), message);
}

static void testProtocolFilterInTheKernel(void)
{
    /* Execute the actual generated cBPF on an unprivileged datagram socket.
     * No userspace interpreter or firewall privilege is needed to check all
     * protocol bytes, including bitmap word boundaries and an all-excluded set. */
    for (unsigned int scenario = 0; scenario < 4; ++scenario)
    {
        capture_protocol_filter_t filter = {0};
        for (unsigned int protocol = 0; protocol < kCaptureIpProtocolCount; ++protocol)
        {
            if (scenario == 0 || (scenario == 1 && protocol % 2 == 0) || (scenario == 2 && protocol % 31 == 0) ||
                (scenario == 3 && protocol == 255))
            {
                captureProtocolFilterExclude(&filter, (uint8_t) protocol);
            }
        }
        char bytecode[kCaptureLinuxProtocolFilterSize];
        captureLinuxBuildProtocolFilter(&filter, bytecode);
        int sockets[2];
        openBytecodeSockets(bytecode, sockets);
        for (unsigned int protocol = 0; protocol < kCaptureIpProtocolCount; ++protocol)
        {
            uint8_t packet[20] = {0x45};
            packet[9]          = (uint8_t) protocol;
            require(send(sockets[0], packet, sizeof(packet), 0) == sizeof(packet), "filter test send failed");
            const ssize_t received = recv(sockets[1], packet, sizeof(packet), MSG_DONTWAIT);
            if (captureProtocolFilterExcludes(&filter, (uint8_t) protocol))
            {
                require(received == -1 && (errno == EAGAIN || errno == EWOULDBLOCK),
                        "the protocol filter admitted an excluded byte");
            }
            else
            {
                /* xt_bpf uses the positive result as a boolean; SO_ATTACH_FILTER
                 * additionally truncates admitted test datagrams to that value. */
                require(received == 1, "the protocol filter rejected a non-excluded byte");
            }
        }
        close(sockets[0]);
        close(sockets[1]);
    }
}

static void testProtocolFilterDoesNotInspectTcpPorts(void)
{
    capture_protocol_filter_t filter = {0};
    for (unsigned protocol = 0; protocol < kCaptureIpProtocolCount; ++protocol)
        if (protocol != IPPROTO_TCP)
            captureProtocolFilterExclude(&filter, (uint8_t) protocol);
    char bytecode[kCaptureLinuxProtocolFilterSize];
    captureLinuxBuildProtocolFilter(&filter, bytecode);
    int sockets[2];
    openBytecodeSockets(bytecode, sockets);

    /* Protocol selection must not require transport bytes or interpret fragments. */
    uint8_t packet[80] = {0x45};
    packet[9]          = IPPROTO_TCP;
    requireBytecodeResult(sockets, packet, 20, true, "TCP protocol predicate required transport bytes");
    const uint16_t ports[]     = {0, 1, 443, 40000, 65535};
    const uint16_t fragments[] = {0, 0x4000, 0x2000, 1};
    const uint8_t  ihls[]      = {5, 6, 15};
    for (size_t h = 0; h < ARRAY_SIZE(ihls); ++h)
        for (size_t p = 0; p < ARRAY_SIZE(ports); ++p)
            for (size_t f = 0; f < ARRAY_SIZE(fragments); ++f)
            {
                memset(packet, 0, sizeof(packet));
                const unsigned header_length = ihls[h] * 4U;
                const unsigned length        = header_length + 20U;
                packet[0]                    = (uint8_t) (0x40U | ihls[h]);
                packet[2]                    = (uint8_t) (length >> 8);
                packet[3]                    = (uint8_t) length;
                packet[6]                    = (uint8_t) (fragments[f] >> 8);
                packet[7]                    = (uint8_t) fragments[f];
                packet[9]                    = IPPROTO_TCP;
                packet[header_length]        = (uint8_t) (ports[p] >> 8);
                packet[header_length + 1]    = (uint8_t) ports[p];
                packet[header_length + 2]    = (uint8_t) (ports[ARRAY_SIZE(ports) - p - 1] >> 8);
                packet[header_length + 3]    = (uint8_t) ports[ARRAY_SIZE(ports) - p - 1];
                packet[header_length + 12]   = 0x50;
                requireBytecodeResult(sockets,
                                      packet,
                                      length,
                                      true,
                                      "TCP protocol predicate selected ports or rejected IP options/fragments");
                packet[9] = IPPROTO_UDP;
                requireBytecodeResult(
                    sockets, packet, length, false, "TCP protocol predicate admitted an excluded UDP packet");
            }
    close(sockets[0]);
    close(sockets[1]);
}

static void testProtocolAdmissionDominatesPrivateSelectors(void)
{
    capture_rule_fixture_t fixture;
    prepareRuleFixture(&fixture);
    capture_protocol_filter_t filter = {0};
    for (unsigned int protocol = 0; protocol < kCaptureIpProtocolCount; ++protocol)
        if (protocol != 6)
            captureProtocolFilterExclude(&filter, (uint8_t) protocol);
    captureLinuxBuildProtocolFilter(&filter, fixture.device.protocol_filter);

    resetRecording(kFakeOutcomeSuccess, SIZE_MAX);
    require(capturedeviceInstallRules(&fixture.device), "protocol-filtered tree installation failed");
    requireInstalledGraph(&fixture);
    requireSuccessfulCleanup(&fixture, recorded_call_count);
}

int main(void)
{
    testCaseSet("capture_linux_command_test");
    testLiteralNamesDoNotHideOwnedEntry();
    testBusyRootDoesNotStrandEmptyChildren();
    testUnknownChainDoesNotStrandConfirmedChains();
    testMultilineCommentDoesNotInventOwnership();
    testMalformedSnapshotRetainsUnknownEntry();
    testQueueInspectionUsesWholeRawTable();
    testInsertBuildsExactArgv();
    testDeleteBuildsExactArgv();
    testIptablesTimeoutIsDistinctFromNonzeroExit();
    testInputInspectionUsesLargeSnapshotCap();
    testInputInspectionRejectsEmptySnapshot();
    testQueueSelectionAvoidsReferencedNumbers();
    testQueueRangeSelection();
    testQueueSelectionInspectsBothHooks();
    testDeterministicModesInstallOnlyOwnedFlowRules();
    testSingleQueueWithoutProtocolExclusions();
    testSingleQueueUncertainInsertion();
    testMultiqueueRulesRetainExactLifecycle();
    testInstallFailureAtEveryOperation();
    testDeleteFailureAtEveryOperation();
    testUnknownDeleteConfirmedAbsent();
    testInspectionFailurePreservesReachableGraph();
    testChainCollisionsAndUncertainOwnership();
    testRuleInstallationStopsWhenReaderFails();
    testRuleCleanupBeforeQueueConstruction();
    testSysctlUsesDirectArgvWithGroupedValues();
    testSysctlNonzeroExitStaysBestEffort();
    testSysctlTimeoutStopsTheRestOfTheBatch();
    testSysctlSkipRunsNoCommands();
    testProtocolFilterUsesTheSamePredicateForEveryRule();
    testProtocolFilterInTheKernel();
    testProtocolFilterDoesNotInspectTcpPorts();
    testProtocolAdmissionDominatesPrivateSelectors();

    printf("capture_linux_command_test: all tests passed\n");
    return 0;
}
