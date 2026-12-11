#include "capture_linux_checksum.h"
#include "capture_linux_internal.h"
#include "capture_private.h"
#include "devices/device_flow_affinity.h"
#include "devices/device_packet_checksum.h"
#include "generic_pool.h"
#include "global_state.h"
#include "loggers/internal_logger.h"
#include "worker.h"
#include "wproc.h"
#include "wtime.h"
#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/ipv6.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_queue.h>
#include <linux/netfilter/xt_bpf.h>
#include <linux/netlink.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "capture_linux_nfqueue.h"
#include "capture_linux_private.h"
#include "capture_linux_reader.h"
#include "capture_linux_rules.h"

// Each setting is passed to sysctl as a single argv element after `-w`, so a
// multi-value setting such as "net.ipv4.ip_local_port_range=10000 65535" arrives
// as one argument. No shell is involved, so no quoting variant is needed.
typedef struct capturedevice_sysctl_setting_s
{
    const char *argv_setting;
} capturedevice_sysctl_setting_t;

static const capturedevice_sysctl_setting_t sysctl_settings[] = {{"net.core.netdev_max_backlog=250000"},
                                                                 {"net.core.somaxconn=65535"},
                                                                 {"net.ipv4.tcp_window_scaling=1"},
                                                                 {"net.ipv4.tcp_timestamps=1"},
                                                                 {"net.ipv4.tcp_sack=1"},
                                                                 {"net.ipv4.tcp_no_metrics_save=1"},
                                                                 {"net.ipv4.tcp_mtu_probing=1"},
                                                                 {"net.ipv4.tcp_tw_reuse=1"},
                                                                 {"net.ipv4.tcp_fin_timeout=15"},
                                                                 {"net.ipv4.ip_local_port_range=10000 65535"}};

static uint8_t capturedeviceIpv4MaskPrefixLength(const ip_addr_t *mask)
{
    uint32_t mask_host = lwip_ntohl(mask->u_addr.ip4.addr);
    uint8_t  prefix    = 0;

    while ((mask_host & 0x80000000U) != 0)
    {
        ++prefix;
        mask_host <<= 1U;
    }

    return prefix;
}

static void capturedeviceFormatIpv4(uint32_t addr_host, char *dest, size_t dest_len)
{
    stringNPrintf(dest,
                  dest_len,
                  "%u.%u.%u.%u",
                  (addr_host >> 24U) & 0xFFU,
                  (addr_host >> 16U) & 0xFFU,
                  (addr_host >> 8U) & 0xFFU,
                  addr_host & 0xFFU);
}

static void capturedeviceFormatCidr(const ipmask_t *range, char *dest, size_t dest_len)
{
    char    ip[16];
    uint8_t prefix = capturedeviceIpv4MaskPrefixLength(&range->mask);

    capturedeviceFormatIpv4(lwip_ntohl(range->ip.u_addr.ip4.addr), ip, sizeof(ip));
    stringNPrintf(dest, dest_len, "%s/%u", ip, prefix);
}

static void capturedeviceFormatCommand(const char *const argv[], char *dest, size_t dest_len)
{
    size_t offset = 0;

    if (dest_len == 0)
    {
        return;
    }

    dest[0] = '\0';

    for (size_t i = 0; argv[i] != NULL && offset < dest_len; ++i)
    {
        int written = stringNPrintf(dest + offset, dest_len - offset, "%s%s", i == 0 ? "" : " ", argv[i]);
        if (written < 0)
        {
            break;
        }

        if ((size_t) written >= dest_len - offset)
        {
            offset = dest_len - 1;
            break;
        }

        offset += (size_t) written;
    }
}

// Thin adapter over the generic deadline-aware process supervisor. The command
// is executed directly through execvp(); the formatted string built here is a
// debug diagnostic only and is never handed to a shell. When captured_output is
// non-NULL, ownership of successful stdout is transferred to the caller.
static capturedevice_command_status_t capturedeviceRunCommandCapture(capture_device_t *cdev, const char *command_name,
                                                                     const char *const argv[], size_t max_output_bytes,
                                                                     char **captured_output)
{
    if (captured_output != NULL)
    {
        *captured_output = NULL;
    }

    char command[512];
    capturedeviceFormatCommand(argv, command, sizeof(command));
    LOGD("CaptureDevice: Running command: %s", command);

    const proc_command_options_t options = {.timeout_ms         = kCaptureCommandTimeoutMs,
                                            .terminate_grace_ms = kCaptureCommandTerminateGraceMs,
                                            .max_output_bytes   = max_output_bytes,
                                            .progress           = cdev != NULL ? captureReaderService : NULL,
                                            .progress_context   = cdev};

    proc_command_result_t result;
    const bool            ok = procRunArgvWithDeadline(command_name, argv, &options, &result);

    capturedevice_command_status_t status = kCapturedeviceCommandOk;
    if (! ok)
    {
        if (result.timed_out)
        {
            // Logged distinctly from a nonzero exit: this is the status that tells
            // the caller the command path itself hung.
            LOGE("CaptureDevice: command %s exceeded its %u ms deadline and was terminated",
                 command_name,
                 (unsigned int) kCaptureCommandTimeoutMs);
            status = kCapturedeviceCommandTimedOut;
        }
        else if (result.output_too_large)
        {
            LOGE("CaptureDevice: command %s exceeded its %zu-byte output limit and was terminated",
                 command_name,
                 max_output_bytes);
            status = kCapturedeviceCommandOutputTooLarge;
        }
        else if (result.spawn_failed)
        {
            LOGE("CaptureDevice: failed to execute command %s", command_name);
            status = kCapturedeviceCommandSpawnFailed;
        }
        else if (result.exit_code < 0 || result.exit_code > 128)
        {
            /* The supervisor encodes a signal as 128 + signo. A lost
             * wait status or signal can follow a committed mutation. */
            status = kCapturedeviceCommandExitUnknown;
        }
        else
        {
            status = kCapturedeviceCommandFailed;
        }
    }

    if (status == kCapturedeviceCommandOk && captured_output != NULL)
    {
        *captured_output  = result.output;
        result.output     = NULL;
        result.output_len = 0;
    }

    procCommandResultDrop(&result);
    return status;
}

static capturedevice_command_status_t capturedeviceRunCommand(capture_device_t *cdev, const char *command_name,
                                                              const char *const argv[])
{
    return capturedeviceRunCommandCapture(cdev, command_name, argv, kCaptureMutationMaxOutputBytes, NULL);
}

static capturedevice_command_status_t capturedeviceSetSysctl(const capturedevice_sysctl_setting_t *setting)
{
    const char *const argv[] = {"sysctl", "-w", setting->argv_setting, NULL};
    return capturedeviceRunCommand(NULL, "sysctl", argv);
}

// Best-effort kernel tuning: an ordinary nonzero sysctl exit only warns and the
// batch continues. A timeout, output-limit termination, or parent-side execution
// failure stops the remaining attempts instead: the command path is unusable, so
// re-running it for every setting would repeat the same bounded failure.
// Either way Capture creation continues. A true skip_sysctl is an explicit
// per-device opt-out and runs none of the tuning commands.
void capturedeviceApplySysctls(bool skip_sysctl)
{
    if (skip_sysctl)
    {
        return;
    }

    for (size_t i = 0; i < sizeof(sysctl_settings) / sizeof(sysctl_settings[0]); ++i)
    {
        const capturedevice_command_status_t status = capturedeviceSetSysctl(&sysctl_settings[i]);
        if (status == kCapturedeviceCommandOk)
        {
            continue;
        }

        LOGW("CaptureDevice: failed to apply sysctl setting %s", sysctl_settings[i].argv_setting);
        if (status == kCapturedeviceCommandTimedOut || status == kCapturedeviceCommandSpawnFailed ||
            status == kCapturedeviceCommandOutputTooLarge)
        {
            LOGW("CaptureDevice: skipping the remaining sysctl tuning after an unusable sysctl command");
            return;
        }
    }
}

void captureLinuxBuildProtocolFilter(const capture_protocol_filter_t *filter,
                                     char                             output[kCaptureLinuxProtocolFilterSize])
{
    output[0] = '\0';
    if (captureProtocolFilterIsEmpty(filter))
    {
        return;
    }

    /* One fixed-size cBPF bitmap lookup covers every literal protocol byte,
     * including zero (iptables -p 0 means "all"). X holds the bit index;
     * A selects one of eight 32-bit words, then returns !excluded[protocol].
     * Guarded entries and direct single-queue NFQUEUE rules use this same
     * bytecode for insertion and deletion. */
    enum
    {
        kResultOffset     = 5 + 3 * (kCaptureProtocolWordCount - 1) + 1,
        kInstructionCount = kResultOffset + 4
    };
    static_assert(kInstructionCount <= XT_BPF_MAX_NUM_INSTR, "protocol filter must fit xt_bpf");
    static_assert(kInstructionCount * 32 + 8 <= kCaptureLinuxProtocolFilterSize,
                  "decimal cBPF instructions must fit their fixed text buffer");
    struct sock_filter program[kInstructionCount] = {
        BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 9),
        BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 31),
        BPF_STMT(BPF_MISC | BPF_TAX, 0),
        BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 9),
        BPF_STMT(BPF_ALU | BPF_RSH | BPF_K, 5),
    };
    unsigned int at = 5;
    for (unsigned int word = 0; word < kCaptureProtocolWordCount - 1; ++word)
    {
        program[at++] = (struct sock_filter) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, word, 0, 2);
        program[at++] = (struct sock_filter) BPF_STMT(BPF_LD | BPF_IMM, filter->excluded[word]);
        program[at]   = (struct sock_filter) BPF_STMT(BPF_JMP | BPF_JA, kResultOffset - at - 1);
        ++at;
    }
    program[at++] = (struct sock_filter) BPF_STMT(BPF_LD | BPF_IMM, filter->excluded[kCaptureProtocolWordCount - 1]);
    program[at++] = (struct sock_filter) BPF_STMT(BPF_ALU | BPF_RSH | BPF_X, 0);
    program[at++] = (struct sock_filter) BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 1);
    program[at++] = (struct sock_filter) BPF_STMT(BPF_ALU | BPF_XOR | BPF_K, 1);
    program[at++] = (struct sock_filter) BPF_STMT(BPF_RET | BPF_A, 0);
    assert(at == kInstructionCount);

    size_t used = stringNPrintf(output, kCaptureLinuxProtocolFilterSize, "%u", (unsigned int) kInstructionCount);
    for (unsigned int i = 0; i < kInstructionCount; ++i)
    {
        used += stringNPrintf(output + used,
                              kCaptureLinuxProtocolFilterSize - used,
                              ",%u %u %u %u",
                              (unsigned int) program[i].code,
                              (unsigned int) program[i].jt,
                              (unsigned int) program[i].jf,
                              program[i].k);
    }
}

/* Callers reserve four extra argv entries per filter plus the NULL terminator. */
static void capturedeviceAppendProtocolFilter(const char **argv, size_t capacity, const char *protocol_filter)
{
    if (protocol_filter[0] == '\0')
    {
        return;
    }
    size_t count = 0;
    while (argv[count] != NULL)
    {
        ++count;
    }
    assert(count + 5 <= capacity);
    discard capacity;
    argv[count++] = "-m";
    argv[count++] = "bpf";
    argv[count++] = "--bytecode";
    argv[count++] = protocol_filter;
    argv[count]   = NULL;
}

/* Only direct rules and guarded entries carry source/local/protocol admission.
 * Every private-chain path is dominated by one of those entries. */
static capturedevice_command_status_t capturedeviceRunIptablesRule(
    capture_device_t *cdev, const char *operation, const char *chain, const char *cidr,
    capture_linux_rule_action_t action, const char *jump_chain, uint32_t queue_number, const char *rule_comment,
    const char *protocol_filter, const char *steering_filter, unsigned remaining_queues)
{
    assert((action == kCaptureActionQueue) == (jump_chain == NULL));
    char lock_wait_arg[16];
    stringNPrintf(lock_wait_arg, sizeof(lock_wait_arg), "%d", kCaptureIptablesLockWaitSeconds);

    /* A queue rule uses 22 base arguments, two four-argument BPF matches,
     * six statistic arguments and the terminating NULL. */
    const char *argv[37] = {"iptables", "-w", lock_wait_arg, "-t", "raw", operation, chain, NULL};
    size_t      count    = 7;
    if (cidr != NULL)
    {
        argv[count++] = "-s";
        argv[count++] = cidr;
        argv[count++] = "-m";
        argv[count++] = "addrtype";
        argv[count++] = "--dst-type";
        argv[count++] = "LOCAL";
    }
    argv[count++] = "-m";
    argv[count++] = "comment";
    argv[count++] = "--comment";
    argv[count++] = rule_comment;
    argv[count++] = action == kCaptureActionGoto ? "-g" : "-j";
    argv[count++] = action == kCaptureActionQueue ? "NFQUEUE" : jump_chain;
    char        queue_number_arg[16];
    if (action == kCaptureActionQueue)
    {
        stringNPrintf(queue_number_arg, sizeof(queue_number_arg), "%u", queue_number);
        argv[count++] = "--queue-num";
        argv[count++] = queue_number_arg;
        argv[count++] = "--queue-bypass";
    }
    argv[count] = NULL;
    capturedeviceAppendProtocolFilter(argv, ARRAY_SIZE(argv), protocol_filter);
    capturedeviceAppendProtocolFilter(argv, ARRAY_SIZE(argv), steering_filter);
    char probability_arg[16];
    if (remaining_queues > 1)
    {
        /* Integer fixed point keeps the decimal separator independent of the
         * process locale. Twelve places exceed xt_statistic's precision. */
        const uint64_t probability = UINT64_C(1000000000000) / remaining_queues;
        stringNPrintf(probability_arg, sizeof(probability_arg), "0.%012llu", (unsigned long long) probability);
        count = 0;
        while (argv[count] != NULL)
            ++count;
        assert(count + 7 <= ARRAY_SIZE(argv));
        argv[count++] = "-m";
        argv[count++] = "statistic";
        argv[count++] = "--mode";
        argv[count++] = "random";
        argv[count++] = "--probability";
        argv[count++] = probability_arg;
        argv[count]   = NULL;
    }
    return capturedeviceRunCommand(cdev, "iptables", argv);
}

capturedevice_command_status_t capturedeviceRunIptablesQueueRule(const char *operation, const char *chain,
                                                                 const char *cidr, uint32_t queue_number,
                                                                 const char *rule_comment, const char *protocol_filter)
{
    return capturedeviceRunIptablesRule(
        NULL, operation, chain, cidr, kCaptureActionQueue, NULL, queue_number, rule_comment, protocol_filter, "", 0);
}

static capturedevice_command_status_t capturedeviceReadIptablesRules(capture_device_t *cdev, const char *table,
                                                                     const char *chain, char **rules)
{
    char lock_wait_arg[16];
    stringNPrintf(lock_wait_arg, sizeof(lock_wait_arg), "%d", kCaptureIptablesLockWaitSeconds);
    const char *const                    argv[] = {"iptables", "-w", lock_wait_arg, "-t", table, "-S", chain, NULL};
    const capturedevice_command_status_t status =
        capturedeviceRunCommandCapture(cdev, "iptables", argv, kCaptureInspectionMaxOutputBytes, rules);

    // Listing a built-in chain always prints at least the policy line, so an
    // empty snapshot after a clean exit means the output was lost. Accepting it
    // would hide owned rules or make every NFQUEUE number look unused.
    if (status == kCapturedeviceCommandOk && (*rules == NULL || **rules == '\0'))
    {
        memoryFree(*rules);
        *rules = NULL;
        return kCapturedeviceCommandFailed;
    }

    return status;
}

capturedevice_command_status_t capturedeviceReadIptablesInputRules(char **input_rules)
{
    return capturedeviceReadIptablesRules(NULL, "filter", "INPUT", input_rules);
}

capturedevice_command_status_t capturedeviceReadIptablesRawRules(char **raw_rules)
{
    return capturedeviceReadIptablesRules(NULL, "raw", NULL, raw_rules);
}

static const char *capturedeviceCommandStatusName(capturedevice_command_status_t status)
{
    switch (status)
    {
    case kCapturedeviceCommandOk:
        return "success";
    case kCapturedeviceCommandFailed:
        return "nonzero exit";
    case kCapturedeviceCommandSpawnFailed:
        return "spawn failure";
    case kCapturedeviceCommandTimedOut:
        return "timeout";
    case kCapturedeviceCommandOutputTooLarge:
        return "output limit exceeded";
    case kCapturedeviceCommandExitUnknown:
        return "lost or signaled command exit";
    default:
        return "unknown failure";
    }
}

static bool capturedeviceCommandOutcomeMayBeUnknown(capturedevice_command_status_t status)
{
    return status == kCapturedeviceCommandTimedOut || status == kCapturedeviceCommandSpawnFailed ||
           status == kCapturedeviceCommandOutputTooLarge || status == kCapturedeviceCommandExitUnknown;
}

static void capturedeviceMarkQueueOption(const char *input_rules, const char *option, bool is_range, bool *used)
{
    const size_t option_len = stringLength(option);
    const char  *cursor     = input_rules;

    while ((cursor = strstr(cursor, option)) != NULL)
    {
        cursor += option_len;
        if (*cursor != ' ' && *cursor != '\t')
        {
            continue;
        }

        while (*cursor == ' ' || *cursor == '\t')
        {
            ++cursor;
        }

        char         *end   = NULL;
        unsigned long first = strtoul(cursor, &end, 10);
        if (end == cursor || first > UINT16_MAX)
        {
            continue;
        }

        unsigned long last = first;
        if (is_range)
        {
            if (*end != ':')
            {
                cursor = end;
                continue;
            }
            cursor             = end + 1;
            unsigned long high = strtoul(cursor, &end, 10);
            if (end == cursor || high > UINT16_MAX || high < first)
            {
                continue;
            }
            last = high;
        }

        for (unsigned long queue = first; queue <= last; ++queue)
        {
            used[queue] = true;
        }
        cursor = end;
    }
}

bool capturedeviceSelectUnusedQueueRange(const char *input_rules, const char *raw_rules, uint16_t start, uint16_t count,
                                         uint16_t *selected)
{
    assert(input_rules != NULL && raw_rules != NULL && selected != NULL && count > 0);

    bool *used = memoryAllocateZero(((size_t) UINT16_MAX + 1U) * sizeof(*used));
    capturedeviceMarkQueueOption(input_rules, "--queue-num", false, used);
    capturedeviceMarkQueueOption(input_rules, "--queue-balance", true, used);
    capturedeviceMarkQueueOption(raw_rules, "--queue-num", false, used);
    capturedeviceMarkQueueOption(raw_rules, "--queue-balance", true, used);

    for (uint32_t offset = 0; offset <= UINT16_MAX; ++offset)
    {
        const uint16_t candidate = (uint16_t) ((uint32_t) start + offset);
        if ((uint32_t) candidate + count > (uint32_t) UINT16_MAX + 1U)
        {
            /* A range cannot wrap, but the search for its first number can. */
            offset += UINT16_MAX - candidate;
            continue;
        }
        bool available = true;
        for (uint32_t lane = 0; lane < count; ++lane)
        {
            if (used[(uint32_t) candidate + lane])
            {
                /* Every skipped start also overlaps this occupied number. */
                offset += lane;
                available = false;
                break;
            }
        }
        if (available)
        {
            *selected = candidate;
            memoryFree(used);
            return true;
        }
    }

    memoryFree(used);
    return false;
}

bool capturedeviceSelectUnusedQueueNumber(const char *input_rules, const char *raw_rules, uint16_t start,
                                          uint16_t *selected)
{
    return capturedeviceSelectUnusedQueueRange(input_rules, raw_rules, start, 1, selected);
}

bool capturedeviceChooseQueueRange(uint16_t count, uint16_t *selected)
{
    char                          *input_rules = NULL;
    capturedevice_command_status_t status      = capturedeviceReadIptablesInputRules(&input_rules);
    if (status != kCapturedeviceCommandOk)
    {
        LOGE("CaptureDevice: cannot safely select an NFQUEUE number because INPUT rules could not be read (%s)",
             capturedeviceCommandStatusName(status));
        return false;
    }

    char *raw_rules = NULL;
    status          = capturedeviceReadIptablesRawRules(&raw_rules);
    if (status != kCapturedeviceCommandOk)
    {
        LOGE("CaptureDevice: cannot safely select an NFQUEUE number because raw table rules could not be read (%s)",
             capturedeviceCommandStatusName(status));
        memoryFree(input_rules);
        return false;
    }
    const bool found = capturedeviceSelectUnusedQueueRange(
        input_rules, raw_rules, GSTATE.capturedevice_queue_start_number, count, selected);
    memoryFree(input_rules);
    memoryFree(raw_rules);
    if (! found)
    {
        LOGE("CaptureDevice: no contiguous range of %u unreferenced NFQUEUE numbers is available",
             (unsigned int) count);
        return false;
    }

    return true;
}

bool capturedeviceChooseQueueNumber(uint16_t *selected)
{
    return capturedeviceChooseQueueRange(1, selected);
}

enum
{
    kCaptureRuleCommentSize = 48
};

static const char *capturedeviceRuleKindName(capture_linux_rule_kind_t kind)
{
    static const char *const names[] = {
        "direct NFQUEUE", "entry jump", "threshold", "lower branch", "opaque guard", "opaque NFQUEUE"};
    return names[kind];
}

static void capturedeviceFormatRuleComment(const capture_device_t *cdev, size_t index, char *comment,
                                           size_t comment_size)
{
    const capture_linux_rule_kind_t kind   = cdev->firewall_plan->rules[index].kind;
    const char                     *prefix = kind == kCaptureOwnedEntry ? "WWCAP_ENTRY"
                                             : kind == kCaptureOwnedOpaque || kind == kCaptureOwnedOpaqueGuard ? "WWCAP_OPAQUE"
                                                                                                               : "WWCAP";
    const int                       written =
        stringNPrintf(comment, comment_size, "%s_%016llX_%016zX", prefix, (unsigned long long) cdev->rule_token, index);
    assert(written >= 0 && (size_t) written < comment_size);
    discard written;
}

typedef struct capturedevice_tree_action_s
{
    capture_linux_rule_action_t action;
    uint16_t                    target;
} capturedevice_tree_action_t;

/* Node IDs are preorder; rules are postorder. Thus every child is populated
 * before its parent, and reversing the rule ledger removes parent edges first.
 * Every split still reduces the original receive hash modulo the total Q. */
static capturedevice_tree_action_t capturedeviceBuildTree(capture_device_t *cdev, uint16_t lo, uint16_t hi,
                                                          uint16_t *next_chain, size_t *next_rule)
{
    assert(lo < hi && hi <= cdev->queue_count);
    if (hi - lo == 1)
        return (capturedevice_tree_action_t) {.action = kCaptureActionQueue, .target = cdev->queues[lo].number};

    capture_linux_firewall_plan_t *plan = cdev->firewall_plan;
    const uint16_t                 node = (*next_chain)++;
    const uint16_t                 mid  = lo + (hi - lo) / 2;
    assert(lo < mid && mid < hi && node < cdev->queue_count - 1);
    const capturedevice_tree_action_t upper = capturedeviceBuildTree(cdev, mid, hi, next_chain, next_rule);
    const capturedevice_tree_action_t lower = capturedeviceBuildTree(cdev, lo, mid, next_chain, next_rule);
    captureLinuxBuildSteeringThresholdFilter(
        cdev->queue_count, mid, cdev->opaque_flow_mode, plan->chains[node].steering_filter);

    if (node == 0 && cdev->opaque_flow_mode == kDeviceOpaqueFlowSpread)
    {
        plan->rules[(*next_rule)++] = (capture_linux_rule_t) {.kind         = kCaptureOwnedOpaqueGuard,
                                                              .action       = kCaptureActionGoto,
                                                              .source_chain = node,
                                                              .target       = cdev->queue_count - 1};
    }
    plan->rules[(*next_rule)++] = (capture_linux_rule_t) {
        .kind = kCaptureOwnedThreshold, .action = upper.action, .source_chain = node, .target = upper.target};
    plan->rules[(*next_rule)++] = (capture_linux_rule_t) {
        .kind = kCaptureOwnedLower, .action = lower.action, .source_chain = node, .target = lower.target};
    return (capturedevice_tree_action_t) {.action = kCaptureActionGoto, .target = node};
}

void capturedeviceReleaseFirewallPlan(capture_device_t *cdev)
{
    capture_linux_firewall_plan_t *plan = cdev->firewall_plan;
    if (plan == NULL)
        return;
    memoryFree(plan->rules);
    memoryFree(plan->chains);
    memoryFree(plan);
    cdev->firewall_plan = NULL;
}

bool capturedevicePrepareFirewallPlan(capture_device_t *cdev)
{
    assert(cdev->queue_count > 0 && cdev->queues != NULL && cdev->firewall_plan == NULL);
    assert(cdev->opaque_flow_mode >= kDeviceOpaqueFlowPrefix && cdev->opaque_flow_mode <= kDeviceOpaqueFlowSpread);
    const size_t tree_count  = cdev->queue_count - 1;
    const bool   spread      = tree_count != 0 && cdev->opaque_flow_mode == kDeviceOpaqueFlowSpread;
    const size_t chain_count = tree_count + (spread ? 1 : 0);
    const size_t extra_rules = spread ? (size_t) cdev->queue_count + 1 : 0;
    size_t       internal_count;
    size_t       chain_bytes;
    size_t       rule_bytes;
    if (! memoryTryComputeArraySize(tree_count, 2, &internal_count) || internal_count > SIZE_MAX - extra_rules ||
        internal_count + extra_rules > SIZE_MAX - cdev->capture_range_count ||
        ! memoryTryComputeArraySize(chain_count, sizeof(capture_linux_chain_t), &chain_bytes) ||
        ! memoryTryComputeArraySize(
            internal_count + extra_rules + cdev->capture_range_count, sizeof(capture_linux_rule_t), &rule_bytes))
    {
        LOGE("CaptureDevice: refusing unrepresentable firewall ledger geometry (ranges=%u, queues=%u)",
             cdev->capture_range_count,
             (unsigned) cdev->queue_count);
        return false;
    }

    capture_linux_firewall_plan_t *plan = memoryAllocateZero(sizeof(*plan));
    plan->chain_count                   = chain_count;
    plan->rule_count                    = internal_count + extra_rules + cdev->capture_range_count;
    plan->entry_count                   = cdev->capture_range_count;
    plan->chains                        = chain_count != 0 ? memoryAllocateZero(chain_bytes) : NULL;
    plan->rules                         = memoryAllocateZero(rule_bytes);
    cdev->firewall_plan                 = plan;

    static_assert(kCaptureLinuxChainNameSize >= 27, "capture child chain names must fit");
    for (size_t i = 0; i < chain_count; ++i)
    {
        char *name = plan->chains[i].name;
        int   written;
        if (i == 0)
            written =
                stringNPrintf(name, kCaptureLinuxChainNameSize, "WWCAP_%016llX", (unsigned long long) cdev->rule_token);
        else if (i == tree_count)
            written = stringNPrintf(
                name, kCaptureLinuxChainNameSize, "WWCAP_%016llX_O", (unsigned long long) cdev->rule_token);
        else
            written = stringNPrintf(
                name, kCaptureLinuxChainNameSize, "WWCAP_%016llX_%03zX", (unsigned long long) cdev->rule_token, i);
        if (written < 0 || (size_t) written >= kCaptureLinuxChainNameSize)
        {
            LOGE("CaptureDevice: private chain name does not fit its bounded storage");
            capturedeviceReleaseFirewallPlan(cdev);
            return false;
        }
    }
    stringCopyN(cdev->chain_name, chain_count == 0 ? "PREROUTING" : plan->chains[0].name, sizeof(cdev->chain_name));

    size_t next_rule = 0;
    if (spread)
    {
        captureLinuxBuildOpaqueFilter(plan->opaque_filter);
        /* -A preserves the descending 1/Q, 1/(Q-1), ..., unconditional order.
         * This chain is only entered through the root's disjoint opaque guard. */
        for (uint16_t lane = cdev->queue_count; lane > 0; --lane)
            plan->rules[next_rule++] = (capture_linux_rule_t) {.kind             = kCaptureOwnedOpaque,
                                                               .action           = kCaptureActionQueue,
                                                               .source_chain     = (uint16_t) tree_count,
                                                               .target           = cdev->queues[lane - 1].number,
                                                               .remaining_queues = lane};
    }
    if (tree_count != 0)
    {
        uint16_t                          next_chain = 0;
        const capturedevice_tree_action_t root =
            capturedeviceBuildTree(cdev, 0, cdev->queue_count, &next_chain, &next_rule);
        assert(root.action == kCaptureActionGoto && root.target == 0 && next_chain == tree_count);
        discard root;
    }
    assert(next_rule == internal_count + extra_rules);
    for (uint32_t range = 0; range < cdev->capture_range_count; ++range)
        plan->rules[next_rule++] =
            (capture_linux_rule_t) {.kind         = tree_count == 0 ? kCaptureOwnedDirect : kCaptureOwnedEntry,
                                    .action       = tree_count == 0 ? kCaptureActionQueue : kCaptureActionJump,
                                    .source_chain = UINT16_MAX,
                                    .target       = tree_count == 0 ? cdev->queues[0].number : 0,
                                    .range_index  = range};
    assert(next_rule == plan->rule_count);
    return true;
}

uint32_t capturedevicePendingRangeCount(const capture_device_t *cdev)
{
    const capture_linux_firewall_plan_t *plan = cdev->firewall_plan;
    if (plan == NULL)
        return 0;
    uint32_t pending = 0;
    for (size_t i = plan->rule_count - plan->entry_count; i < plan->rule_count; ++i)
        if (plan->rules[i].state != kCaptureRuleAbsent)
            ++pending;
    return pending;
}

bool capturedeviceFirewallCleanupPending(const capture_device_t *cdev)
{
    const capture_linux_firewall_plan_t *plan = cdev->firewall_plan;
    if (plan == NULL)
        return false;
    for (size_t i = 0; i < plan->chain_count; ++i)
        if (plan->chains[i].state != kCaptureRuleAbsent)
            return true;
    for (size_t i = 0; i < plan->rule_count; ++i)
        if (plan->rules[i].state != kCaptureRuleAbsent)
            return true;
    return false;
}

static const char *capturedeviceRuleChain(const capture_device_t *cdev, const capture_linux_rule_t *rule)
{
    return rule->source_chain == UINT16_MAX ? "PREROUTING" : cdev->firewall_plan->chains[rule->source_chain].name;
}

static capturedevice_command_status_t capturedeviceRunOwnedRule(capture_device_t *cdev, size_t index,
                                                                const char *operation, const char *comment)
{
    const capture_linux_firewall_plan_t *plan  = cdev->firewall_plan;
    const capture_linux_rule_t          *rule  = &plan->rules[index];
    const bool                           entry = rule->source_chain == UINT16_MAX;
    const char *filter = rule->kind == kCaptureOwnedThreshold     ? plan->chains[rule->source_chain].steering_filter
                         : rule->kind == kCaptureOwnedOpaqueGuard ? plan->opaque_filter
                                                                  : "";
    return capturedeviceRunIptablesRule(cdev,
                                        operation,
                                        capturedeviceRuleChain(cdev, rule),
                                        entry ? cdev->capture_cidrs[rule->range_index] : NULL,
                                        rule->action,
                                        rule->action == kCaptureActionQueue ? NULL : plan->chains[rule->target].name,
                                        rule->action == kCaptureActionQueue ? rule->target : 0,
                                        comment,
                                        entry ? cdev->protocol_filter : "",
                                        filter,
                                        rule->remaining_queues);
}

typedef enum capture_snapshot_result_e
{
    kCaptureSnapshotAbsent,
    kCaptureSnapshotPresent,
    kCaptureSnapshotUnknown
} capture_snapshot_result_t;

typedef struct capture_snapshot_word_s
{
    const char *begin;
    const char *end;
    bool        quoted;
} capture_snapshot_word_t;

typedef enum capture_snapshot_field_e
{
    kCaptureFieldLiteral,
    kCaptureFieldArgument,
    kCaptureFieldComment
} capture_snapshot_field_t;

/* iptables -S prints chain and interface names literally. Only a recognized
 * comment value may consume a quoted newline while reconciling ownership. */
static bool capturedeviceReadSnapshotWord(const char **cursor, capture_snapshot_field_t field,
                                          capture_snapshot_word_t *word)
{
    const char *begin = *cursor + strspn(*cursor, " \t");
    if (*begin == '\0' || *begin == '\n')
        return false;
    word->quoted    = field != kCaptureFieldLiteral && (*begin == '"' || *begin == '\'');
    const char *end = begin;
    if (word->quoted)
    {
        const char quote = *begin++;
        end              = begin;
        while (*end != quote)
        {
            if (*end == '\\')
                ++end;
            if (*end == '\0' || (*end == '\n' && field != kCaptureFieldComment))
                return false;
            ++end;
        }
        *cursor = end + 1;
        if (**cursor != '\0' && **cursor != ' ' && **cursor != '\t' && **cursor != '\n')
            return false;
    }
    else
    {
        end += strcspn(end, " \t\n");
        *cursor = end;
    }
    word->begin = begin;
    word->end   = end;
    return true;
}

static bool capturedeviceSnapshotWordEquals(const capture_snapshot_word_t *word, const char *expected)
{
    for (const char *at = word->begin; at < word->end; ++at)
    {
        if (word->quoted && *at == '\\')
            ++at;
        if (*expected == '\0' || *at != *expected++)
            return false;
    }
    return *expected == '\0';
}

static bool capturedeviceSnapshotOption(const capture_snapshot_word_t *word, const char *short_name,
                                        const char *long_name)
{
    return capturedeviceSnapshotWordEquals(word, short_name) || capturedeviceSnapshotWordEquals(word, long_name);
}

/* Only a complete, parseable listing can establish absence. A declaration and
 * a reference to its name are distinct; a rule is identified by its exact
 * comment in the expected source chain, never text inside another argument. */
static capture_snapshot_result_t capturedeviceSnapshotFind(const char *rules, const char *chain, const char *comment)
{
    bool saw_record = false;
    while (*rules != '\0')
    {
        rules += strspn(rules, " \t");
        if (*rules == '\n')
        {
            ++rules;
            continue;
        }
        capture_snapshot_word_t operation, source;
        if (! capturedeviceReadSnapshotWord(&rules, kCaptureFieldLiteral, &operation) ||
            ! capturedeviceReadSnapshotWord(&rules, kCaptureFieldLiteral, &source))
            return kCaptureSnapshotUnknown;
        const bool declaration = capturedeviceSnapshotWordEquals(&operation, "-N");
        const bool policy      = capturedeviceSnapshotWordEquals(&operation, "-P");
        const bool append      = capturedeviceSnapshotWordEquals(&operation, "-A");
        const bool matches     = capturedeviceSnapshotWordEquals(&source, chain);
        if (! declaration && ! policy && ! append)
            return kCaptureSnapshotUnknown;
        bool found = declaration && matches && comment == NULL;
        if (policy)
        {
            capture_snapshot_word_t verdict;
            if (! capturedeviceReadSnapshotWord(&rules, kCaptureFieldLiteral, &verdict) ||
                (! capturedeviceSnapshotWordEquals(&verdict, "ACCEPT") &&
                 ! capturedeviceSnapshotWordEquals(&verdict, "DROP")))
                return kCaptureSnapshotUnknown;
        }
        if (append)
        {
            for (;;)
            {
                rules += strspn(rules, " \t");
                if (*rules == '\n')
                    break;
                capture_snapshot_word_t argument;
                if (! capturedeviceReadSnapshotWord(&rules, kCaptureFieldArgument, &argument))
                    return kCaptureSnapshotUnknown;
                if (argument.quoted)
                    continue;
                if (capturedeviceSnapshotWordEquals(&argument, "--comment"))
                    return kCaptureSnapshotUnknown; /* Missing the comment match that owns this value. */
                const bool match = capturedeviceSnapshotOption(&argument, "-m", "--match");
                if (match || capturedeviceSnapshotOption(&argument, "-i", "--in-interface") ||
                    capturedeviceSnapshotOption(&argument, "-o", "--out-interface") ||
                    capturedeviceSnapshotOption(&argument, "-j", "--jump") ||
                    capturedeviceSnapshotOption(&argument, "-g", "--goto"))
                {
                    capture_snapshot_word_t value;
                    if (! capturedeviceReadSnapshotWord(&rules, kCaptureFieldLiteral, &value))
                        return kCaptureSnapshotUnknown;
                    if (! match || ! capturedeviceSnapshotWordEquals(&value, "comment"))
                        continue;
                    if (! capturedeviceReadSnapshotWord(&rules, kCaptureFieldLiteral, &argument) ||
                        ! capturedeviceSnapshotWordEquals(&argument, "--comment") ||
                        ! capturedeviceReadSnapshotWord(&rules, kCaptureFieldComment, &value))
                        return kCaptureSnapshotUnknown;
                    if (matches && comment != NULL && capturedeviceSnapshotWordEquals(&value, comment))
                        found = true;
                }
            }
        }
        rules += strspn(rules, " \t");
        if (*rules != '\n')
            return kCaptureSnapshotUnknown;
        if (found)
            return kCaptureSnapshotPresent;
        saw_record = true;
        ++rules;
    }
    return saw_record ? kCaptureSnapshotAbsent : kCaptureSnapshotUnknown;
}

static bool capturedeviceReconcileUnknownRules(capture_device_t *cdev, size_t first, size_t end)
{
    capture_linux_firewall_plan_t *plan        = cdev->firewall_plan;
    bool                           has_unknown = false;
    for (size_t i = first; i < end; ++i)
        has_unknown = has_unknown || plan->rules[i].state == kCaptureRuleOutcomeUnknown;
    if (! has_unknown)
        return true;

    char                                *rules  = NULL;
    const capturedevice_command_status_t status = capturedeviceReadIptablesRules(cdev, "raw", NULL, &rules);
    if (status != kCapturedeviceCommandOk)
    {
        LOGE("CaptureDevice: could not reconcile rules for token %016llX (%s)",
             (unsigned long long) cdev->rule_token,
             capturedeviceCommandStatusName(status));
        return false;
    }
    bool resolved = true;
    for (size_t i = first; i < end; ++i)
    {
        capture_linux_rule_t *rule = &plan->rules[i];
        if (rule->state != kCaptureRuleOutcomeUnknown)
            continue;
        char comment[kCaptureRuleCommentSize];
        capturedeviceFormatRuleComment(cdev, i, comment, sizeof(comment));
        const capture_snapshot_result_t result =
            capturedeviceSnapshotFind(rules, capturedeviceRuleChain(cdev, rule), comment);
        if (result == kCaptureSnapshotUnknown)
        {
            LOGE("CaptureDevice: raw listing cannot establish ownership of rule %s in %s; retaining unknown state",
                 comment,
                 capturedeviceRuleChain(cdev, rule));
            resolved = false;
        }
        else
            rule->state = result == kCaptureSnapshotPresent ? kCaptureRuleInstalled : kCaptureRuleAbsent;
    }
    memoryFree(rules);
    return resolved;
}

/* A failed edge deletion is a barrier: preserve all unprocessed descendants
 * and every chain until a later lifecycle retry resolves the exact rule. */
static bool capturedeviceRemoveRules(capture_device_t *cdev, size_t first, size_t end)
{
    if (! capturedeviceReconcileUnknownRules(cdev, first, end))
        return false;
    for (size_t i = end; i > first; --i)
    {
        const size_t          index = i - 1;
        capture_linux_rule_t *rule  = &cdev->firewall_plan->rules[index];
        if (rule->state == kCaptureRuleAbsent)
            continue;
        assert(rule->state == kCaptureRuleInstalled);
        char comment[kCaptureRuleCommentSize];
        capturedeviceFormatRuleComment(cdev, index, comment, sizeof(comment));
        const capturedevice_command_status_t status = capturedeviceRunOwnedRule(cdev, index, "-D", comment);
        if (status != kCapturedeviceCommandOk)
        {
            if (capturedeviceCommandOutcomeMayBeUnknown(status))
                rule->state = kCaptureRuleOutcomeUnknown;
            LOGE("CaptureDevice: failed to remove %s rule %s in %s (%s); retaining its firewall ledger",
                 capturedeviceRuleKindName(rule->kind),
                 comment,
                 capturedeviceRuleChain(cdev, rule),
                 capturedeviceCommandStatusName(status));
            return false;
        }
        rule->state = kCaptureRuleAbsent;
    }
    return true;
}

static bool capturedeviceChangeChain(capture_device_t *cdev, size_t index, const char *operation,
                                     capture_rule_state_t success_state)
{
    capture_linux_chain_t *chain = &cdev->firewall_plan->chains[index];
    char lock_wait_arg[16];
    stringNPrintf(lock_wait_arg, sizeof(lock_wait_arg), "%d", kCaptureIptablesLockWaitSeconds);
    const char *const argv[] = {"iptables", "-w", lock_wait_arg, "-t", "raw", operation, chain->name, NULL};
    const capturedevice_command_status_t status = capturedeviceRunCommand(cdev, "iptables", argv);
    if (status != kCapturedeviceCommandOk)
    {
        if (capturedeviceCommandOutcomeMayBeUnknown(status))
            chain->state = kCaptureRuleOutcomeUnknown;
        LOGE("CaptureDevice: iptables %s for raw chain %s failed (%s)",
             operation,
             chain->name,
             capturedeviceCommandStatusName(status));
        return false;
    }
    chain->state = success_state;
    return true;
}

static bool capturedeviceReconcileUnknownChains(capture_device_t *cdev)
{
    capture_linux_firewall_plan_t *plan        = cdev->firewall_plan;
    bool                           has_unknown = false;
    for (size_t i = 0; i < plan->chain_count; ++i)
        has_unknown = has_unknown || plan->chains[i].state == kCaptureRuleOutcomeUnknown;
    if (! has_unknown)
        return true;

    /* No owned rules remain here. Neither a timed-out creation nor a timed-out
     * deletion proves ownership of a same-named empty chain in a later snapshot. */
    char                                *rules  = NULL;
    const capturedevice_command_status_t status = capturedeviceReadIptablesRules(cdev, "raw", NULL, &rules);
    if (status != kCapturedeviceCommandOk)
    {
        LOGE("CaptureDevice: cannot reconcile chains for token %016llX (%s)",
             (unsigned long long) cdev->rule_token,
             capturedeviceCommandStatusName(status));
        return false;
    }
    bool resolved = true;
    for (size_t i = 0; i < plan->chain_count; ++i)
    {
        capture_linux_chain_t *chain = &plan->chains[i];
        if (chain->state != kCaptureRuleOutcomeUnknown)
            continue;
        if (capturedeviceSnapshotFind(rules, chain->name, NULL) != kCaptureSnapshotAbsent)
        {
            LOGE("CaptureDevice: ownership of raw chain %s remains uncertain; leaving it untouched", chain->name);
            resolved = false;
        }
        else
            chain->state = kCaptureRuleAbsent;
    }
    memoryFree(rules);
    return resolved;
}

bool capturedeviceRemoveInstalledRules(capture_device_t *cdev)
{
    const capture_linux_firewall_plan_t *plan = cdev->firewall_plan;
    if (plan == NULL)
        return true;
    const size_t entry_start = plan->rule_count - plan->entry_count;
    /* No entry may reach a partially dismantled graph, and no chain may be
     * deleted while any exact owned rule remains present or outcome-unknown. */
    if (! capturedeviceRemoveRules(cdev, entry_start, plan->rule_count) ||
        ! capturedeviceRemoveRules(cdev, 0, entry_start))
        return false;
    /* With every owned rule absent, empty chains have independent lifetimes.
     * A busy or ambiguous chain must not strand other confirmed-owned chains. */
    bool result = capturedeviceReconcileUnknownChains(cdev);
    for (size_t i = 0; i < plan->chain_count; ++i)
    {
        if (plan->chains[i].state != kCaptureRuleInstalled)
            continue;
        if (! capturedeviceChangeChain(cdev, i, "-X", kCaptureRuleAbsent))
            result = false;
    }
    return result;
}

char *capturedeviceFormatCidrString(const ipmask_t *range)
{
    char cidr[24];
    capturedeviceFormatCidr(range, cidr, sizeof(cidr));
    return stringDuplicate(cidr);
}

void capturedeviceFreeCidrs(char **cidrs, uint32_t count)
{
    if (cidrs == NULL)
        return;
    for (uint32_t i = 0; i < count; ++i)
        memoryFree(cidrs[i]);
    memoryFree(cidrs);
}

bool capturedeviceInstallRules(capture_device_t *cdev)
{
    assert(! capturedeviceFirewallCleanupPending(cdev));
    if (! capturedeviceReaderOperational(cdev))
        return false;
    if (cdev->firewall_plan == NULL && ! capturedevicePrepareFirewallPlan(cdev))
        return false;

    capture_linux_firewall_plan_t *plan = cdev->firewall_plan;
    /* Allocate and describe the complete graph first, then create every chain
     * before installing any references. Readers remain inactive and serviced
     * with NF_ACCEPT throughout every supervised command. */
    for (size_t i = 0; i < plan->chain_count; ++i)
    {
        if (! capturedeviceReaderOperational(cdev) ||
            ! capturedeviceChangeChain(cdev, i, "-N", kCaptureRuleInstalled) || ! capturedeviceReaderOperational(cdev))
            return false;
    }
    for (size_t i = 0; i < plan->rule_count; ++i)
    {
        capture_linux_rule_t *rule = &plan->rules[i];
        if (! capturedeviceReaderOperational(cdev))
        {
            LOGE("CaptureDevice: reader failed before %s rule %zu could be installed",
                 capturedeviceRuleKindName(rule->kind),
                 i);
            return false;
        }
        assert(rule->state == kCaptureRuleAbsent);
        char comment[kCaptureRuleCommentSize];
        capturedeviceFormatRuleComment(cdev, i, comment, sizeof(comment));
        /* Entries retain head insertion and device precedence. Private rules
         * append the conditional upper action before the default lower one. */
        const char                          *operation = rule->source_chain == UINT16_MAX ? "-I" : "-A";
        const capturedevice_command_status_t status    = capturedeviceRunOwnedRule(cdev, i, operation, comment);
        if (status != kCapturedeviceCommandOk)
        {
            if (capturedeviceCommandOutcomeMayBeUnknown(status))
                rule->state = kCaptureRuleOutcomeUnknown;
            LOGE("CaptureDevice: failed to install %s rule %s in %s (%s)",
                 capturedeviceRuleKindName(rule->kind),
                 comment,
                 capturedeviceRuleChain(cdev, rule),
                 capturedeviceCommandStatusName(status));
            return false;
        }
        rule->state = kCaptureRuleInstalled;
        if (! capturedeviceReaderOperational(cdev))
        {
            LOGE("CaptureDevice: reader failed after %s rule %zu was installed",
                 capturedeviceRuleKindName(rule->kind),
                 i);
            return false;
        }
    }
    return true;
}
