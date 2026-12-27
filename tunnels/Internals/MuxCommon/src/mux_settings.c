#include "MuxCommon/mux_settings.h"

#include "loggers/network_logger.h"
#include "node_builder/config_policy.h"

const char *muxNodeLabel(const node_t *node)
{
    return configPolicyDiagnostic(node && node->name ? node->name : "<unnamed>");
}

const char *muxFlowControlName(uint8_t flow_control)
{
    assert(flow_control == kMuxReactive || flow_control == kMuxCredit);
    return flow_control == kMuxCredit ? "credit" : "reactive";
}

const char *muxSelectorSourceName(uint8_t source)
{
    static const char *const names[] = {"default", "flow-control", "wire-version", "both"};
    assert(source < ARRAY_SIZE(names));
    return names[source];
}

/* cJSON lookups otherwise take the first member. A later selector must
 * never hide behind it, including in an unrestricted configuration. */
static bool exactSingleSetting(const cJSON *settings, const char *key)
{
    if (! jsonObjectFieldStringsAreExact(settings, key))
        return false;
    const cJSON *first = cJSON_GetObjectItemCaseSensitive(settings, key);
    if (first)
    {
        for (const cJSON *item = first->next; item; item = item->next)
            if (item->string && strcmp(item->string, key) == 0)
                return false;
    }
    return true;
}

bool muxReadFlowControl(const node_t *node, const char *role, uint8_t *flow_control, uint8_t *source,
                        bool *adaptive_window)
{
    const cJSON *settings = node->node_settings_json;
    const char  *flow     = NULL;
    if (! exactSingleSetting(settings, "flow-control") ||
        jsonGetObjectNonEmptyString(settings, "flow-control", &flow) == kJsonValueInvalid ||
        (flow && strcmp(flow, "reactive") != 0 && strcmp(flow, "credit") != 0))
    {
        LOGF("%s: \"flow-control\" must be a single string, either \"reactive\" or \"credit\"", role);
        return false;
    }
    int64_t                   selection = kMuxReactive;
    const json_value_status_t wire =
        jsonGetObjectIntegerInRange(settings, "wire-version", kMuxReactive, kMuxCredit, &selection);
    if (wire == kJsonValueInvalid || ! exactSingleSetting(settings, "wire-version"))
    {
        LOGF("%s: \"wire-version\" must be a single integer, either 1 or 2", role);
        return false;
    }
    if (flow)
    {
        const uint8_t named = strcmp(flow, "credit") == 0 ? kMuxCredit : kMuxReactive;
        if (wire == kJsonValuePresent && selection != named)
        {
            LOGF("%s: conflicting selectors flow-control=%s and wire-version=%u. Use wire-version=%u or omit it "
                 "(node=%s)",
                 role,
                 flow,
                 (unsigned) selection,
                 (unsigned) named,
                 muxNodeLabel(node));
            return false;
        }
        selection = named;
    }
    bool adaptive = false;
    if (! exactSingleSetting(settings, "adaptive-window") ||
        jsonGetObjectBoolean(settings, "adaptive-window", &adaptive) == kJsonValueInvalid)
    {
        LOGF("%s: \"adaptive-window\" must be a single boolean", role);
        return false;
    }
    if (adaptive && selection != kMuxCredit)
    {
        LOGF("%s: enabling \"adaptive-window\" requires Credit Mux (flow-control=credit, wire-version=2)", role);
        return false;
    }
    *flow_control    = (uint8_t) selection;
    *source          = (flow ? kMuxSelectorFlow : 0) | (wire == kJsonValuePresent ? kMuxSelectorWire : 0);
    *adaptive_window = adaptive;
    return true;
}

static bool readIntegerLimit(const cJSON *settings, const char *role, const char *key, int minimum, uint32_t *limit)
{
    int64_t value = *limit;
    if (jsonGetObjectIntegerInRange(settings, key, minimum, INT_MAX, &value) == kJsonValueInvalid)
    {
        LOGF("%s: \"%s\" must be an integer in [%d, INT_MAX]", role, key, minimum);
        return false;
    }
    *limit = (uint32_t) value;
    return true;
}

/* Preserve the permissive JSON reader for Reactive receive and detached
 * limits. Credit receive limits enter the wire offer and must be exact. */
static bool readQueueLimit(const cJSON *settings, const char *role, const char *key, int minimum, uint32_t *limit)
{
    int value;
    getIntFromJsonObjectOrDefault(&value, settings, key, (int) *limit);
    if (value < minimum)
    {
        LOGF("%s: \"%s\" must be at least %d, got %d", role, key, minimum, value);
        return false;
    }
    *limit = (uint32_t) value;
    return true;
}

static bool readMemoryBudget(const cJSON *settings, const char *role, const mux_limits_t *limits,
                             mux_memory_budget_t *budget)
{
    int64_t value = 0;
    if (! exactSingleSetting(settings, "memory-budget") ||
        jsonGetObjectIntegerInRange(settings, "memory-budget", 1, INT64_MAX, &value) == kJsonValueInvalid)
    {
        LOGF("%s: \"memory-budget\" must be a single positive integer in bytes", role);
        return false;
    }

    muxMemoryBudgetInit(budget, (uint64_t) value, limits->parent_buffer_limit, limits->parent_write_limit);
    if (! budget->limit)
        return true;
    if (! limits->parent_buffer_limit)
    {
        LOGF("%s: \"memory-budget\" requires a positive \"parent-buffer-limit\"", role);
        return false;
    }
    if (budget->limit < budget->parent_charge)
    {
        LOGF("%s: \"memory-budget\" must fit at least one parent (%llu bytes for receive and write limits)",
             role,
             (unsigned long long) budget->parent_charge);
        return false;
    }
    return true;
}

bool muxReadLimits(const cJSON *settings, const char *role, uint8_t flow_control, mux_limits_t *limits,
                   mux_memory_budget_t *budget)
{
    *limits = muxGetDefaultLimits(RAM_PROFILE, flow_control == kMuxCredit);
    if (! readIntegerLimit(settings, role, "max-children", 1, &limits->max_children) ||
        ! readIntegerLimit(settings, role, "parent-write-buffer-limit", 1, &limits->parent_write_limit) ||
        ! readIntegerLimit(
            settings, role, "parent-write-buffer-pause-threshold", 1, &limits->parent_write_pause_threshold) ||
        ! readIntegerLimit(
            settings, role, "parent-write-buffer-resume-threshold", 0, &limits->parent_write_resume_threshold) ||
        ! readIntegerLimit(settings,
                           role,
                           "child-buffer-resume-threshold",
                           flow_control == kMuxCredit ? 1 : 0,
                           &limits->child_buffer_resume_threshold))
        return false;
    if (limits->parent_write_resume_threshold >= limits->parent_write_pause_threshold ||
        limits->parent_write_pause_threshold >= limits->parent_write_limit)
    {
        LOGF("%s: require parent-write-buffer-resume-threshold=%u < "
             "parent-write-buffer-pause-threshold=%u < parent-write-buffer-limit=%u",
             role,
             limits->parent_write_resume_threshold,
             limits->parent_write_pause_threshold,
             limits->parent_write_limit);
        return false;
    }

    if (flow_control == kMuxCredit)
    {
        if (! readIntegerLimit(settings, "Mux", "child-buffer-limit", 1, &limits->child_buffer_limit) ||
            ! readIntegerLimit(settings, "Mux", "parent-buffer-limit", 1, &limits->parent_buffer_limit))
            return false;
    }
    else if (! readQueueLimit(settings, role, "child-buffer-limit", 1, &limits->child_buffer_limit) ||
             ! readQueueLimit(settings, role, "parent-buffer-limit", 0, &limits->parent_buffer_limit))
        return false;

    limits->child_buffer_resume_threshold = min(limits->child_buffer_resume_threshold, limits->child_buffer_limit);
    return readQueueLimit(settings, role, "detached-buffer-limit", 0, &limits->detached_buffer_limit) &&
           readQueueLimit(settings, role, "detached-child-limit", 0, &limits->detached_child_limit) &&
           readMemoryBudget(settings, role, limits, budget);
}
