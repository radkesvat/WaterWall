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

/* Keep the Reactive Mux readers. For Credit Mux a malformed budget must
 * not silently change the offer on the wire. */
bool muxReadReceiveLimits(const cJSON *settings, uint8_t flow_control, int *child_limit, int *resume, int *parent_limit)
{
    const char *names[]  = {"child-buffer-limit", "child-buffer-resume-threshold", "parent-buffer-limit"};
    int        *values[] = {child_limit, resume, parent_limit};
    for (size_t i = 0; i < ARRAY_SIZE(names); ++i)
    {
        if (flow_control == kMuxReactive)
        {
            getIntFromJsonObjectOrDefault(values[i], settings, names[i], *values[i]);
            continue;
        }
        int64_t value = *values[i];
        if (jsonGetObjectIntegerInRange(settings, names[i], 1, INT_MAX, &value) == kJsonValueInvalid)
        {
            LOGF("Mux: \"%s\" must be an integer in [1, INT_MAX] for Credit Mux", names[i]);
            return false;
        }
        *values[i] = (int) value;
    }
    return true;
}
