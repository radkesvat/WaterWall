#pragma once

#include "MuxCommon/mux_limits.h"
#include "MuxCommon/mux_memory.h"

/* Keep one protocol value in the instance. The source records only which
 * keys were present, for startup and periodic diagnostics. */
enum
{
    kMuxReactive = 1,
    kMuxCredit   = 2
};

enum
{
    kMuxSelectorDefault = 0,
    kMuxSelectorFlow    = 1,
    kMuxSelectorWire    = 2,
    kMuxSelectorBoth    = kMuxSelectorFlow | kMuxSelectorWire
};

bool        muxReadFlowControl(const node_t *node, const char *role, uint8_t *flow_control, uint8_t *source,
                               bool *adaptive_window);
const char *muxNodeLabel(const node_t *node);
const char *muxFlowControlName(uint8_t flow_control);
const char *muxSelectorSourceName(uint8_t source);

/** Select profile and protocol defaults, apply explicit overrides and validate the effective limits. */
bool muxReadLimits(const cJSON *settings, const char *role, uint8_t flow_control, mux_limits_t *limits,
                   mux_memory_budget_t *budget);
