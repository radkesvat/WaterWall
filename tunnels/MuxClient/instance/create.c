#include "structure.h"

#include "loggers/network_logger.h"

static bool muxclientComputeFixedStorageGeometry(size_t workers_count, uint32_t fixed_connections_count,
                                                 size_t *parents_bytes_out)
{
    assert(parents_bytes_out != NULL && workers_count > 0 && fixed_connections_count > 0);
    *parents_bytes_out = 0;

    if (workers_count > SIZE_MAX / fixed_connections_count)
    {
        return false;
    }

    const size_t slots = workers_count * fixed_connections_count;
    size_t       parents_bytes;
    if (! memoryTryComputeArraySize(slots, sizeof(line_t *), &parents_bytes))
    {
        return false;
    }

    *parents_bytes_out = parents_bytes;
    return true;
}

static void muxclientPrepareCredit(tunnel_t *t)
{
    const muxclient_tstate_t *ts = tunnelGetState(t);
    muxCreditPrepareConfig(ts->max_children, ts->child_buffer_limit, ts->parent_buffer_limit, ts->parent_write_limit);
}

tunnel_t *muxclientTunnelCreate(node_t *node)
{
    int wc = getWorkersCount();

    if (wc <= 0)
    {
        LOGF("MuxClient: at least one worker is required");
        return NULL;
    }
    /* getWorkersCount() returns an 8-bit count; this fixed worker state fits on every target. */
    const size_t worker_bytes = (size_t) wc * sizeof(muxclient_worker_state_t);

    tunnel_t *t = tunnelCreate(node, sizeof(muxclient_tstate_t) + worker_bytes, sizeof(muxclient_lstate_t));
    if (! t)
    {
        return NULL;
    }

    t->fnInitU    = &muxclientTunnelUpStreamInit;
    t->fnFinU     = &muxclientTunnelUpStreamFinish;
    t->fnPayloadU = &muxclientTunnelUpStreamPayload;
    t->fnPauseU   = &muxclientTunnelUpStreamPause;
    t->fnResumeU  = &muxclientTunnelUpStreamResume;
    t->fnEstD     = &muxclientTunnelDownStreamEst;
    t->fnFinD     = &muxclientTunnelDownStreamFinish;
    t->fnPayloadD = &muxclientTunnelDownStreamPayload;
    t->fnPauseD   = &muxclientTunnelDownStreamPause;
    t->fnResumeD  = &muxclientTunnelDownStreamResume;

    t->onWorkerQuiesce = &muxclientTunnelOnWorkerQuiesce;
    t->onWorkerStop = &muxclientTunnelOnWorkerStop;
    t->onDestroy    = &muxclientTunnelDestroy;

    const cJSON                  *settings                      = node->node_settings_json;
    muxclient_tstate_t           *ts                            = tunnelGetState(t);
    mux_limits_t                  limits                        = muxGetDefaultLimits(RAM_PROFILE);
    uint32_t                      staged_fixed_connections      = 0;

    if (! muxReadFlowControl(node, "MuxClient", &ts->flow_control, &ts->selector_source, &ts->adaptive_window) ||
        ! muxReadLimits(settings, "MuxClient", ts->flow_control, &limits, &ts->memory_budget))
    {
        tunnelDestroy(t);
        return NULL;
    }

    ts->keepalive         = true;
    int64_t ping_interval = kMuxDefaultPingIntervalMs;
    int64_t pong_timeout  = kMuxDefaultPongTimeoutMs;
    if (jsonGetObjectBoolean(settings, "keepalive", &ts->keepalive) == kJsonValueInvalid ||
        jsonGetObjectIntegerInRange(settings, "ping-interval", 1, INT_MAX, &ping_interval) == kJsonValueInvalid ||
        jsonGetObjectIntegerInRange(settings, "tolerance-ms", 1, INT_MAX, &pong_timeout) == kJsonValueInvalid)
    {
        LOGF("MuxClient: keepalive must be boolean; ping-interval and tolerance-ms must be integers in [1, INT_MAX]");
        tunnelDestroy(t);
        return NULL;
    }
    ts->ping_interval_ms = (uint32_t) ping_interval;
    ts->pong_timeout_ms  = (uint32_t) pong_timeout;

    ts->max_children                  = limits.max_children;
    ts->child_buffer_limit            = limits.child_buffer_limit;
    ts->child_buffer_resume_threshold = limits.child_buffer_resume_threshold;
    ts->parent_buffer_limit           = limits.parent_buffer_limit;
    ts->parent_write_limit            = limits.parent_write_limit;
    ts->parent_write_pause_threshold  = limits.parent_write_pause_threshold;
    ts->parent_write_resume_threshold = limits.parent_write_resume_threshold;
    ts->detached_buffer_limit         = limits.detached_buffer_limit;
    ts->detached_child_limit          = limits.detached_child_limit;
    getBoolFromJsonObjectOrDefault(&ts->log_main_line_stats, settings, "log-main-line-stats", false);
    if (ts->flow_control == kMuxCredit)
    {
        if (! muxCreditValidateConfig(
                ts->max_children, ts->child_buffer_limit, ts->parent_buffer_limit, ts->parent_write_limit, 0))
        {
            tunnelDestroy(t);
            return NULL;
        }
        t->onPrepare = muxclientPrepareCredit;
    }
    ts->workers_count         = (uint32_t) wc;
    for (uint32_t wid = 0; wid < ts->workers_count; ++wid)
    {
        bufferbudgetInit(&ts->worker_states[wid].detached_queue_budget,
                         (buffer_budget_cost_t) {.bytes = SIZE_MAX, .charge = SIZE_MAX});
        bufferbudgetInit(&ts->worker_states[wid].pending_loss_queue_budget,
                         (buffer_budget_cost_t) {.bytes = SIZE_MAX, .charge = SIZE_MAX});
    }

    ts->concurrency_mode =
        parseDynamicNumericValueFromJsonObject(settings, "mode", 3, "timer", "counter", "fixed-connections-count")
            .status;

    if (ts->concurrency_mode != kConcurrencyModeTimer && ts->concurrency_mode != kConcurrencyModeCounter &&
        ts->concurrency_mode != kConcurrencyModeFixedConnectionsCount)
    {
        LOGF("MuxClient: Invalid concurrency mode: %u", ts->concurrency_mode);
        tunnelDestroy(t);
        return NULL;
    }

    if (ts->concurrency_mode == kConcurrencyModeTimer)
    {
        int duration = 0;
        if (! getIntFromJsonObject(&duration, settings, "connection-duration-ms"))
        {
            LOGF("MuxClient: \"connection-duration-ms\" is not specified", duration);
            tunnelDestroy(t);
            return NULL;
        }
        if (duration <= 0)
        {
            LOGF("MuxClient: duration must be greater than 0, got %d", duration);
            tunnelDestroy(t);
            return NULL;
        }
        if (duration <= 60)
        {
            LOGF("MuxClient: This value is in Milliseconds: you are probably wrong with value lower than 60 , value is"
                 " %d",
                 duration);
            tunnelDestroy(t);
            return NULL;
        }

        ts->concurrency_duration = duration;
    }

    if (ts->concurrency_mode == kConcurrencyModeCounter)
    {
        int counter = 0;
        if (! getIntFromJsonObject(&counter, settings, "connection-capacity"))
        {
            LOGF("MuxClient: \"connection-capacity\" is not specified", counter);
            tunnelDestroy(t);
            return NULL;
        }

        if (counter <= 0)
        {
            LOGF("MuxClient: \"connection-capacity\" must be greater than 0, got %d", counter);
            tunnelDestroy(t);
            return NULL;
        }
        ts->concurrency_capacity = counter;
    }

    if (ts->concurrency_mode == kConcurrencyModeFixedConnectionsCount)
    {
        int fixed_connections_count = 0;
        if (! getIntFromJsonObject(&fixed_connections_count, settings, "per-worker-connections-count"))
        {
            LOGF("MuxClient: \"per-worker-connections-count\" is not specified");
            tunnelDestroy(t);
            return NULL;
        }

        if (fixed_connections_count <= 0)
        {
            LOGF("MuxClient: \"per-worker-connections-count\" must be greater than 0, got %d", fixed_connections_count);
            tunnelDestroy(t);
            return NULL;
        }

        staged_fixed_connections = (uint32_t) fixed_connections_count;
    }

    line_t                  **staged_fixed_parent_lines   = NULL;

    if (staged_fixed_connections != 0)
    {
        size_t fixed_parent_bytes;
        if (! muxclientComputeFixedStorageGeometry((size_t) wc, staged_fixed_connections, &fixed_parent_bytes))
        {
            LOGF("MuxClient: \"per-worker-connections-count\" is too large: %u", staged_fixed_connections);
            tunnelDestroy(t);
            return NULL;
        }
        staged_fixed_parent_lines = memoryAllocateZero(fixed_parent_bytes);
    }

    ts->fixed_connections_count   = staged_fixed_connections;
    ts->fixed_parent_lines        = staged_fixed_parent_lines;

    LOGI("MuxClient: flow-control=%s wire-version=%u selector-source=%s adaptive-window=%s node=%s "
         "max-children=%u child-buffer-limit=%u child-buffer-resume-threshold=%u parent-buffer-limit=%u "
         "parent-write-buffer-limit=%u keepalive=%s log-main-line-stats=%s memory-budget=%llu",
         muxFlowControlName(ts->flow_control),
         (unsigned) ts->flow_control,
         muxSelectorSourceName(ts->selector_source),
         boolToYesNo(ts->adaptive_window),
         muxNodeLabel(node),
         ts->max_children,
         ts->child_buffer_limit,
         ts->child_buffer_resume_threshold,
         ts->parent_buffer_limit,
         ts->parent_write_limit,
         boolToYesNo(ts->keepalive),
         boolToYesNo(ts->log_main_line_stats),
         (unsigned long long) ts->memory_budget.limit);
    return t;
}
