#include "structure.h"

#include "loggers/network_logger.h"

static bool muxserverReadUintSetting(const cJSON *settings, const char *name, uint32_t default_value, int64_t minimum,
                                     int64_t maximum, uint32_t *value)
{
    int64_t parsed = 0;
    switch (jsonGetObjectIntegerInRange(settings, name, minimum, maximum, &parsed))
    {
    case kJsonValueMissing:
        *value = default_value;
        return true;
    case kJsonValuePresent:
        *value = (uint32_t) parsed;
        return true;
    case kJsonValueInvalid:
        LOGF("MuxServer: \"%s\" must be an integer in range [%lld, %lld]",
             name,
             (long long) minimum,
             (long long) maximum);
        return false;
    }
    return false;
}

static void muxserverPrepareCredit(tunnel_t *t)
{
    const muxserver_tstate_t *ts = tunnelGetState(t);
    muxCreditPrepareConfig(ts->limits.max_children,
                           ts->limits.child_buffer_limit,
                           ts->limits.parent_buffer_limit,
                           ts->limits.parent_write_limit);
}

tunnel_t *muxserverTunnelCreate(node_t *node)
{
    int wc = getWorkersCount();

    if (wc <= 0)
    {
        LOGF("MuxServer: at least one worker is required");
        return NULL;
    }
    /* getWorkersCount() returns an 8-bit count; this fixed worker state fits on every target. */
    const size_t worker_state_bytes = (size_t) wc * sizeof(muxserver_worker_state_t);

    tunnel_t *t = tunnelCreate(node, sizeof(muxserver_tstate_t) + worker_state_bytes, sizeof(muxserver_lstate_t));
    if (! t)
    {
        return NULL;
    }

    t->onLineCleanup = muxserverCleanup;
    t->fnInitU    = &muxserverTunnelUpstreamInit;
    t->fnFinishU  = &muxserverTunnelUpstreamFinish;
    t->fnPayloadU = &muxserverTunnelUpstreamPayload;
    t->fnPauseU   = &muxserverTunnelUpstreamPause;
    t->fnResumeU  = &muxserverTunnelUpstreamResume;
    t->fnEstD     = &muxserverTunnelDownstreamEst;
    t->fnFinishD  = &muxserverTunnelDownstreamFinish;
    t->fnPayloadD = &muxserverTunnelDownstreamPayload;
    t->fnPauseD   = &muxserverTunnelDownstreamPause;
    t->fnResumeD  = &muxserverTunnelDownstreamResume;

    t->onWorkerQuiesce = &muxserverTunnelOnWorkerQuiesce;
    t->onWorkerStop    = &muxserverTunnelOnWorkerStop;
    t->onStop          = &muxserverTunnelOnStop;
    t->onDestroy       = &muxserverTunnelDestroy;

    const mux_admission_defaults_t admission_defaults            = muxGetDefaultAdmissionLimits(RAM_PROFILE);
    const cJSON                   *settings                      = node->node_settings_json;
    muxserver_tstate_t            *ts                            = tunnelGetState(t);
    uint32_t                       max_live_children             = 0;
    uint32_t                       memory_fallback_children      = 0;
    uint32_t                       initial_child_idle_timeout_ms = 0;
    uint32_t                       active_child_idle_timeout_ms  = 0;
    uint32_t                       memory_high_watermark         = 0;
    uint32_t                       memory_low_watermark          = 0;
    uint32_t                       memory_reserve                = 0;

    ts->keepalive = true;
    if (jsonGetObjectBoolean(settings, "keepalive", &ts->keepalive) == kJsonValueInvalid)
    {
        LOGF("MuxServer: keepalive must be boolean");
        tunnelDestroy(t);
        return NULL;
    }

    if (! muxReadFlowControl(node, "MuxServer", &ts->flow_control, &ts->selector_source, &ts->adaptive_window) ||
        ! muxReadLimits(settings, "MuxServer", ts->flow_control, &ts->limits, &ts->memory_budget))
    {
        tunnelDestroy(t);
        return NULL;
    }

    if (! muxserverReadUintSetting(
            settings, "max-live-children", kMuxDefaultMaxLiveChildren, 0, INT_MAX, &max_live_children) ||
        ! muxserverReadUintSetting(settings,
                                   "memory-fallback-max-live-children",
                                   admission_defaults.fallback_live_children,
                                   1,
                                   INT_MAX,
                                   &memory_fallback_children) ||
        ! muxserverReadUintSetting(settings,
                                   "initial-child-idle-timeout-ms",
                                   kMuxDefaultInitialChildIdleTimeoutMs,
                                   1,
                                   INT_MAX,
                                   &initial_child_idle_timeout_ms) ||
        ! muxserverReadUintSetting(settings,
                                   "active-child-idle-timeout-ms",
                                   kMuxDefaultActiveChildIdleTimeoutMs,
                                   1,
                                   INT_MAX,
                                   &active_child_idle_timeout_ms) ||
        ! muxserverReadUintSetting(settings,
                                   "memory-high-watermark-percent",
                                   kMuxDefaultMemoryHighWatermarkPercent,
                                   1,
                                   99,
                                   &memory_high_watermark) ||
        ! muxserverReadUintSetting(settings,
                                   "memory-low-watermark-percent",
                                   kMuxDefaultMemoryLowWatermarkPercent,
                                   1,
                                   99,
                                   &memory_low_watermark) ||
        ! muxserverReadUintSetting(
            settings, "memory-reserve", admission_defaults.memory_reserve, 0, INT_MAX, &memory_reserve))
    {
        tunnelDestroy(t);
        return NULL;
    }

    if (max_live_children != 0 && ts->limits.max_children > max_live_children)
    {
        LOGF("MuxServer: \"max-children\" (%u) must not exceed \"max-live-children\" (%u)",
             ts->limits.max_children,
             max_live_children);
        tunnelDestroy(t);
        return NULL;
    }
    if (max_live_children != 0 && memory_fallback_children > max_live_children)
    {
        LOGF("MuxServer: \"memory-fallback-max-live-children\" (%u) must not exceed "
             "\"max-live-children\" (%u)",
             memory_fallback_children,
             max_live_children);
        tunnelDestroy(t);
        return NULL;
    }
    if (memory_low_watermark >= memory_high_watermark)
    {
        LOGF("MuxServer: memory low watermark (%u) must be lower than high watermark (%u)",
             memory_low_watermark,
             memory_high_watermark);
        tunnelDestroy(t);
        return NULL;
    }
    if (active_child_idle_timeout_ms < initial_child_idle_timeout_ms)
    {
        LOGF("MuxServer: active child idle timeout (%u) must be at least the initial timeout (%u)",
             active_child_idle_timeout_ms,
             initial_child_idle_timeout_ms);
        tunnelDestroy(t);
        return NULL;
    }

    if (ts->flow_control == kMuxReactive)
        t->payloadAdmissionD = &muxReactiveAdmission;
    getBoolFromJsonObjectOrDefault(&ts->log_main_line_stats, settings, "log-main-line-stats", false);
    if (ts->flow_control == kMuxCredit)
    {
        if (! muxCreditValidateConfig(ts->limits.max_children,
                                      ts->limits.child_buffer_limit,
                                      ts->limits.parent_buffer_limit,
                                      ts->limits.parent_write_limit,
                                      0))
        {
            tunnelDestroy(t);
            return NULL;
        }
        t->onPrepare = muxserverPrepareCredit;
    }
    ts->max_live_children                 = max_live_children;
    ts->memory_fallback_max_live_children = memory_fallback_children;
    ts->initial_child_idle_timeout_ms     = initial_child_idle_timeout_ms;
    ts->active_child_idle_timeout_ms      = active_child_idle_timeout_ms;
    ts->memory_high_watermark_percent     = memory_high_watermark;
    ts->memory_low_watermark_percent      = memory_low_watermark;
    ts->memory_reserve                    = memory_reserve;
    ts->workers_count                     = (uint32_t) wc;
    for (uint32_t wid = 0; wid < ts->workers_count; ++wid)
    {
        muxReactiveWorkerInit(&ts->worker_states[wid].reactive);
        bufferbudgetInit(&ts->worker_states[wid].detached_registry.queue_budget,
                         (buffer_budget_cost_t) {SIZE_MAX, SIZE_MAX});
        bufferbudgetInit(&ts->worker_states[wid].pending_close_budget, (buffer_budget_cost_t) {SIZE_MAX, SIZE_MAX});
    }

    atomicStoreRelaxed(&ts->live_children_count, 0);
    atomicStoreU64Relaxed(&ts->memory_admission_state, 0);
    atomicLogRateLimiterInitialize(&ts->resource_admission_log_limiter);
    atomicLogRateLimiterInitialize(&ts->protocol_abuse_log_limiter);
    atomicLogRateLimiterInitialize(&ts->memory_transition_log_limiter);
    atomicLogRateLimiterInitialize(&ts->idle_expiry_log_limiter);

    LOGI("MuxServer: flow-control=%s wire-version=%u selector-source=%s adaptive-window=%s node=%s "
         "max-children=%u child-buffer-limit=%u child-buffer-resume-threshold=%u parent-buffer-limit=%u "
         "parent-write-buffer-limit=%u keepalive=%s log-main-line-stats=%s memory-budget=%llu",
         muxFlowControlName(ts->flow_control),
         (unsigned) ts->flow_control,
         muxSelectorSourceName(ts->selector_source),
         boolToYesNo(ts->adaptive_window),
         muxNodeLabel(node),
         ts->limits.max_children,
         ts->limits.child_buffer_limit,
         ts->limits.child_buffer_resume_threshold,
         ts->limits.parent_buffer_limit,
         ts->limits.parent_write_limit,
         boolToYesNo(ts->keepalive),
         boolToYesNo(ts->log_main_line_stats),
         (unsigned long long) ts->memory_budget.limit);
    return t;
}
