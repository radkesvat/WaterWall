#pragma once

#include "../session_flow.h"
#include "quic_engine.h"

typedef struct quic_context quic_context_t;

typedef struct quic_worker
{
    quic_context_t *sessions;
    size_t          contexts; // Includes detached drivers and deferred slot cleanups.
    bool            quiescing;
} quic_worker_t;

typedef struct quic_tstate
{
    ww_quic_config_t *config;
    quic_worker_t    *workers;
    uint32_t          max_bytes;
    uint32_t          max_buffers;
    uint32_t          close_drain_timeout_ms;
    session_side_t    upstream;
    bool              verbose;
    atomic_bool       stopping;
} quic_tstate_t;

typedef struct quic_lstate
{
    quic_context_t *context;
} quic_lstate_t;

typedef struct quic_node_settings
{
    ww_quic_settings_t engine;
    bool               verbose;
} quic_node_settings_t;

bool quicReadCommonSettings(const node_t *node, quic_node_settings_t *settings);
bool quicReadString(const cJSON *json, const char *name, const char **value, bool required);
bool quicReadBoolean(const cJSON *json, const char *name, bool *value);
bool quicConfigureTunnel(tunnel_t *t, quic_node_settings_t *settings, session_side_t upstream);

void quicCloseAdmission(tunnel_t *t);
void quicQuiesceWorker(tunnel_t *t, wid_t wid);
void quicStopWorker(tunnel_t *t, wid_t wid);
void quicDestroyState(tunnel_t *t);
