#pragma once

#include "quic_engine.h"
#include "wwapi.h"

typedef struct quic_context quic_context_t;

/* Mappings submit on the exact application or carrier line and transfer
 * payload ownership. A queued reversal can outlive the submitting pump. */
typedef struct quic_output
{
    TunnelFlowRoutinePayload wire_payload;
    TunnelFlowRoutinePayload application_payload;
    TunnelFlowRoutinePause   application_pause;
    TunnelFlowRoutineResume  application_resume;
} quic_output_t;

typedef struct quic_worker
{
    quic_context_t *sessions;
    size_t          contexts; // Includes detached drivers and deferred slot cleanups.
    bool            quiescing;
} quic_worker_t;

typedef struct quic_tstate
{
    ww_quic_config_t    *config;
    quic_worker_t       *workers;
    const quic_output_t *output;
    uint32_t             max_bytes;
    uint32_t             max_buffers;
    uint32_t             close_drain_timeout_ms;
    bool                 client;
    bool                 verbose;
    atomic_bool          stopping;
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
bool quicConfigureTunnel(tunnel_t *t, const quic_node_settings_t *settings, const quic_output_t *output);

/* A client opens the next-side carrier at once. A server waits for
 * authenticated stream opening before creating its next-side service. */
void quicStartLine(tunnel_t *t, line_t *line);
void quicSlotDestroy(tunnel_t *t, line_t *line, line_cleanup_reason_t reason);
void quicSubmitApplication(tunnel_t *t, line_t *l, sbuf_t *buffer);
void quicSubmitCarrier(tunnel_t *t, line_t *l, sbuf_t *buffer);
/* Application Finish leaves accepted writes on the carrier. Carrier Finish
 * can retain the receive side to hand off a complete stream to the application.
 * Neither helper reflects Finish toward its caller. */
void quicFinishApplication(tunnel_t *t, line_t *l);
void quicFinishCarrier(tunnel_t *t, line_t *l);
void quicRelayEst(tunnel_t *t, line_t *l);
void quicSetApplicationPaused(tunnel_t *t, line_t *l, bool paused);
void quicSetCarrierPaused(tunnel_t *t, line_t *l, bool paused);

void quicCloseAdmission(tunnel_t *t);
void quicQuiesceWorker(tunnel_t *t, wid_t wid);
void quicStopWorker(tunnel_t *t, wid_t wid);
void quicDestroyState(tunnel_t *t);
