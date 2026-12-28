#pragma once

#include "module.h"
#include "wwapi.h"

typedef enum junkdatagramsender_direction_e
{
    kJunkDatagramSenderDirectionUpstream = 0,
    kJunkDatagramSenderDirectionDownstream
} junkdatagramsender_direction_t;

typedef struct junkdatagramsender_tstate_s
{
    uint64_t selected_protocol_mask;
    uint32_t packet_count_min;
    uint32_t packet_count_max;
    uint32_t keep_sending_max_ms;
    uint32_t resend_again_times;
} junkdatagramsender_tstate_t;

typedef struct junkdatagramsender_lstate_s
{
    uint32_t remaining_resend_again_times;
    bool     publication_open;
} junkdatagramsender_lstate_t;

enum
{
    kJunkDatagramSenderDefaultPacketCount      = 1,
    kJunkDatagramSenderDefaultResendAgainTimes = 1,
    kJunkDatagramSenderMaxPacketsPerLine       = 256,
    kJunkDatagramSenderMaxResendAgainTimes     = 256,
    kJunkDatagramSenderDefaultMinPacketSize    = 12,
    kJunkDatagramSenderDefaultMaxPacketSize    = 1200,
    kTunnelStateSize                           = sizeof(junkdatagramsender_tstate_t),
    kLineStateSize                             = sizeof(junkdatagramsender_lstate_t)
};

WW_EXPORT tunnel_t    *junkdatagramsenderTunnelCreate(node_t *node);
WW_EXPORT api_result_t junkdatagramsenderTunnelApi(tunnel_t *instance, sbuf_t *message);

void junkdatagramsenderTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);

void junkdatagramsenderTunnelUpstreamInit(tunnel_t *t, line_t *l);
void junkdatagramsenderTunnelUpstreamFinish(tunnel_t *t, line_t *l);
input_result_t junkdatagramsenderTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);

void junkdatagramsenderTunnelDownstreamInit(tunnel_t *t, line_t *l);
void junkdatagramsenderTunnelDownstreamFinish(tunnel_t *t, line_t *l);
input_result_t junkdatagramsenderTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input);

bool junkdatagramsenderLoadSettings(junkdatagramsender_tstate_t *ts, const cJSON *settings);

bool junkdatagramsenderSelectTransport(tunnel_t *t, line_t *l);
void junkdatagramsenderLinestateInitialize(junkdatagramsender_lstate_t *ls, const junkdatagramsender_tstate_t *ts);
void junkdatagramsenderLinestateDestroy(junkdatagramsender_lstate_t *ls);
bool junkdatagramsenderSendJunk(tunnel_t *t, line_t *l, junkdatagramsender_direction_t direction);
bool junkdatagramsenderIsWorkerPacketLine(tunnel_t *t, line_t *l);
void junkdatagramsenderPacketLineFinish(tunnel_t *t, line_t *l);

static inline bool junkdatagramsenderGenerationEnabled(const junkdatagramsender_tstate_t *ts)
{
    return ts->resend_again_times != 0 && ts->packet_count_max != 0 && ts->selected_protocol_mask != 0;
}
