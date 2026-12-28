#pragma once

#include "wwapi.h"

#include "rtmp_session.h"

typedef enum
{
    kRtmpClientRole,
    kRtmpServerRole,
} rtmp_role_t;

typedef struct
{
    char     app[RTMP_SESSION_APP_MAX + 1];
    char     stream[RTMP_SESSION_STREAM_MAX + 1];
    char     tc_url[RTMP_SESSION_URL_MAX + 1];
    uint32_t block_size;
    uint32_t peer_bandwidth_window;
    uint32_t setup_timeout_ms;
    uint32_t send_timeout_ms;
} rtmp_settings_t;

bool rtmpValidateSettingsObject(const node_t *node);
bool rtmpReadCommonSettings(node_t *node, rtmp_settings_t *settings);
bool rtmpReadString(const cJSON *settings, const char *key, const char *fallback, char *target, size_t capacity,
                    const char *role);

tunnel_t *rtmpTunnelCreate(node_t *node, const rtmp_settings_t *settings, rtmp_role_t role);

/* Both nodes borrow the line. A failed Init has already closed its admitted sides. */
bool rtmpInitLine(tunnel_t *t, line_t *l);
void rtmpStartCarrier(tunnel_t *t, line_t *l);
void rtmpNextEstablished(tunnel_t *t, line_t *l);

/* Submission transfers the buffer. */
void rtmpSubmitApplication(tunnel_t *t, line_t *l, sbuf_t *buf);
void rtmpSubmitCarrier(tunnel_t *t, line_t *l, sbuf_t *buf);
void rtmpApplicationFinish(tunnel_t *t, line_t *l);
void rtmpCarrierFinish(tunnel_t *t, line_t *l);
