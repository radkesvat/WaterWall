#pragma once

#include "interface.h"
#include "tunnel_progress.h"

enum
{
    kStreamFragmenterMaxCuts       = 64,
    kStreamFragmenterMaxHello   = 65536,
    kStreamFragmenterMaxWireHeader = 6 * 4,
    kStreamFragmenterMaxWire       = 6 * kStreamFragmenterMaxHello
};

typedef struct streamfragmenter_cut_s
{
    uint32_t offset;
    uint32_t delay_ms;
    uint8_t  chance;
} streamfragmenter_cut_t;

typedef struct streamfragmenter_tstate_s
{
    streamfragmenter_cut_t cuts[kStreamFragmenterMaxCuts];
    uint32_t               scope;
    uint8_t                cut_count;
    uint8_t                bypass_chance;
    bool                   timed : 1;
    bool                   wait_for_est : 1;
    bool                   tls_hello_fragment : 1;
    uint32_t               tls_hello_timeout_ms;
} streamfragmenter_tstate_t;

typedef enum streamfragmenter_protocol_e
{
    kStreamFragmenterAwaitingData,
    kStreamFragmenterCollecting,
    kStreamFragmenterOpaque
} streamfragmenter_protocol_t;

typedef enum streamfragmenter_timer_kind_e
{
    kStreamFragmenterTimerNone,
    kStreamFragmenterTimerAssembly,
    kStreamFragmenterTimerDelay
} streamfragmenter_timer_kind_t;

/* Inspect new bytes once. The original wire prefix remains in WW until
 * detection succeeds, fails, times out or receives Finish. */
typedef struct streamfragmenter_tls_parser_s
{
    uint8_t  record_header[5];
    uint8_t  handshake_header[4];
    uint8_t  record_header_used;
    uint8_t  handshake_header_used;
    uint16_t record_remaining;
    uint32_t handshake_total;
    uint32_t handshake_seen;
} streamfragmenter_tls_parser_t;

typedef enum streamfragmenter_tls_result_e
{
    kStreamFragmenterTlsIncomplete,
    kStreamFragmenterTlsHeaderReady,
    kStreamFragmenterTlsComplete,
    kStreamFragmenterTlsPassUnchanged
} streamfragmenter_tls_result_t;

/* A cut can fall on a record boundary (right = 0), or inside a record.
 * Store only the offsets and lengths needed to serialize each slice. */
typedef struct streamfragmenter_boundary_s
{
    uint32_t offset;
    uint16_t left;
    uint16_t right;
    uint8_t  version;
} streamfragmenter_boundary_t;

typedef struct streamfragmenter_lstate_s
{
    tunnel_t                     *tunnel;
    line_t                       *line; /* Borrowed normal line. */
    wtimer_t                     *timer;
    wloop_deferred_t              wake;
    tunnel_drain_t                timer_op, wake_op;
    uint64_t                      deadline_us, assembly_deadline_us, due_us;
    streamfragmenter_tls_parser_t tls_parser;
    streamfragmenter_boundary_t   boundaries[kStreamFragmenterMaxCuts];
    uint64_t                      cuts;
    uint32_t                      remaining;
    uint32_t                      consumed, length;
    uint8_t                       next_cut;
    streamfragmenter_protocol_t   protocol;
    streamfragmenter_timer_kind_t timer_kind;
    bool                          exhausted : 1;
    bool                          waiting_for_est : 1;
    bool                          delay_started : 1;
    bool                          rewriting : 1;
} streamfragmenter_lstate_t;

bool streamfragmenterLoadSettings(streamfragmenter_tstate_t *ts, const cJSON *settings);
void streamfragmenterLinestateInitialize(streamfragmenter_lstate_t *ls, tunnel_t *t, line_t *l);
void streamfragmenterCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason);
void streamfragmenterTryTransparent(tunnel_t *t, line_t *l);
void streamfragmenterDrain(tunnel_t *t, line_t *l);
input_result_t streamfragmenterWrite(tunnel_t *t, line_t *l, input_t *input);
void streamfragmenterCandidateFallback(tunnel_t *t, line_t *l);
bool streamfragmenterArmAssemblyTimer(tunnel_t *t, line_t *l);
void streamfragmenterCancelAssemblyTimer(streamfragmenter_lstate_t *ls);

uint32_t                      streamfragmenterTlsNeed(const streamfragmenter_tls_parser_t *parser);
streamfragmenter_tls_result_t streamfragmenterTlsFeed(streamfragmenter_tls_parser_t *parser, const uint8_t *bytes,
                                                      uint32_t length);
void                          streamfragmenterTlsPlan(const uint8_t *wire, size_t length, uint64_t selected_cuts,
                                                      const streamfragmenter_tstate_t *settings, streamfragmenter_boundary_t *boundaries);
void                          streamfragmenterTlsSlice(sbuf_t *output, const uint8_t *wire, uint32_t length,
                                                       const streamfragmenter_boundary_t *previous, const streamfragmenter_boundary_t *next);

void streamfragmenterTunnelUpstreamInit(tunnel_t *t, line_t *l);
input_result_t streamfragmenterTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);
void streamfragmenterTunnelUpstreamFinish(tunnel_t *t, line_t *l);
void streamfragmenterTunnelDownstreamEst(tunnel_t *t, line_t *l);
