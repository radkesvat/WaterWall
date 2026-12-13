#pragma once

#include "ReverseClient/reverseclient_handshake.h"
#include "wwapi.h"

// A layer-4 selector on a borrowed line. Route targets share the chain for
// per-line storage and downstream dispatch. Only the default path may bypass.
enum sniffrouter_route_e
{
    kSniffRouteUndecided = 0,
    kSniffRouteTarget    = 1,
    kSniffRouteDefault   = 2
};

enum sniffrouter_classify_result_e
{
    kSniffClassifyNeedMore = 0,
    kSniffClassifyDefault  = 1,
    kSniffClassifyTarget   = 2
};

enum sniffrouter_detection_e
{
    kSniffDetectionHttp1          = 1U << 0U,
    kSniffDetectionTlsClientHello = 1U << 1U,
    // Recognizes the ReverseClient/ReverseServer reverse-link handshake on the
    // decrypted stream. Unlike http1/tls detection this is a binary signature,
    // so a route using it matches purely on the handshake and does not consult
    // "domains".
    kSniffDetectionReverse = 1U << 2U
};

enum sniffrouter_domain_kind_e
{
    kSniffDomainExact,
    kSniffDomainSuffix,
    kSniffDomainAny
};

typedef struct sniffrouter_domain_s
{
    char                          *value; // lowercase, including the leading dot for a suffix
    uint32_t                       length;
    enum sniffrouter_domain_kind_e kind;
} sniffrouter_domain_t;

typedef struct sniffrouter_route_s
{
    node_t               *node;
    tunnel_t             *tunnel;
    sniffrouter_domain_t *domains;
    uint32_t              domains_count;
    uint8_t               detection;
} sniffrouter_route_t;

typedef struct sniffrouter_match_s
{
    enum sniffrouter_classify_result_e result;
    tunnel_t                          *target;
} sniffrouter_match_t;

typedef struct sniffrouter_tstate_s
{
    sniffrouter_route_t *routes;
    uint32_t             routes_count;
    uint32_t             sniff_timeout_ms;
    uint8_t             *reverse_handshake_bytes;
    uint32_t             reverse_handshake_length;
    uint8_t              enabled_detections;
} sniffrouter_tstate_t;

typedef struct sniffrouter_lstate_s
{
    buffer_queue_t datagrams; // UDP deliveries, including empty datagrams
    sbuf_t        *pending;   // stream input or a private view spanning multiple datagrams
    wtimer_t      *sniff_timer;
    // The timer is disarmed before publishing the branch, so its callback
    // context and the selected target never need storage at the same time.
    union {
        struct
        {
            tunnel_t *router;
            line_t   *line;
        } waiting;
        tunnel_t *selected_target;
    };
    enum sniffrouter_route_e route_kind;
    bool                     replaying;      // covers branch Init, pending Pause and all startup deliveries
    bool                     datagram_input; // latched before branch Init can rewrite the transport
    bool                     pending_pause;
} sniffrouter_lstate_t;

enum
{
    kTunnelStateSize              = sizeof(sniffrouter_tstate_t),
    kLineStateSize                = sizeof(sniffrouter_lstate_t),
    kSniffRouterMaxReplayBytes    = 2U * 1024U * 1024U,
    kSniffRouterMaxDatagramCharge = 4U * 1024U * 1024U,
    kSniffRouterMaxDatagrams      = 1024U
};

WW_EXPORT void         sniffrouterTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *sniffrouterTunnelCreate(node_t *node);
WW_EXPORT api_result_t sniffrouterTunnelApi(tunnel_t *instance, sbuf_t *message);

bool                sniffrouterLoadRouteMatch(sniffrouter_tstate_t *ts, const cJSON *route_json, uint32_t route_index);
sniffrouter_match_t sniffrouterClassify(const sniffrouter_tstate_t *ts, const uint8_t *p, uint32_t n);
bool sniffrouterRouteMatchesHost(const sniffrouter_route_t *route, const uint8_t *host, uint32_t host_len);
void sniffrouterLinestateInitialize(sniffrouter_lstate_t *ls);
void sniffrouterLinestateDestroy(line_t *l, sniffrouter_lstate_t *ls);
void sniffrouterRouteTableDestroy(sniffrouter_tstate_t *ts);

void sniffrouterTunnelOnChain(tunnel_t *t, tunnel_chain_t *chain);

// A NULL target selects next. Detaches pending input before calling the branch.
void sniffrouterCommitRoute(tunnel_t *t, line_t *l, sniffrouter_lstate_t *ls, tunnel_t *target);

void sniffrouterTunnelUpStreamInit(tunnel_t *t, line_t *l);
void sniffrouterTunnelUpStreamEst(tunnel_t *t, line_t *l);
void sniffrouterTunnelUpStreamFinish(tunnel_t *t, line_t *l);
void sniffrouterTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void sniffrouterTunnelUpStreamPause(tunnel_t *t, line_t *l);
void sniffrouterTunnelUpStreamResume(tunnel_t *t, line_t *l);

void sniffrouterTunnelDownStreamFinish(tunnel_t *t, line_t *l);
