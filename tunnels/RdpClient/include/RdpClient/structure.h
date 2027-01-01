#pragma once

#include "wwapi.h"

#include "RdpCommon/rdp_config.h"
#include "RdpCommon/rdp_frame.h"
#include "RdpCommon/rdp_prelude.h"
#include "RdpCommon/rdp_private.h"
#include "RdpTlsEngine/rdp_tls_engine.h"
#include "RdpClient/hello_profile.h"

/*
 * RdpClient, standalone mode. Same-line design: Init is forwarded to `next`
 * immediately (the transport), the X.224 CR is sent, then genuine TLS, then the
 * ClientAuth envelope. Application payload from the previous node is held in a
 * bounded queue until a verified ServerAccept arrives; nothing application
 * related is ever sent earlier.
 */

enum
{
    kRdpClientReadChunk   = 16384,
    kRdpClientAcceptCap   = kRdpEnvelopeMax + 16384
};

typedef struct rdpclient_lstate_s rdpclient_lstate_t;

typedef struct rdpclient_worker_s
{
    rdpclient_lstate_t *carriers; /* owned carrier lines of this worker */
    bool                quiescing;
} rdpclient_worker_t;

typedef struct rdpclient_tstate_s
{
    SSL_CTX                  **ssl_contexts;
    const rdp_wire_profile_t  *profile;
    rdp_limits_t               limits;
rdp_shaping_t              shaping;
    uint32_t                   key_id;
    uint8_t                    psk[kRdpPskSize];
    bool                       pin_mode;
    uint8_t                    pin[kRdpDigestSize];
    char                      *hostname; /* hostname mode, also default SNI */
    char                      *sni;
    char                      *ca_file;
    bool                       verbose;
    rdpclient_worker_t        *workers;
    unsigned                   worker_count;
} rdpclient_tstate_t;

typedef enum rdpclient_phase_e
{
    kRdpClientWaitConfirm = 0,
    kRdpClientTlsHandshake,
    kRdpClientWaitAccept,
    kRdpClientEstablished
} rdpclient_phase_t;

struct rdpclient_lstate_s
{
    tunnel_t *tunnel;
    line_t   *line;

    rdpclient_phase_t phase;

    rdp_prelude_reader_t reader;
    uint8_t              cr[kRdpConnectionConfirmSize];
    uint8_t             *cc; /* exact Connection Confirm, retained for P */
    size_t               cc_length;
    uint32_t             offered;

    rdp_tls_t    tls;
    uint8_t      exporter[kRdpExporterSize];
    rdp_digest_t prelude_hash;
    rdp_digest_t sent_hash; /* SHA256 of the exact ClientAuth envelope sent */
    uint32_t     offered_frame_body;

    uint8_t *accept; /* bytes of ServerAccept being recognized */
    size_t   accept_length;

    rdp_frame_parser_t frames;
    size_t             pad_added; /* cover bytes emitted so far (shaping budget) */
uint32_t           frame_limit;

    buffer_queue_t  pending; /* application payload held until Established */
    buffer_budget_t pending_budget;
    size_t          pending_entries;
    bool            prev_paused_by_us;
    bool            next_paused;

    wtimer_t *stage_timer;
    wtimer_t *overall_timer;

    bool dirty;             /* input arrived while pumping: re-run before returning */
    /* Application line (borrowed): the owned carrier toward `next`, NULL once detached. */
    line_t *carrier;
    /* Carrier line state (is_carrier): back reference to the borrowed application line. */
    bool                is_carrier;
    line_t             *front;
    rdpclient_lstate_t *inv_prev;
    rdpclient_lstate_t *inv_next;

    bool pumping;
    bool released;
};

enum
{
    kTunnelStateSize = sizeof(rdpclient_tstate_t),
    kLineStateSize   = sizeof(rdpclient_lstate_t)
};

WW_EXPORT void         rdpclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *rdpclientTunnelCreate(node_t *node);
WW_EXPORT api_result_t rdpclientTunnelApi(tunnel_t *instance, sbuf_t *message);

void rdpclientTunnelUpStreamInit(tunnel_t *t, line_t *l);
void rdpclientTunnelUpStreamFinish(tunnel_t *t, line_t *l);
void rdpclientTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void rdpclientTunnelUpStreamPause(tunnel_t *t, line_t *l);
void rdpclientTunnelUpStreamResume(tunnel_t *t, line_t *l);

void rdpclientTunnelDownStreamEst(tunnel_t *t, line_t *l);
void rdpclientTunnelDownStreamFinish(tunnel_t *t, line_t *l);
void rdpclientTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void rdpclientTunnelDownStreamPause(tunnel_t *t, line_t *l);
void rdpclientTunnelDownStreamResume(tunnel_t *t, line_t *l);

void rdpclientTunnelstateDestroy(rdpclient_tstate_t *ts);

bool rdpclientStillMine(tunnel_t *t, line_t *l);
bool rdpclientBudgetCheck(tunnel_t *t, line_t *l, size_t extra);
void rdpclientCarrierFinish(tunnel_t *t, line_t *carrier);
void rdpclientCarrierEst(tunnel_t *t, line_t *carrier);
void rdpclientCarrierPause(tunnel_t *t, line_t *carrier, bool paused);
void rdpclientAppPause(tunnel_t *t, line_t *l, bool paused);
void rdpclientWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void rdpclientWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
bool rdpclientLinestateStart(tunnel_t *t, line_t *l);
void rdpclientLinestateDestroy(rdpclient_lstate_t *ls);
void rdpclientCloseFatal(tunnel_t *t, line_t *l);
void rdpclientIngestDown(tunnel_t *t, line_t *l, sbuf_t *buf);
void rdpclientSubmitApp(tunnel_t *t, line_t *l, sbuf_t *buf);
void rdpclientSendConnectionRequest(tunnel_t *t, line_t *l);
