#pragma once

#include "DomainResolver/interface.h"
#include "DomainResolver/transport.h"
#include "tunnel_startup.h"
#include "wwapi.h"

typedef enum domainresolver_phase_e
{
    kDomainResolverPhaseIdle = 0,
    kDomainResolverPhaseResolving,
    kDomainResolverPhaseOpen,
} domainresolver_phase_t;

typedef enum domainresolver_mode_e
{
    kDomainResolverModeNative = 0,
    kDomainResolverModeDirect,
    kDomainResolverModeChain
} domainresolver_mode_t;

enum
{
    kDomainResolverLogPendingBytes,
    kDomainResolverLogPendingCharge,
    kDomainResolverLogPendingAdmission,
    kDomainResolverLogPendingCount,
    kDomainResolverLimitLogIntervalMs = 5000
};

typedef struct domainresolver_pending_logs_s
{
    log_rate_limiter_t limits[kDomainResolverLogPendingCount];
} domainresolver_pending_logs_t;

typedef struct domainresolver_tstate_s
{
    tunnel_t                             *prepare_owner;
    tunnel_t                             *provider;
    tunnel_t                             *embedded_owner;
    tunnel_t                             *shared_entry;
    domainresolver_prepare_fn             prepare;
    domainresolver_user_lstate_destroy_fn user_lstate_destroy;
    uint32_t                              user_lstate_offset;
    uint32_t                              user_lstate_size;
    enum domain_strategy                  strategy;
    domainresolver_mode_t                 mode;
    asyncdns_options_t                    dns_options;
    char                                 *dns_servers;
    char                                 *dns_next;
    node_t                                dns_head_node;
    node_t                                dns_connector_node;
    cJSON                                *dns_connector_settings;
    tunnel_t                             *dns_head;
    tunnel_t                             *dns_connector;
    tunnel_t                             *dns_egress;
    domainresolver_transport_t          **dns_workers;
    bool                                 *dns_worker_closed;
    domainresolver_pending_logs_t        *pending_logs; /* Indexed only by the line's owner worker. */
    unsigned                              dns_workers_count;
    bool                                  resolve;
    bool                                  dns_attached;
    bool                                  verbose;
    bool                                  use_line_strategy;
    bool                                  allow_missing_destination;
} domainresolver_tstate_t;

#define i_type domainresolver_route_queue_t
#define i_key  domainresolver_datagram_route_t
#include "stc/deque.h"

typedef enum
{
    kDomainResolverSubmitLookup,
    kDomainResolverOpenResolved,
    kDomainResolverReplayWrites,
    kDomainResolverAwaitReceiver
} domainresolver_replay_action_t;

/* One wakeup for custom DNS submission, resolved Init, writes or feedback.
 * The owning slot cancels this record before closing or becoming transparent. */
typedef struct domainresolver_replay_s
{
    union {
        wloop_deferred_t       wake;
        tunnel_feedback_wait_t receiver;
    };
    tunnel_t                      *resolver;
    line_t                        *line;
    domainresolver_replay_action_t action;
} domainresolver_replay_t;

typedef struct domainresolver_lstate_s
{
    // Only resolver-created DNS normal lines carry a transport association.
    void *dns_transport;
    union {
        tunnel_startup_t startup; // Normal stream, selected before the next Init changes the offer.
        struct
        {
            // UDP must accept the initiating datagram before applying pressure.
            buffer_budget_t                        pending_budget;
            buffer_queue_t                         pending;
            domainresolver_route_queue_t           routes;
            const domainresolver_datagram_route_t *current_route;
        };
    };
    address_context_t                     *initial_datagram_destination;
    domainresolver_replay_t               *replay;
    bool                                   capture_datagram_routes;
    bool                                   init_dispatching;
    bool                                   draining;
    bool                                   stream;
    bool                   pending_source_hold; // Local hold through last-write feedback, independent of next_paused.
    bool                   next_paused;
    bool                   prev_paused;
    bool                   read_pause_sent; // Receiver pressure forwarded to next after Init.
    bool                   source_paused;   // Combined DNS/backlog and next-side pressure sent to prev.
    domainresolver_phase_t phase;
} domainresolver_lstate_t;

enum
{
    kDomainResolverMaxPendingBytes             = 2U * 1024U * 1024U,
    kTunnelStateSize                           = sizeof(domainresolver_tstate_t),
    kLineStateSize                             = sizeof(domainresolver_lstate_t)
};

WW_EXPORT tunnel_t    *domainresolverTunnelCreate(node_t *node);
WW_EXPORT api_result_t domainresolverTunnelApi(tunnel_t *instance, sbuf_t *message);

void domainresolverTunnelUpstreamInit(tunnel_t *t, line_t *l);
void domainresolverTunnelUpstreamFinish(tunnel_t *t, line_t *l);
void domainresolverTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void domainresolverTunnelUpstreamPause(tunnel_t *t, line_t *l);
void domainresolverTunnelUpstreamResume(tunnel_t *t, line_t *l);

void domainresolverTunnelDownstreamEst(tunnel_t *t, line_t *l);
void domainresolverTunnelDownstreamFinish(tunnel_t *t, line_t *l);
void domainresolverTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void domainresolverTunnelDownstreamPause(tunnel_t *t, line_t *l);
void domainresolverTunnelDownstreamResume(tunnel_t *t, line_t *l);

void  domainresolverLinestateInitialize(tunnel_t *t, domainresolver_lstate_t *ls);
void  domainresolverLinestateDestroy(tunnel_t *t, line_t *l);
void *domainresolverGetUserLineState(domainresolver_tstate_t *ts, domainresolver_lstate_t *ls);

bool domainresolverStartResolveIfNeeded(tunnel_t *t, line_t *l, domainresolver_lstate_t *ls, bool *started_out);
int  domainresolverResolveWithStrategy(tunnel_t *provider, line_t *line, const char *domain, const char *service,
                                       int socktype, enum domain_strategy strategy, LineDnsResolveFn cb,
                                       tunnel_t *callback_tunnel, void *userdata);
void domainresolverDestroyPendingRoutes(domainresolver_lstate_t *ls);
void domainresolverQueuePayload(tunnel_t *t, line_t *l, domainresolver_lstate_t *ls, sbuf_t *buf);
void domainresolverCloseLine(tunnel_t *t, line_t *l);

/* Both operations can close the line or make the resolver transparent.
 * DNS completions and loop wakes run independently of a flow frame. */
void domainresolverOpenPath(tunnel_t *t, line_t *l, bool independent);
void domainresolverDrainPending(tunnel_t *t, line_t *l, bool independent);

void domainresolverUpdateSourcePressure(tunnel_t *t, line_t *l);

bool      domainresolverConfigureTransport(tunnel_t *t, const cJSON *settings);
tunnel_t *domainresolverDnsHeadOwner(tunnel_t *head);
void      domainresolverTunnelOnChain(tunnel_t *t, tunnel_chain_t *chain);
void      domainresolverTunnelOnIndex(tunnel_t *t, uint16_t index, uint32_t *mem_offset);
void      domainresolverTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void domainresolverTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void domainresolverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
domainresolver_transport_t *domainresolverGetTransportForLine(tunnel_t *t, line_t *l);
