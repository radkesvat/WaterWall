#pragma once

#include "DomainResolver/interface.h"
#include "net/udp_ingress.h"
#include "wwapi.h"

enum udp_connector_dynamic_value_status
{
    kDvsFromSource = kDvsFirstOption,
    kDvsFromDest,
    kDvsRandom
};

typedef enum udpconnector_balance_mode_e
{
    kUdpConnectorBalanceModeConnection = 0,
    kUdpConnectorBalanceModePacket
} udpconnector_balance_mode_e;

typedef struct udpconnector_destination_s
{
    dynamic_value_t   dest_addr_selected;
    dynamic_value_t   dest_port_selected;
    address_context_t constant_dest_addr;
    uint16_t          random_dest_port_x;
    uint16_t          random_dest_port_y;
    uint32_t          weight;
} udpconnector_destination_t;

/* The resolver borrows only endpoints. Matching selectors supply weights
 * in configuration order, or NULL for a single authoritative pin. */
typedef struct udpconnector_domain_resolver_lstate_s
{
    address_context_t                *endpoints;
    const udpconnector_destination_t *selectors;
    uint32_t                          count;
} udpconnector_domain_resolver_lstate_t;

typedef struct udpconnector_target_s
{
    sockaddr_u addr;
    uint64_t   cumulative_weight;
    bool       used;
} udpconnector_target_t;

typedef struct udpconnector_lstate_s udpconnector_lstate_t;

typedef struct udpconnector_worker_s
{
    udpconnector_lstate_t *head;
    local_idle_table_t    *idle_table;
    uint64_t               next_line_idle_id;
    bool                   quiescing;
} udpconnector_worker_t;

typedef struct udpconnector_tstate_s
{
    udpconnector_worker_t *workers;

    dns_policy_t  dns_policy;
    node_t        domain_resolver_node;
    tunnel_t     *domain_resolver_tunnel;
    struct cJSON *domain_resolver_settings;

    int   fwmark;
    int   send_buffer_size;
    int   recv_buffer_size;
    char *interface_name;
    char *source_ip;

    udpconnector_balance_mode_e balance_mode;
    udpconnector_destination_t *destinations;
    uint32_t                    destinations_count;
    uint64_t                    destinations_weight_total;
} udpconnector_tstate_t;

struct udpconnector_lstate_s
{
    tunnel_t              *tunnel;
    line_t                *line;
    udpconnector_lstate_t *prev;
    udpconnector_lstate_t *next;
    local_idle_item_t     *idle_handle;
    wio_t                 *v4;
    wio_t                 *v6;
    udp_ingress_t         *ingress;
    udpconnector_target_t *targets;
    uint64_t               total_weight;
    uint32_t               target_count;
};

enum
{
    kTunnelStateSize   = sizeof(udpconnector_tstate_t),
    kLineStateSize     = sizeof(udpconnector_lstate_t),
    kUdpInitExpireTime = 30 * 1000,
    kUdpKeepExpireTime = 300 * 1000
};

#if defined(UDPCONNECTOR_TEST_HOOKS)
extern uint64_t (*g_udpconnector_test_draw)(uint64_t total);
extern bool g_udpconnector_test_interface_fallback;
#endif

static inline uint64_t udpconnectorDraw(uint64_t total)
{
    assert(total > 0);
#if defined(UDPCONNECTOR_TEST_HOOKS)
    if (g_udpconnector_test_draw != NULL)
        return g_udpconnector_test_draw(total);
#endif
    return fastRand64() % total;
}

static inline udpconnector_worker_t *udpconnectorLineWorker(tunnel_t *t, line_t *line)
{
    assert(lineIsOnCurrentWorker(line));
    udpconnector_tstate_t *ts = tunnelGetState(t);
    return &ts->workers[lineGetWID(line)];
}

static inline wio_t *udpconnectorSocket(const udpconnector_lstate_t *ls, int family)
{
    assert(family == AF_INET || family == AF_INET6);
    return family == AF_INET ? ls->v4 : ls->v6;
}

WW_EXPORT void         udpconnectorTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *udpconnectorTunnelCreate(node_t *node);
WW_EXPORT api_result_t udpconnectorTunnelApi(tunnel_t *instance, sbuf_t *message);

bool udpconnectorTunnelDescribe(tunnel_t *t, topology_t *graph);
void udpconnectorTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void udpconnectorTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);

bool udpconnectorPrepareTargets(tunnel_t *connector, line_t *line, udpconnector_domain_resolver_lstate_t *prepared);
void udpconnectorReleaseTargets(udpconnector_domain_resolver_lstate_t *prepared);
bool udpconnectorDomainResolverPrepare(tunnel_t *resolver, tunnel_t *connector, line_t *l, void *user_lstate);
void udpconnectorDomainResolverUserStateDestroy(tunnel_t *resolver, tunnel_t *connector, line_t *l, void *user_lstate);

void udpconnectorTunnelUpstreamInit(tunnel_t *t, line_t *l);
input_result_t udpconnectorTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);
void udpconnectorProgress(tunnel_t *t, line_t *line);
bool udpconnectorLinestateInitialize(udpconnector_lstate_t *ls, tunnel_t *t, line_t *line);
void udpconnectorLinestateDestroy(tunnel_t *t, line_t *l, line_cleanup_reason_t reason);
void udpconnectorRetire(udpconnector_lstate_t *ls);
void udpconnectorOnIdleConnectionExpire(local_idle_item_t *idle);

wio_t *udpconnectorOpenSocket(udpconnector_lstate_t *ls, int family);
void   udpconnectorOnSocketRecvFrom(wio_t *io, sbuf_t *buf);
void   udpconnectorOnSocketClose(wio_t *io);
