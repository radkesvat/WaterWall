#pragma once

#include "lwip/prot/icmp.h"
#include "lwip/prot/tcp.h"
#include "lwip/prot/udp.h"
#include "wwapi.h"

enum
{
    kTesterServerChunkCount                = 11,
    kTesterServerSplitPayloadDelayMs       = 1,
    kTesterServerSplitPayloadBurst         = 1,
    kTesterServerPacketIpv4ProtocolDefault = 253,
    kTesterServerPacketIpv4TtlDefault      = 64
};

typedef enum testerserver_direction_e
{
    kTesterServerDirectionRequest  = 0,
    kTesterServerDirectionResponse = 1
} testerserver_direction_e;

typedef enum testerserver_packet_ipv4_transport_e
{
    kTesterServerPacketIpv4TransportNone = 0,
    kTesterServerPacketIpv4TransportTcp,
    kTesterServerPacketIpv4TransportUdp,
    kTesterServerPacketIpv4TransportIcmp
} testerserver_packet_ipv4_transport_e;

typedef struct testerserver_tstate_s
{
    packet_affinity_t *upstream_affinity;
    packet_affinity_t *downstream_affinity;

    bool                                 packet_mode;
    bool                                 packet_stateless;
    bool                                 packet_init_on_start;
    bool                                 streaming_response;
    bool                                 packet_ipv4_mode;
    bool                                 packet_ipv4_worker_affine_flow;
    uint32_t                             packet_ipv4_source_addr;
    uint32_t                             packet_ipv4_dest_addr;
    uint32_t                             max_payload_size;
    uint32_t                             split_payload_delay_ms;
    uint32_t                             split_payload_burst;
    uint8_t                              chunk_count;
    uint8_t                              packet_ipv4_protocol;
    uint8_t                              packet_ipv4_ttl;
    atomic_uint                          packet_ipv4_identification;
    testerserver_packet_ipv4_transport_e packet_ipv4_transport;
} testerserver_tstate_t;

typedef struct testerserver_lstate_s
{
    tunnel_feedback_wait_t feedback;
    tunnel_t              *tunnel;
    line_t                *line;
    buffer_stream_t        read_stream;
    buffer_queue_t         response_queue;

    uint8_t  request_rx_index;
    uint8_t  response_tx_index;
    uint8_t  flow_id;
    uint32_t response_tx_offset;
    uint32_t split_payloads_sent;

    bool response_ready;
    bool response_paused;
    bool response_send_scheduled;
    bool response_sent;
    bool response_to_next;
    bool terminal_failure;
} testerserver_lstate_t;

enum
{
    kTunnelStateSize = sizeof(testerserver_tstate_t),
    kLineStateSize   = sizeof(testerserver_lstate_t)
};

WW_EXPORT void         testerserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *testerserverTunnelCreate(node_t *node);
WW_EXPORT api_result_t testerserverTunnelApi(tunnel_t *instance, sbuf_t *message);

void testerserverTunnelOnPrepair(tunnel_t *t);
void testerserverTunnelOnStart(tunnel_t *t);
void testerserverTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);

void testerserverTunnelUpstreamInit(tunnel_t *t, line_t *l);
void testerserverTunnelUpstreamFinish(tunnel_t *t, line_t *l);
void testerserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void testerserverTunnelUpstreamPayloadAfterAffinity(tunnel_t *t, line_t *l, sbuf_t *buf);
void testerserverTunnelUpstreamPause(tunnel_t *t, line_t *l);
void testerserverTunnelUpstreamResume(tunnel_t *t, line_t *l);

void testerserverTunnelDownstreamInit(tunnel_t *t, line_t *l);
void testerserverTunnelDownstreamEst(tunnel_t *t, line_t *l);
void testerserverTunnelDownstreamFinish(tunnel_t *t, line_t *l);
void testerserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void testerserverTunnelDownstreamPayloadAfterAffinity(tunnel_t *t, line_t *l, sbuf_t *buf);
void testerserverTunnelDownstreamPause(tunnel_t *t, line_t *l);
void testerserverTunnelDownstreamResume(tunnel_t *t, line_t *l);

void     testerserverLinestateInitialize(testerserver_lstate_t *ls, buffer_pool_t *pool);
void     testerserverLinestateDestroy(testerserver_lstate_t *ls);
void     testerserverCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason);
void     testerserverFail(tunnel_t *t, line_t *l, const char *reason);
uint8_t  testerserverGetChunkCount(tunnel_t *t);
uint32_t testerserverGetChunkSize(tunnel_t *t, uint8_t index);
uint64_t testerserverGetRemainingBytes(tunnel_t *t, uint8_t index);
sbuf_t  *testerserverCreatePayload(tunnel_t *t, line_t *l, uint8_t chunk_index, uint32_t chunk_offset,
                                   uint32_t payload_len, testerserver_direction_e direction);
bool     testerserverVerifyChunk(tunnel_t *t, line_t *l, sbuf_t *buf, uint8_t chunk_index,
                                 testerserver_direction_e direction, uint32_t *bad_offset, uint8_t *expected,
                                 uint8_t *actual);
void     testerserverHandlePacketRequestPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void     testerserverHandlePacketStatelessRequestPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void     testerserverResponseSendTask(tunnel_t *t, line_t *l);
void     testerserverScheduleResponseSend(tunnel_t *t, line_t *l, testerserver_lstate_t *ls);
