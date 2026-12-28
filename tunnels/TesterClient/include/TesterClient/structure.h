#pragma once

#include "lwip/prot/icmp.h"
#include "lwip/prot/tcp.h"
#include "lwip/prot/udp.h"
#include "wwapi.h"

enum
{
    kTesterClientChunkCount                = 11,
    kTesterClientMaxWorkers                = 254,
    kTesterClientStartDelayMs              = 100,
    kTesterClientWatchdogMs                = 30000,
    kTesterClientSplitPayloadDelayMs       = 1,
    kTesterClientSplitPayloadBurst         = 1,
    kTesterClientPacketIpv4ProtocolDefault = 253,
    kTesterClientPacketIpv4TtlDefault      = 64
};

typedef enum testerclient_direction_e
{
    kTesterClientDirectionRequest  = 0,
    kTesterClientDirectionResponse = 1
} testerclient_direction_e;

typedef enum testerclient_packet_ipv4_transport_e
{
    kTesterClientPacketIpv4TransportNone = 0,
    kTesterClientPacketIpv4TransportTcp,
    kTesterClientPacketIpv4TransportUdp,
    kTesterClientPacketIpv4TransportIcmp
} testerclient_packet_ipv4_transport_e;

typedef struct testerclient_worker_state_s
{
    line_t *line;
    bool    completed;
    bool    close_scheduled;
    bool    closed;
} testerclient_worker_state_t;

typedef struct testerclient_tstate_s
{
    packet_affinity_t *downstream_affinity;

    atomic_uint                          completed_workers;
    atomic_uint                          closed_workers;
    bool                                 allow_early_response;
    bool                                 packet_mode;
    bool                                 packet_stateless;
    bool                                 packet_start_immediately;
    bool                                 packet_ipv4_mode;
    bool                                 packet_ipv4_worker_affine_flow;
    uint32_t                             packet_ipv4_source_addr;
    uint32_t                             packet_ipv4_dest_addr;
    uint32_t                             max_payload_size;
    uint32_t                             split_payload_delay_ms;
    uint32_t                             split_payload_burst;
    uint32_t                             packet_start_delay_ms;
    uint8_t                              chunk_count;
    uint8_t                              packet_ipv4_protocol;
    uint8_t                              packet_ipv4_ttl;
    atomic_uint                          packet_ipv4_identification;
    testerclient_packet_ipv4_transport_e packet_ipv4_transport;
    address_context_t                    initial_dest_context;
    testerclient_worker_state_t          workers[kTesterClientMaxWorkers];
    bool                                 initial_dest_context_enabled;
} testerclient_tstate_t;

typedef struct testerclient_lstate_s
{
    uint8_t  request_tx_index;
    uint8_t  response_rx_index;
    uint32_t response_rx_offset;
    uint8_t  flow_id;
    uint32_t request_tx_offset;
    uint32_t split_payloads_sent;
    uint32_t packet_stateless_response_mask;

    bool terminal_failure;
    bool request_ready;
    bool packet_paused;
    bool request_send_scheduled;
    bool request_complete;
    bool response_complete;
    bool close_after_request;
    bool close_verified;
} testerclient_lstate_t;

enum
{
    kTunnelStateSize = sizeof(testerclient_tstate_t),
    kLineStateSize   = sizeof(testerclient_lstate_t)
};

WW_EXPORT void         testerclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *testerclientTunnelCreate(node_t *node);
WW_EXPORT api_result_t testerclientTunnelApi(tunnel_t *instance, sbuf_t *message);

void testerclientTunnelOnPrepair(tunnel_t *t);
void testerclientStartLine(tunnel_t *t, line_t *l);
void testerclientTunnelOnStart(tunnel_t *t);
void testerclientTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);

void testerclientTunnelUpstreamInit(tunnel_t *t, line_t *l);
void testerclientTunnelUpstreamFinish(tunnel_t *t, line_t *l);
input_result_t testerclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);
void testerclientTunnelUpstreamPause(tunnel_t *t, line_t *l);
void testerclientTunnelUpstreamResume(tunnel_t *t, line_t *l);

void testerclientTunnelDownstreamInit(tunnel_t *t, line_t *l);
void testerclientTunnelDownstreamEst(tunnel_t *t, line_t *l);
void testerclientTunnelDownstreamFinish(tunnel_t *t, line_t *l);
input_result_t testerclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input);
void testerclientTunnelDownstreamPayloadAfterAffinity(tunnel_t *t, line_t *l, sbuf_t *buf);
void testerclientTunnelDownstreamPause(tunnel_t *t, line_t *l);
void testerclientTunnelDownstreamResume(tunnel_t *t, line_t *l);

void     testerclientLinestateInitialize(testerclient_lstate_t *ls);
void     testerclientLinestateDestroy(testerclient_lstate_t *ls);
void     testerclientCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason);
void     testerclientFail(tunnel_t *t, line_t *l, const char *reason);
uint8_t  testerclientGetChunkCount(tunnel_t *t);
uint32_t testerclientGetChunkSize(tunnel_t *t, uint8_t index);
uint64_t testerclientGetRemainingBytes(tunnel_t *t, uint8_t index);
sbuf_t  *testerclientCreatePayload(tunnel_t *t, line_t *l, uint8_t chunk_index, uint32_t chunk_offset,
                                   uint32_t payload_len, testerclient_direction_e direction);
bool     testerclientVerifyStreamInput(tunnel_t *t, line_t *l, const sbuf_t *buf);
bool     testerclientVerifyChunk(tunnel_t *t, line_t *l, sbuf_t *buf, uint8_t chunk_index,
                                 testerclient_direction_e direction, uint32_t *bad_offset, uint8_t *expected,
                                 uint8_t *actual);
void     testerclientRequestSendTask(tunnel_t *t, line_t *l);
void     testerclientOnProduce(tunnel_t *t, line_t *l);
void     testerclientBurstSettled(tunnel_t *t, line_t *l);
void     testerclientWatchdogTask(tunnel_t *t, line_t *l);
void     testerclientCloseCompletedStreamTask(tunnel_t *t, line_t *l);
/* Returns false after a scheduling refusal has settled the request. */
bool     testerclientScheduleRequestSend(tunnel_t *t, line_t *l, testerclient_lstate_t *ls);
void     testerclientMarkWorkerComplete(tunnel_t *t, line_t *l);
