#pragma once

#include "lwip/prot/ip4.h"
#include "wwapi.h"

typedef struct packetcounter_source_range_s
{
    uint32_t base_host;
    uint64_t count;
    uint8_t  prefix_length;
    uint8_t  _padding[7];
} packetcounter_source_range_t;

typedef struct packetcounter_tstate_s
{
    packetcounter_source_range_t *source_ranges;
    uint32_t                      source_range_count;
    uint64_t                      source_count;
    uint32_t                      expected_packets_per_ip;
    uint16_t                      base_protocol_count;
    uint16_t                      protocol_count;
    uint8_t                       protocol_numbers[256];
    uint16_t                      protocol_slots[256];
    uint64_t                      total_expected_packets;
    uint64_t                      unexpected_packets;
    uint64_t                     *received_counts;
    char                         *output_file;
    uint32_t                      report_after_ms;
    wmutex_t                      state_mutex;
    bool                          include_ping_variants;
    bool                          report_started;
} packetcounter_tstate_t;

enum
{
    kPacketCounterHistogramWidth = 32
};

WW_EXPORT void      packetcounterTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t *packetcounterTunnelCreate(node_t *node);

void packetcounterTunnelOnPrepare(tunnel_t *t);
void packetcounterTunnelOnStart(tunnel_t *t);
void packetcounterTunnelOnStop(tunnel_t *t);

input_result_t packetcounterTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);
input_result_t packetcounterTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input);

void packetcounterPrepareRuntime(tunnel_t *t);
void packetcounterHandlePacket(tunnel_t *t, line_t *l, sbuf_t *buf);
void packetcounterFinalizeReport(tunnel_t *t, bool terminate_after_write);
void packetcounterReportTimerTask(void *worker, void *arg1, void *arg2, void *arg3);
