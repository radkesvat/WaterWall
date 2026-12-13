#pragma once

#include "wwapi.h"

enum
{
    kKcpEnvelopeSize        = 40,
    kKcpMinimumPacketSize   = 50, /* ikcp_setmtu() lower bound. */
    kKcpMaximumPacketSize   = 64000,
    kKcpSegmentHeaderSize   = 24,
    kKcpFrameHeaderSize     = 1,
    kKcpDefaultMaxDatagrams = 1024,
};

/* Validated once per node. Worker resources belong to the session. */
typedef struct kcp_options_s
{
    uint16_t send_mtu;
    bool     fec_enabled;
    uint8_t  fec_data_shards;
    uint8_t  fec_parity_shards;
    bool     default_ack_batch;
    bool     kcp_nodelay;
    bool     kcp_no_congestion_control;
    int      kcp_interval_ms;
    int      kcp_resend;
    int      kcp_ack_batch;
    int      kcp_send_window;
    int      kcp_recv_window;
    int      kcp_initial_cwnd;
    int      kcp_rx_minrto_ms;
    int      kcp_send_buffer_limit;
    int      ping_interval_ms;
    int      no_recv_timeout_ms;
    int      close_drain_timeout_ms;
} kcp_options_t;

bool kcpParseOptions(kcp_options_t *options, const node_t *node);
int  kcpProtocolMtu(const kcp_options_t *options);
