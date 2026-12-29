#pragma once

#include "PingCommon/ping6_wire.h"

typedef enum ping6_role_e
{
    kPing6Client,
    kPing6Server,
} ping6_role_t;

typedef struct ping6_node_state_s
{
    ping6_wire_config_t            wire;
    ping_wire_tracker_t           *tracker;
    ping_wire_reply_id_generator_t reply_ids;
    atomic_uint                    next_sequence;
    atomic_log_rate_limiter_t      drop_log_limiter;
    uint8_t                        digest_key[WCRYPTO_BLAKE2S_MAX_KEY_SIZE];
    ping6_role_t                   role;
    bool                           identifier_is_random;
    bool                           send_replies;
    bool                           started;
} ping6_node_state_t;

bool      ping6ReadSettings(const node_t *node, ping6_node_state_t *state);
tunnel_t *ping6NodeCreate(node_t *node, ping6_role_t role);
