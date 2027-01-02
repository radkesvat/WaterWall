#pragma once

#include "wwapi.h"

typedef struct packetduplicator_branch_s
{
    node_t   *node;
    tunnel_t *entry;
    uint8_t   ttl;
    bool      has_ttl;
    bool      invalid_checksum;
} packetduplicator_branch_t;

typedef struct packetduplicator_tstate_s
{
    size_t                    count;
    packetduplicator_branch_t branches[];
} packetduplicator_tstate_t;

tunnel_t *packetduplicatorTunnelCreate(node_t *node);
bool      packetduplicatorTunnelDescribe(tunnel_t *t, topology_t *graph);

void           packetduplicatorTunnelUpstreamInit(tunnel_t *t, line_t *line);
void           packetduplicatorTunnelUpstreamEst(tunnel_t *t, line_t *line);
void           packetduplicatorTunnelUpstreamFinish(tunnel_t *t, line_t *line);
void           packetduplicatorTunnelUpstreamPause(tunnel_t *t, line_t *line);
void           packetduplicatorTunnelUpstreamResume(tunnel_t *t, line_t *line);
input_result_t packetduplicatorTunnelUpstreamPayload(tunnel_t *t, line_t *line, input_t *input);
input_result_t packetduplicatorTunnelDownstreamPayload(tunnel_t *t, line_t *line, input_t *input);
