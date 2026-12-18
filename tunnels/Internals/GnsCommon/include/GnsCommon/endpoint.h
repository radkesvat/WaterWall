#pragma once

#include "wwapi.h"

/*
 * Tunnel half of the GNS nodes, shared by GnsClient and GnsServer.
 *
 * An association joins two normal lines through one GNS session:
 *   - the application line carries the reliable byte stream;
 *   - the carrier line carries GNS datagrams to and from a UDP adapter.
 * GnsClient borrows the application line from the previous node and creates the carrier line toward the next
 * node. GnsServer borrows the carrier line from the previous node and creates the application line toward the
 * next node when GNS admits the native connection. Each attached slot holds one reference to the session.
 */

typedef enum gns_endpoint_role_e
{
    kGnsClientEndpoint,
    kGnsServerEndpoint,
} gns_endpoint_role_t;

/* Payload and pressure follow each role's actual neighbor. Both Init calls go upstream. Only the client
 * maps carrier readiness to its application, and only the server maps service readiness to its carrier.
 * Session termination closes each remaining slot through the dispatcher. */
typedef struct gns_output_s
{
    TunnelFlowRoutineEst     application_est;
    TunnelFlowRoutinePayload application_payload;
    TunnelFlowRoutinePause   application_pause;
    TunnelFlowRoutineResume  application_resume;
    TunnelFlowRoutineEst     carrier_est;
    TunnelFlowRoutinePayload carrier_payload;
    TunnelFlowRoutinePause   carrier_pause;
    TunnelFlowRoutineResume  carrier_resume;
} gns_output_t;

/* Creates the tunnel with the shared state, the parsed settings and the lifecycle hooks. The node registers its
 * flow callbacks on the result. Returns NULL after logging when a setting is invalid. */
tunnel_t *gnsEndpointCreate(node_t *node, gns_endpoint_role_t role, const gns_output_t *output);

/* Node callbacks name the exact line role. These functions own admission, pressure composition, close order and
 * reentrant cleanup. */
void gnsEndpointClientInit(tunnel_t *t, line_t *application);
void gnsEndpointServerInit(tunnel_t *t, line_t *carrier);
void gnsEndpointApplicationPayload(tunnel_t *t, line_t *line, sbuf_t *buf);
void gnsEndpointCarrierPayload(tunnel_t *t, line_t *line, sbuf_t *buf);
void gnsEndpointApplicationEst(tunnel_t *t, line_t *line); /* server's owned application line */
void gnsEndpointCarrierEst(tunnel_t *t, line_t *line);
void gnsEndpointSetApplicationPaused(tunnel_t *t, line_t *line, bool paused);
void gnsEndpointSetCarrierPaused(tunnel_t *t, line_t *line, bool paused);
void gnsEndpointApplicationFinish(tunnel_t *t, line_t *line);
void gnsEndpointCarrierFinish(tunnel_t *t, line_t *line);
