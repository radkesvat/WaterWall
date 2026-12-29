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

/* Payload follows each role's actual neighbor. Both Init calls go upstream. */
typedef struct gns_output_s
{
    TunnelPayloadSender application_payload;
    TunnelPayloadSender carrier_payload;
} gns_output_t;

/* Creates the tunnel with the shared state, the parsed settings, downstream Est and the lifecycle hooks.
 * The node registers the remaining flow callbacks. Invalid settings are logged and return NULL. */
tunnel_t *gnsEndpointCreate(node_t *node, gns_endpoint_role_t role, const gns_output_t *output);

/* Node callbacks name the exact line role. These functions own admission, pressure composition, close order and
 * reentrant cleanup. */
void gnsEndpointClientInit(tunnel_t *t, line_t *application);
void gnsEndpointServerInit(tunnel_t *t, line_t *carrier);
void gnsEndpointApplicationPayload(tunnel_t *t, line_t *line, sbuf_t *buf);
void gnsEndpointCarrierPayload(tunnel_t *t, line_t *line, sbuf_t *buf);
void gnsEndpointApplicationFinish(tunnel_t *t, line_t *line);
void gnsEndpointCarrierFinish(tunnel_t *t, line_t *line);
