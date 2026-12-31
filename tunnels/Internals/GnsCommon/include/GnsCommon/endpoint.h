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

tunnel_t *gnsEndpointCreate(node_t *node, gns_endpoint_role_t role);
