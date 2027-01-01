#pragma once

#include "../../../session_flow.h"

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

/* Server only. Prepare the service after admission without calling out.
 * The endpoint attaches it and samples carrier pressure before sending Init. */
typedef line_t *(*gns_create_application_fn)(tunnel_t *t, line_t *carrier);

tunnel_t *gnsEndpointCreate(node_t *node, session_side_t upstream, TunnelFlowRoutineInit init,
                            gns_create_application_fn create_application);

/* Check endpoint admission and select the borrowed line's transport before creating a companion. */
bool gnsEndpointPrepareInit(tunnel_t *t, line_t *line, uint8_t transport);
void gnsEndpointCopyCompanionContext(line_t *companion, const line_t *original, uint8_t protocol);

/* On refusal the caller closes its slots. Success publishes the association and
 * starts the handshake (deferred on the client). Touch neither line after success. */
bool gnsEndpointStartClient(tunnel_t *t, line_t *application, line_t *carrier);
bool gnsEndpointStartServer(tunnel_t *t, line_t *carrier);
