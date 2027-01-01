#pragma once

#include "../../../session_flow.h"

/*
 * Tunnel half of the ENet nodes, shared by EnetClient and EnetServer.
 *
 * An association joins two normal lines through one ENet session:
 *   - the application line carries the reliable byte stream;
 *   - the carrier line carries ENet datagrams to and from a UDP adapter.
 * EnetClient borrows the application line from the previous node and creates the carrier line toward the next
 * node. EnetServer borrows the carrier line from the previous node and creates the application line toward the
 * next node when ENet admits the native connection. Each attached slot holds one reference to the session.
 */

/* Only the server creates a service. Prepare its context without calling out.
 * The endpoint publishes the association before submitting Init. */
typedef line_t *(*enet_create_application_fn)(tunnel_t *t, line_t *carrier);

tunnel_t *enetEndpointCreate(node_t *node, session_side_t upstream, TunnelFlowRoutineInit init,
                             enet_create_application_fn create_application);

/* Check endpoint admission and select the borrowed line's transport before creating a companion. */
bool enetEndpointPrepareInit(tunnel_t *t, line_t *line, uint8_t transport);

/* On refusal the caller closes its slots, including the client's empty carrier.
 * Success publishes the association before starting ENet. The client submits
 * carrier Init before its first datagrams. Touch neither line after success. */
bool enetEndpointStartClient(tunnel_t *t, line_t *application, line_t *carrier);
bool enetEndpointStartServer(tunnel_t *t, line_t *carrier);
