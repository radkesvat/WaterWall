#pragma once

#include "wwapi.h"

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

typedef enum enet_endpoint_role_e
{
    kEnetClientEndpoint,
    kEnetServerEndpoint,
} enet_endpoint_role_t;

/* Payload and pressure follow each role's actual neighbor. Both Init calls go upstream. Only the client
 * maps carrier readiness to its application, and only the server maps service readiness to its carrier.
 * Session termination closes each remaining slot through the dispatcher. */
typedef struct enet_output_s
{
    /* Server only: create an owned application line and copy the carrier context. No outward callbacks here;
     * common code publishes the association before sending Init. Creation uses the runtime's fatal OOM policy. */
    line_t *(*create_application)(tunnel_t *t, line_t *carrier);
    TunnelFlowRoutineEst     application_est;
    TunnelFlowRoutinePayload application_payload;
    TunnelFlowRoutinePause   application_pause;
    TunnelFlowRoutineResume  application_resume;
    TunnelFlowRoutineEst     carrier_est;
    TunnelFlowRoutinePayload carrier_payload;
    TunnelFlowRoutinePause   carrier_pause;
    TunnelFlowRoutineResume  carrier_resume;
} enet_output_t;

/* Creates the tunnel with the shared state, the parsed settings and the lifecycle hooks. The node registers its
 * flow callbacks on the result. Returns NULL after logging when a setting is invalid. */
tunnel_t *enetEndpointCreate(node_t *node, enet_endpoint_role_t role, const enet_output_t *output);

/* Checks the borrowed line offer and admission on its worker. Call at the start of the node's Init,
 * before creating or attaching lines. Neither this nor a failed attachment makes outward callbacks. */
bool enetEndpointPrepareInit(tunnel_t *t, line_t *line);
/* After PrepareInit succeeds, attach the prepared client carrier, publish both lines, send its Init and start
 * the session if still alive. False leaves the carrier owned by the caller for cleanup; true transfers it to
 * the association through queued Init or its cancellation. Touch neither line after success. */
bool enetEndpointStartClient(tunnel_t *t, line_t *application, line_t *carrier);
/* After PrepareInit succeeds, associate the server's borrowed carrier with its new session. Success
 * makes no outward callbacks: finish preparing its context, then call StartServer and touch no state afterwards. */
bool enetEndpointAttachServer(tunnel_t *t, line_t *carrier);
void enetEndpointStartServer(tunnel_t *t, line_t *carrier);

/* Node callbacks name the exact line role. These functions own pressure composition, close order and reentrant
 * cleanup. */
void enetEndpointApplicationPayload(tunnel_t *t, line_t *line, sbuf_t *buf);
void enetEndpointCarrierPayload(tunnel_t *t, line_t *line, sbuf_t *buf);
void enetEndpointApplicationEst(tunnel_t *t, line_t *line); /* server's owned application line */
void enetEndpointCarrierEst(tunnel_t *t, line_t *line);
void enetEndpointSetApplicationPaused(tunnel_t *t, line_t *line, bool paused);
void enetEndpointSetCarrierPaused(tunnel_t *t, line_t *line, bool paused);
void enetEndpointApplicationFinish(tunnel_t *t, line_t *line);
void enetEndpointCarrierFinish(tunnel_t *t, line_t *line);
