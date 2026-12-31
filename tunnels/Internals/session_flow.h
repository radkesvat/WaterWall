#pragma once

#include "wwapi.h"

/* The side facing next is fixed at construction, even when a line detaches. */
typedef enum session_side_e
{
    kSessionApplication,
    kSessionCarrier,
} session_side_t;

/* Application input travels toward the carrier. Carrier input travels toward
 * the application. This mapping also applies when both use the same line. */
static inline void sessionBindFlow(tunnel_t *t, session_side_t upstream, TunnelFlowRoutinePayload application_payload,
                                   TunnelFlowRoutineFinish application_finish, TunnelFlowRoutinePayload carrier_payload,
                                   TunnelFlowRoutineFinish carrier_finish)
{
    const bool carrier_upstream = upstream == kSessionCarrier;
    t->fnPayloadU               = carrier_upstream ? application_payload : carrier_payload;
    t->fnFinishU                = carrier_upstream ? application_finish : carrier_finish;
    t->fnPayloadD               = carrier_upstream ? carrier_payload : application_payload;
    t->fnFinishD                = carrier_upstream ? carrier_finish : application_finish;
}

static inline void sessionSendPayload(tunnel_t *t, line_t *line, bool upstream, sbuf_t *payload)
{
    if (upstream)
        tunnelNextUpstreamPayload(t, line, payload);
    else
        tunnelPrevDownstreamPayload(t, line, payload);
}
