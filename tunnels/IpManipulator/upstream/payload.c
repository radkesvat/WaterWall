#include "structure.h"

#include "loggers/network_logger.h"

#include "tricks/echsnitrick/trick.h"
#include "tricks/firstsni/trick.h"
#include "tricks/overlapsni/trick.h"
#include "tricks/smugglefin/trick.h"
#include "tricks/smugglesni/trick.h"
#include "tricks/sniblender/trick.h"
#include "tricks/synfinsni/trick.h"
#include "tricks/tcpbitchange/trick.h"

input_result_t ipmanipulatorUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    assert(lineIsOnCurrentWorker(l));

    ipmanipulator_tstate_t *state = tunnelGetState(t);
    if (state->upstream_affinity != NULL)
    {
        /* Native tuples must reach their owner before a stateful trick retains
         * a packet. Encoding still happens only at final egress. */
        packetAffinityForward(state->upstream_affinity, l, buf);
        return kInputReady;
    }

    ipmanipulatorUpstreamPayloadAfterAffinity(t, l, buf);
    return kInputReady;
}

void ipmanipulatorUpstreamPayloadAfterAffinity(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    assert(lineIsOnCurrentWorker(l));

    ipmanipulator_tstate_t *state = tunnelGetState(t);

    if (state->trick_smuggle_fin && smugglefintrickUpstreamPayload(t, l, buf))
    {
        return;
    }

    if (state->trick_tcp_bit_changes)
    {
        tcpbitchangetrickUpstreamPayload(t, l, &buf);
        if (buf == NULL)
        {
            return;
        }
    }
    // LOGD("IpManipulator: Upstream payload received, length=%d", sbufGetLength(buf));

    if (state->trick_synfin_sni && synfinsnitrickUpstreamPayload(t, l, buf))
    {
        return;
    }

    if (state->trick_ech_sni && echsnitrickUpstreamPayload(t, l, buf))
    {
        return;
    }

    if (state->trick_overlap_sni && overlapsnitrickUpstreamPayload(t, l, buf))
    {
        return;
    }

    if (state->trick_smuggle_sni && smugglesnitrickUpstreamPayload(t, l, buf))
    {
        return;
    }

    if (state->trick_first_sni && firstsnitrickUpstreamPayload(t, l, buf))
    {
        return;
    }

    if (state->trick_sni_blender && sniblendertrickUpstreamPayload(t, l, buf))
    {
        return;
    }

    ipmanipulatorSendUpstreamFinal(t, l, buf);
}
