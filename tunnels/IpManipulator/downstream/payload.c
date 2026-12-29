#include "structure.h"

#include "loggers/network_logger.h"

#include "tricks/echsnitrick/trick.h"
#include "tricks/overlapsni/trick.h"
#include "tricks/portghost/trick.h"
#include "tricks/protoswap/trick.h"
#include "tricks/smugglefin/trick.h"
#include "tricks/smugglesni/trick.h"
#include "tricks/sniblender/trick.h"
#include "tricks/tcpbitchange/trick.h"

input_result_t ipmanipulatorDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    assert(lineIsOnCurrentWorker(l));

    ipmanipulator_tstate_t *state = tunnelGetState(t);

    if (state->trick_proto_swap)
    {
        if (sbufGetLength(buf) >= sizeof(struct ip_hdr))
        {
            const struct ip_hdr *ip = (const struct ip_hdr *) sbufGetRawPtr(buf);
            if (IPH_V(ip) == 4 && ((IPH_PROTO(ip) == IPPROTO_TCP && state->trick_proto_swap_tcp_number != -1) ||
                                   (IPH_PROTO(ip) == IPPROTO_UDP && state->trick_proto_swap_udp_number != -1)))
            {
                /* Port restoration supports either protocol representation. Keep it
                 * before normalization so any requested repair still sees native bytes. */
                if (state->trick_source_port_ghost || state->trick_dest_port_ghost)
                {
                    discard portghosttrickRestore(t, l, &buf);
                    if (buf == NULL)
                    {
                        return kInputReady;
                    }
                }
                ipmanipulatorSendDownstreamEncoded(t, l, buf);
                return kInputReady;
            }
        }
        discard protoswapApply(t, l, buf);
    }

    if (state->trick_source_port_ghost || state->trick_dest_port_ghost)
    {
        discard portghosttrickRestore(t, l, &buf);
        if (buf == NULL)
        {
            return kInputReady;
        }
    }

    if (state->downstream_affinity != NULL)
    {
        /* Restore the native tuple before selecting its stateful processing
         * worker. The continuation must not repeat decoding or port restore. */
        packetAffinityForward(state->downstream_affinity, l, buf);
        return kInputReady;
    }

    ipmanipulatorDownstreamPayloadAfterDecode(t, l, buf);
    return kInputReady;
}

void ipmanipulatorDownstreamPayloadAfterDecode(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    assert(lineIsOnCurrentWorker(l));
    ipmanipulator_tstate_t *state = tunnelGetState(t);

    if (state->trick_smuggle_fin && smugglefintrickDownstreamPayload(t, l, buf))
    {
        return;
    }

    ipmanipulatorDownstreamPayloadAfterSmuggleFin(t, l, buf);
}

void ipmanipulatorDownstreamPayloadAfterSmuggleFin(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    assert(lineIsOnCurrentWorker(l));

    ipmanipulator_tstate_t *state = tunnelGetState(t);

    if (state->trick_ech_sni && echsnitrickDownstreamPayload(t, l, buf))
    {
        return;
    }

    if (state->trick_overlap_sni && overlapsnitrickDownstreamPayload(t, l, buf))
    {
        return;
    }

    if (state->trick_tcp_bit_changes)
    {
        tcpbitchangetrickDownstreamPayload(t, l, &buf);
        if (buf == NULL)
        {
            return;
        }
    }

    if (state->trick_sni_blender)
    {
        sniblendertrickDownstreamPayload(t, l, buf);
    }

    if (state->trick_smuggle_sni)
    {
        smugglesnitrickLogDownstreamServerHello(t, l, buf);
    }

    ipmanipulatorSendDownstreamFinal(t, l, buf);
}
