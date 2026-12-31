#include "packet_tunnel.h"

/*
 * Implements default packet-tunnel flow routines and packet tunnel creation.
 */

#include "ipv4_packet_view.h"
#include "line.h"
#include "loggers/internal_logger.h"
#include "net/node_layer_solver.h"
#include "node_builder/config_policy.h"
#include "objects/node.h"
#include "utils/json_helpers.h"
#include "wchecksum.h"
#include "worker_messages.h"

static void packettunnelInitOnWorker(void *worker, void *arg1, void *arg2, void *arg3)
{
    const worker_t           *owner  = worker;
    tunnel_t                 *origin = arg1;
    const packet_init_gate_t *gate   = arg2;
    discard                   arg3;

    // Quiescence can close the origin after the post was accepted.
    if (gate != NULL && ! gate->enter(origin))
        return;

    line_t *line = tunnelchainGetWorkerPacketLine(origin->chain, owner->wid);
    assert(lineIsOnCurrentWorker(line));
    const LineTaskFnNoBuf init =
        (origin->node->flags & kNodeFlagHandlesPacketHeadInit) != 0 ? tunnelUpstreamInit : tunnelNextUpstreamInit;
    const bool alive = lineCallWithRef(line, init, origin);
    if (gate != NULL && gate->leave != NULL)
        gate->leave(origin);

    if (UNLIKELY(! alive))
    {
        LOGF("Packet line died during Init from node \"%s\" on worker %u",
             configPolicyDiagnostic(origin->node->name != NULL ? origin->node->name : origin->node->type),
             (unsigned int) owner->wid);
        abortProgramNow(1);
    }
}

bool packettunnelQueueInit(tunnel_t *origin, const packet_init_gate_t *gate)
{
    const tunnel_chain_t *chain = origin->chain;
    assert(chain->finalized && chain->contains_packet_node && origin->next != NULL);
    assert(gate == NULL || gate->enter != NULL);

    // Queue even on worker 0. No reader starts until all paths are admitted.
    for (wid_t wid = 0; wid < chain->workers_count; ++wid)
    {
        if (UNLIKELY(sendWorkerMessageForceQueueWithCleanup(
                         wid, packettunnelInitOnWorker, NULL, origin, (void *) gate, NULL) !=
                     kWorkerMessageSubmitAccepted))
        {
            LOGF("Failed to queue packet Init from node \"%s\" on worker %u",
                 configPolicyDiagnostic(origin->node->name != NULL ? origin->node->name : origin->node->type),
                 (unsigned int) wid);
            startupFailureRecord(1);
            return false;
        }
    }
    return true;
}

bool packettunnelTrustedChecksumPairEligible(const tunnel_t *source, const tunnel_t *consumer)
{
    return source != NULL && consumer != NULL && source != consumer && source->next == consumer &&
           consumer->prev == source && source->node != NULL && consumer->node != NULL &&
           nodeLayerGroupToDomain(source->node->layer_group) == kLayerDomainL3 &&
           nodeLayerGroupToDomain(consumer->node->layer_group) == kLayerDomainAny &&
           (source->node->flags & kNodeFlagSupportsTrustedPacketChecksums) != 0 &&
           (consumer->node->flags & kNodeFlagSupportsTrustedPacketChecksums) != 0;
}

void packettunnelActivateTrustedChecksumPair(tunnel_t *source, tunnel_t *consumer)
{
    assert(packettunnelTrustedChecksumPairEligible(source, consumer));
    source->node->flags |= kNodeFlagTrustedPacketChecksumsActive;
    consumer->node->flags |= kNodeFlagTrustedPacketChecksumsActive;
}

bool packettunnelTrustedChecksumsActive(const tunnel_t *t)
{
    return (t->node->flags & kNodeFlagTrustedPacketChecksumsActive) != 0;
}

void packettunnelActivateTrustedReceiveChecksumPair(tunnel_t *source, tunnel_t *consumer)
{
    assert(packettunnelTrustedChecksumPairEligible(source, consumer));
    source->node->flags |= kNodeFlagTrustedPacketReceiveChecksumsActive;
    consumer->node->flags |= kNodeFlagTrustedPacketReceiveChecksumsActive;
}

bool packettunnelTrustedReceiveChecksumsActive(const tunnel_t *t)
{
    return (t->node->flags & (kNodeFlagTrustedPacketChecksumsActive | kNodeFlagTrustedPacketReceiveChecksumsActive)) !=
           0;
}

bool packettunnelCanEnqueueDownstreamInline(const tunnel_t *producer, const line_t *packet_line)
{
    const tunnel_t *sink = producer->prev;
    return sink != NULL && sink != producer && sink->next == producer && sink->chain == producer->chain &&
           sink->node != NULL && sink->node->layer_group == kNodeLayer3 &&
           (sink->node->flags & kNodeFlagPacketPayloadEnqueueOnly) != 0 &&
           tunnelchainIsWorkerPacketLine(producer->chain, packet_line) && lineIsOnCurrentWorker(packet_line) &&
           tunnelIsEnabledForLine(sink, packet_line);
}

static void packettunnelDefaultUpstreamEst(tunnel_t *self, line_t *line)
{
    assert(self->next != NULL);
    tunnelNextUpstreamEst(self, line);
}

static void packettunnelDefaultDownstreamInit(tunnel_t *self, line_t *line)
{
    assert(self->prev != NULL);
    tunnelPrevDownstreamInit(self, line);
}

// Default upstream payload function
static input_result_t packettunnelDefaultUpstreamPayload(tunnel_t *self, line_t *line, input_t *input)
{
    discard self;
    discard line;
    discard input;
    LOGF("Unexpected call to default up stream payload for a packet tunnel, this function must be overridden");
    abortProgramNow(1);
}

// Default downstream payload function
static input_result_t packettunnelDefaultDownstreamPayload(tunnel_t *self, line_t *line, input_t *input)
{
    discard self;
    discard line;
    discard input;
    LOGF("Unexpected call to default down stream payload for a packet tunnel, this function must be overridden");
    abortProgramNow(1);
}

static packet_lifecycle_anchor_t *packettunnelGetLifecycleAnchor(tunnel_t *t)
{
    return tunnelGetState(t);
}

static void packettunnelLifecycleAnchorAbsorb(tunnel_t *t, line_t *line)
{
    discard t;
    discard line;
}

static void packettunnelLifecycleAnchorUpstreamFinish(tunnel_t *t, line_t *line)
{
    packet_lifecycle_anchor_t *anchor = packettunnelGetLifecycleAnchor(t);
    LOGF("%s: unexpected upstream Finish on worker packet line %d", anchor->name, workerWIDForLog(lineGetWID(line)));
    abortProgramNow(1);
}

static void packettunnelLifecycleAnchorDownstreamFinish(tunnel_t *t, line_t *line)
{
    packet_lifecycle_anchor_t *anchor = packettunnelGetLifecycleAnchor(t);
    LOGF("%s: unexpected downstream Finish on worker packet line %d", anchor->name, workerWIDForLog(lineGetWID(line)));
    abortProgramNow(1);
}

tunnel_t *packettunnelCreate(node_t *node, size_t tstate_size, size_t lstate_size)
{
    if (UNLIKELY(lstate_size != 0))
    {
        return NULL;
    }

    tunnel_t *t = tunnelCreate(node, tstate_size, 0);

    // Invalid or unrepresentable state sizes remain a nullable constructor result.
    if (! t)
    {
        return NULL;
    }

    // Packet lifecycle callbacks pass through in both directions. Dispatch checks the exact line's role.
    // Payload handling remains mandatory in both directions and fails loudly until overridden.
    t->fnEstU     = packettunnelDefaultUpstreamEst;
    t->fnInitD    = packettunnelDefaultDownstreamInit;
    t->fnPayloadU = packettunnelDefaultUpstreamPayload;
    t->fnPayloadD = packettunnelDefaultDownstreamPayload;

    return t;
}

bool packettunnelConfigureLifecycleAnchor(tunnel_t *t, const char *name, TunnelFlowRoutinePayload write_payload,
                                          packet_lifecycle_anchor_direction_t direction)
{
    if (t == NULL || name == NULL || write_payload == NULL || t->lstate_size != 0 ||
        t->tstate_size < sizeof(packet_lifecycle_anchor_t) ||
        (direction != kPacketLifecycleAnchorPublishUpstream && direction != kPacketLifecycleAnchorPublishDownstream))
    {
        return false;
    }

    packet_lifecycle_anchor_t *anchor = packettunnelGetLifecycleAnchor(t);
    anchor->name                      = name;
    anchor->direction                 = direction;

    t->fnInitU   = packettunnelLifecycleAnchorAbsorb;
    t->fnInitD   = packettunnelLifecycleAnchorAbsorb;
    t->fnEstU    = packettunnelLifecycleAnchorAbsorb;
    t->fnEstD    = packettunnelLifecycleAnchorAbsorb;
    t->fnFinishU = packettunnelLifecycleAnchorUpstreamFinish;
    t->fnFinishD = packettunnelLifecycleAnchorDownstreamFinish;
    t->fnPacketPauseU  = packettunnelLifecycleAnchorAbsorb;
    t->fnPacketPauseD  = packettunnelLifecycleAnchorAbsorb;
    t->fnPacketResumeU = packettunnelLifecycleAnchorAbsorb;
    t->fnPacketResumeD = packettunnelLifecycleAnchorAbsorb;

    t->fnPayloadU = write_payload;
    t->fnPayloadD = write_payload;
    return true;
}

bool packettunnelLifecycleAnchorBind(tunnel_t *t)
{
    packet_lifecycle_anchor_t *anchor = packettunnelGetLifecycleAnchor(t);
    if (anchor->direction == kPacketLifecycleAnchorPublishUpstream)
    {
        anchor->publication_tunnel   = t->next;
        anchor->publication_callback = t->next != NULL && t->next->fnPayloadU != NULL ? tunnelUpstreamPayload : NULL;
    }
    else
    {
        anchor->publication_tunnel   = t->prev;
        anchor->publication_callback = t->prev != NULL && t->prev->fnPayloadD != NULL ? tunnelDownstreamPayload : NULL;
    }

    return anchor->publication_tunnel != NULL && anchor->publication_callback != NULL;
}

void packettunnelLifecycleAnchorPublish(tunnel_t *t, line_t *packet_line, sbuf_t *buf)
{
    packet_lifecycle_anchor_t *anchor = packettunnelGetLifecycleAnchor(t);
    if (UNLIKELY(packet_line == NULL || ! tunnelchainIsWorkerPacketLine(tunnelGetChain(t), packet_line) ||
                 anchor->publication_tunnel == NULL || anchor->publication_callback == NULL))
    {
        LOGF("%s: invalid packet-lifecycle anchor publication", anchor->name);
        abortProgramNow(1);
    }
    if (UNLIKELY(! lineIsAlive(packet_line)))
    {
        LOGF("%s: packet line was already dead during runtime", anchor->name);
        abortProgramNow(1);
    }

    lineRef(packet_line);

    lineDeliverPayload(packet_line, anchor->publication_callback, anchor->publication_tunnel, buf);

    if (! lineIsAlive(packet_line))
    {
        LOGF("%s: packet line died during runtime", anchor->name);
        abortProgramNow(1);
    }
    lineUnref(packet_line);
}

bool packettunnelTakeChecksumRequest(sbuf_t *buf)
{
    assert(! sbufIsSplice(buf));
    const bool recalculate_checksum = sbufGetRecalculateChecksum(buf);
    /* Terminal boundaries discard the packet if the repair attempt fails. */
    sbufSetRecalculateChecksum(buf, false);

    return recalculate_checksum;
}

bool packettunnelFinalizeChecksumRequest(bool requested, uint8_t *packet_bytes, uint32_t length)
{
    if (UNLIKELY(! ipv4packetviewParseExact(packet_bytes, length, NULL)))
    {
        return false;
    }

    return ! requested || calcFullPacketChecksum(packet_bytes, length);
}

bool packettunnelConsumeChecksumRequest(sbuf_t *buf)
{
    const bool requested = packettunnelTakeChecksumRequest(buf);
    return packettunnelFinalizeChecksumRequest(requested, sbufGetMutablePtr(buf), sbufGetLength(buf));
}

bool packettunnelReadFragmentPolicy(const cJSON *settings, device_fragment_policy_t *policy)
{
    const cJSON *value = cJSON_GetObjectItemCaseSensitive(settings, "fragment-policy");
    if (value == NULL)
    {
        *policy = kDeviceFragmentReassemble;
        return true;
    }
    if (cJSON_IsString(value))
    {
        if (stringCompare(value->valuestring, "reassemble") == 0)
        {
            *policy = kDeviceFragmentReassemble;
            return true;
        }
        if (stringCompare(value->valuestring, "preserve-fragments") == 0)
        {
            *policy = kDeviceFragmentPreserve;
            return true;
        }
    }
    LOGF("Device source fragment-policy must be reassemble or preserve-fragments");
    return false;
}

bool packettunnelReadOpaqueFlowMode(const cJSON *settings, device_opaque_flow_mode_t *mode)
{
    assert(mode != NULL);
    if (! jsonObjectFieldStringsAreExact(settings, "opaque-flow-mode"))
    {
        LOGF("Device source opaque-flow-mode must use exact strings without embedded NUL bytes");
        return false;
    }
    const cJSON *value = cJSON_GetObjectItemCaseSensitive(settings, "opaque-flow-mode");
    if (value == NULL)
    {
        *mode = kDeviceOpaqueFlowPrefix;
        return true;
    }
    if (cJSON_IsString(value) && value->valuestring != NULL)
    {
        static const device_opaque_flow_mode_t modes[] = {
            kDeviceOpaqueFlowPrefix, kDeviceOpaqueFlowPeer, kDeviceOpaqueFlowSpread, kDeviceOpaqueFlowAuto};
        for (size_t i = 0; i < sizeof(modes) / sizeof(modes[0]); ++i)
        {
            if (stringCompare(value->valuestring, deviceOpaqueFlowModeName(modes[i])) == 0)
            {
                *mode = modes[i];
                return true;
            }
        }
    }
    LOGF("Device source opaque-flow-mode must be prefix, peer, spread or auto");
    return false;
}

device_opaque_flow_mode_t packettunnelResolveOpaqueFlowMode(tunnel_t *t, device_opaque_flow_mode_t requested,
                                                            const char **reason)
{
    assert(t != NULL && reason != NULL);
    assert(requested >= kDeviceOpaqueFlowPrefix && requested <= kDeviceOpaqueFlowAuto);
    if (requested != kDeviceOpaqueFlowAuto)
    {
        *reason = "configured mode";
        return requested;
    }

    const packet_lifecycle_anchor_t *anchor    = packettunnelGetLifecycleAnchor(t);
    const bool                       upstream  = anchor->direction == kPacketLifecycleAnchorPublishUpstream;
    const tunnel_t                  *neighbour = upstream ? t->next : t->prev;
    assert(neighbour != NULL && anchor->publication_tunnel == neighbour);
    const char *decoder_type       = upstream ? "PingServer" : "PingClient";
    const char *ping6_decoder_type = upstream ? "Ping6Server" : "Ping6Client";
    if (neighbour->node != NULL && neighbour->node->type != NULL)
    {
        const bool direct_ping  = stringCompare(neighbour->node->type, decoder_type) == 0;
        const bool direct_ping6 = stringCompare(neighbour->node->type, ping6_decoder_type) == 0;
        if (direct_ping || direct_ping6)
        {
            *reason = direct_ping6
                          ? (upstream ? "direct upstream Ping6Server decoder" : "direct downstream Ping6Client decoder")
                          : (upstream ? "direct upstream PingServer decoder" : "direct downstream PingClient decoder");
            return kDeviceOpaqueFlowPeer;
        }
    }
    *reason = "no direct Ping decoder in receive direction";
    return kDeviceOpaqueFlowPrefix;
}
