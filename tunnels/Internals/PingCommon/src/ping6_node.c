#include "PingCommon/ping6_node.h"

#include "loggers/network_logger.h"

enum
{
    kPing6DropLogIntervalMs = 5U * 1000U,
};

static void ping6ValidatePacketLine(tunnel_t *t, line_t *l)
{
    ping6_node_state_t *state = tunnelGetState(t);

    if (UNLIKELY(! lineIsAlive(l) || ! lineIsOnCurrentWorker(l) ||
                 ! tunnelchainIsWorkerPacketLine(tunnelGetChain(t), l) || state->tracker == NULL || ! state->started))
    {
        LOGF("%s: invalid worker packet-line callback", tunnelGetNode(t)->type);
        abortProgramNow(1);
    }
}

static void ping6Drop(tunnel_t *t, line_t *l, sbuf_t *buf, const char *direction, const char *reason)
{
    ping6_node_state_t *state = tunnelGetState(t);
    if (atomicLogRateLimiterShouldLog(&state->drop_log_limiter, kPing6DropLogIntervalMs))
    {
        LOGE("%s: dropping %s packet: %s (packet-bytes=%zu, max-inner-bytes=%u, overhead-bytes=%u, "
             "max-carrier-bytes=%u, headroom-bytes=%zu, required-headroom-bytes=%u)",
             tunnelGetNode(t)->type,
             direction,
             reason,
             sbufGetLength(buf),
             (unsigned int) (kMaxAllowedPacketLength - ping6wireOverhead(&state->wire)),
             (unsigned int) ping6wireOverhead(&state->wire),
             (unsigned int) kMaxAllowedPacketLength,
             sbufGetHeadroom(buf),
             (unsigned int) ping6wireOverhead(&state->wire));
    }
    lineReuseBuffer(l, buf);
}

static const char *ping6ConsumeCarrierChecksum(ping6_node_state_t *state, sbuf_t *buf)
{
    ipv4_packet_view_t carrier = {0};
    const char        *error   = pingwireIpv4PacketErrorWithView(sbufGetRawPtr(buf), sbufGetLength(buf), &carrier);
    if (error != NULL)
    {
        return error;
    }
    if (carrier.fragmented)
    {
        return "fragmented IPv4 datagram requires adapter reassembly before Ping";
    }
    if (! sbufGetRecalculateChecksum(buf) || carrier.protocol != ping6wireCarrierProtocol(&state->wire))
    {
        return NULL;
    }
    /* Repair only the visible carrier, never the normalized native payload. */
    if (! ping6wireRecalculateCarrierChecksums(buf, &state->wire))
    {
        return "invalid carrier geometry for visible checksum repair";
    }
    sbufSetRecalculateChecksum(buf, false);
    return NULL;
}

static bool ping6Encode(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    ping6_node_state_t *state = tunnelGetState(t);

    const char *input_error = ping6wirePrepareEchoRequest(buf, &state->wire);
    if (input_error != NULL)
    {
        ping6Drop(t, l, buf, "outgoing", input_error);
        return false;
    }

    const uint16_t sequence = (uint16_t) atomicAdd(&state->next_sequence, 1U);
    if (UNLIKELY(! ping6wireBuildEchoRequest(buf, &state->wire, sequence)))
    {
        LOGF("%s: Echo Request build failed after successful preflight", tunnelGetNode(t)->type);
        abortProgramNow(1);
    }

    const uint8_t *packet         = sbufGetRawPtr(buf);
    const uint16_t payload_offset = (uint16_t) ((packet[0] & 15U) * 4U + ping6wireOverhead(&state->wire) - 1U);
    const uint8_t *payload        = packet + payload_offset;
    const uint16_t payload_length = (uint16_t) (sbufGetLength(buf) - payload_offset);
    if (! pingwireOutstandingRecord(
            state->tracker, state->digest_key, state->wire.identifier, sequence, payload, payload_length))
    {
        ping6Drop(t, l, buf, "outgoing", "failed to hash/register the outgoing Echo Request");
        return false;
    }

    return true;
}

static bool ping6Decode(tunnel_t *t, line_t *l, sbuf_t *buf, bool upstream)
{
    ping6_node_state_t *state = tunnelGetState(t);

    const char *input_error = ping6ConsumeCarrierChecksum(state, buf);
    if (input_error != NULL)
    {
        ping6Drop(t, l, buf, "incoming", input_error);
        return false;
    }
    if (sbufGetRecalculateChecksum(buf))
    {
        /* Only unrelated traffic keeps its pending repair; its possibly stale checksums are not ours to judge. */
        return true;
    }

    ping_wire_envelope_t           envelope = {0};
    const ping_wire_inbound_kind_t kind =
        ping6wireParseInbound(sbufGetRawPtr(buf), sbufGetLength(buf), &state->wire, &envelope);
    if (kind == kPingWireInboundUnrelated)
    {
        return true;
    }
    if (kind == kPingWireInboundMalformed || kind == kPingWireInboundInvalidCarrier)
    {
        assert(envelope.error_reason != NULL);
        ping6Drop(t, l, buf, "incoming", envelope.error_reason);
        return false;
    }

    if (kind == kPingWireInboundEchoReply)
    {
        if (pingwireOutstandingConsumeForType(state->tracker, state->digest_key, &envelope, kPing6WireEchoReply))
        {
            lineReuseBuffer(l, buf);
            return false;
        }

        /* A valid unmatched reply passes through as unrelated IP traffic. */
        return true;
    }

    assert(kind == kPingWireInboundEchoRequest);
    const ping_wire_replay_result_t replay =
        pingwireReplayMarkForType(state->tracker, state->digest_key, &envelope, kPing6WireEchoRequest);
    if (replay == kPingWireReplayError)
    {
        ping6Drop(t, l, buf, "incoming", "failed to hash/record the incoming Echo Request for duplicate detection");
        return false;
    }

    if (state->send_replies)
    {
        /* The exact clone retains the validated geometry and every ICMPv6 byte. */
        sbuf_t    *reply       = sbufDuplicateByPool(lineGetBufferPool(l), buf);
        const bool reply_built = ping6wireBuildEchoReply(
            reply,
            &state->wire,
            &envelope,
            pingwireReplyIdGeneratorNext(&state->reply_ids, wloopNowMonotonicMS(getWorkerLoop(lineGetWID(l)))));
        assert(reply_built);
        discard reply_built;

        // The reversed reply queues. The original remains owned by this flow frame.
        if (upstream)
        {
            tunnelPrevDownstreamPayload(t, l, reply);
        }
        else
        {
            tunnelNextUpstreamPayload(t, l, reply);
        }
    }

    if (replay == kPingWireReplayDuplicate)
    {
        lineReuseBuffer(l, buf);
        return false;
    }

    const bool stripped = ping6wireStripEchoRequest(buf, &envelope);
    assert(stripped);
    discard stripped;

    sbufSetRecalculateChecksum(buf, false);
    return true;
}

static bool ping6Transform(tunnel_t *t, line_t *l, sbuf_t *buf, bool upstream)
{
    ping6ValidatePacketLine(t, l);
    const ping6_node_state_t *state  = tunnelGetState(t);
    const bool                encode = upstream == (state->role == kPing6Client);
    return encode ? ping6Encode(t, l, buf) : ping6Decode(t, l, buf, upstream);
}

static input_result_t ping6Upstream(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    if (ping6Transform(t, l, buf, true))
    {
        tunnelNextUpstreamPayload(t, l, buf);
    }
    return kInputReady;
}

static input_result_t ping6Downstream(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    if (ping6Transform(t, l, buf, false))
    {
        tunnelPrevDownstreamPayload(t, l, buf);
    }
    return kInputReady;
}

static void ping6Prepare(tunnel_t *t)
{
    ping6_node_state_t *state = tunnelGetState(t);
    tunnel_chain_t     *chain = tunnelGetChain(t);

    if (state->tracker != NULL)
    {
        return;
    }

    if (chain == NULL || chain->workers_count == 0)
    {
        LOGF("%s: cannot construct node-wide Echo correlation state without packet workers", tunnelGetNode(t)->type);
        startupFailureRecord(1);
        return;
    }

    state->tracker = pingwireTrackerCreate();
    if (state->tracker == NULL)
    {
        LOGF("%s: failed to construct synchronized node-wide Echo correlation state", tunnelGetNode(t)->type);
        startupFailureRecord(1);
    }
}

static bool ping6ChooseRandomIdentifier(uint16_t *identifier)
{
    for (uint32_t attempt = 0; attempt < 8; ++attempt)
    {
        const uint16_t candidate = (uint16_t) fastRand32();
        if (pingwireSelectIdentifier(true, 0, candidate, identifier))
        {
            return true;
        }
    }
    return false;
}

static void ping6Start(tunnel_t *t)
{
    ping6_node_state_t *state = tunnelGetState(t);

    if (state->tracker == NULL)
    {
        LOGF("%s: correlation tracker is unavailable; refusing to start Ping6", tunnelGetNode(t)->type);
        startupFailureRecord(1);
        return;
    }

    getRandomBytes(state->digest_key, sizeof(state->digest_key));
    uint32_t reply_seed = fastRand32();
    if (state->identifier_is_random && ! ping6ChooseRandomIdentifier(&state->wire.identifier))
    {
        memorySecureZero(state->digest_key, sizeof(state->digest_key));
        memorySecureZero(&reply_seed, sizeof(reply_seed));
        LOGF("%s: could not choose a nonzero random identifier", tunnelGetNode(t)->type);
        startupFailureRecord(1);
        return;
    }

    pingwireReplyIdGeneratorInitialize(&state->reply_ids, reply_seed, getHRTimeUs() / 1000U);
    memorySecureZero(&reply_seed, sizeof(reply_seed));
    state->started = true;
}

static void ping6Destroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard context;

    ping6_node_state_t *state = tunnelGetState(t);
    pingwireTrackerDestroy(state->tracker);

    memorySecureZero(state, sizeof(*state));
    tunnelDestroy(t);
}

tunnel_t *ping6NodeCreate(node_t *node, ping6_role_t role)
{
    tunnel_t *t = packettunnelCreate(node, sizeof(ping6_node_state_t), 0);
    if (t == NULL)
    {
        return NULL;
    }

    ping6_node_state_t *state = tunnelGetState(t);
    if (! ping6ReadSettings(node, state))
    {
        tunnelDestroy(t);
        return NULL;
    }

    state->role                 = role;
    node->required_padding_left = ping6wireOverhead(&state->wire);
    atomicLogRateLimiterInitialize(&state->drop_log_limiter);

    t->fnPayloadU = &ping6Upstream;
    t->fnPayloadD = &ping6Downstream;
    t->onPrepare  = &ping6Prepare;
    t->onStart    = &ping6Start;
    t->onDestroy  = &ping6Destroy;
    return t;
}
