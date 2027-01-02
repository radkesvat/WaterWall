#include "structure.h"

#include "PingCommon/ping_variants.h"
#include "loggers/network_logger.h"

static uint32_t packetgeneratorMix32(uint32_t value)
{
    value ^= value >> 16;
    value *= 0x7feb352du;
    value ^= value >> 15;
    value *= 0x846ca68bu;
    value ^= value >> 16;
    return value;
}

static uint8_t packetgeneratorGetSingleProtocolNumber(const packetgenerator_tstate_t *state)
{
    switch (state->protocol_mode)
    {
    case kPacketGeneratorProtocolTcp:
        return IP_PROTO_TCP;
    case kPacketGeneratorProtocolUdp:
        return IP_PROTO_UDP;
    case kPacketGeneratorProtocolIcmp:
        return IP_PROTO_ICMP;
    default:
        LOGF("PacketGenerator: internal error, invalid single-protocol mode %u", (unsigned int) state->protocol_mode);
        abortProgramNow(1);
    }
}

static uint16_t packetgeneratorStoredLengthForProtocol(uint8_t protocol)
{
    switch (protocol)
    {
    case IP_PROTO_TCP:
        return kPacketGeneratorTcpPacketLength;
    case IP_PROTO_UDP:
        return kPacketGeneratorUdpPacketLength;
    case IP_PROTO_ICMP:
        return kPacketGeneratorIcmpPacketLength;
    default:
        return kPacketGeneratorGenericPacketLength;
    }
}

static void packetgeneratorResolveSourceAddress(const packetgenerator_tstate_t *state, uint64_t source_index,
                                                uint32_t *src_addr_host_out, uint32_t *src_addr_network_out)
{
    uint64_t remaining = source_index;

    for (uint32_t ri = 0; ri < state->source_range_count; ++ri)
    {
        const packetgenerator_source_range_t *range = &state->source_ranges[ri];

        if (remaining < range->count)
        {
            const uint32_t src_addr_host = range->base_host + (uint32_t) remaining;
            *src_addr_host_out           = src_addr_host;
            *src_addr_network_out        = lwip_htonl(src_addr_host);
            return;
        }

        remaining -= range->count;
    }

    LOGF("PacketGenerator: internal error, source index %llu is out of range", (unsigned long long) source_index);
    abortProgramNow(1);
}

static uint16_t packetgeneratorSelectSourcePort(const packetgenerator_tstate_t *state, uint32_t src_addr_host,
                                                uint8_t protocol)
{
    assert(protocol == IP_PROTO_TCP || protocol == IP_PROTO_UDP);
    if (! state->src_port_random)
    {
        return state->src_port;
    }

    const uint32_t seed = packetgeneratorMix32(src_addr_host ^ state->dest_addr_host ^ (((uint32_t) protocol) << 24));
    return (uint16_t) (kPacketGeneratorRandomPortMin + (seed % kPacketGeneratorRandomPortSpan));
}

static uint16_t packetgeneratorPacketIdFromSeed(uint32_t seed)
{
    uint16_t packet_id = (uint16_t) (seed ^ (seed >> 16));
    return (packet_id == 0) ? 1U : packet_id;
}

static uint64_t packetgeneratorNowMs(void)
{
    return getHRTimeUs() / 1000U;
}

static void packetgeneratorInitIpv4Header(struct ip_hdr *ipheader, uint16_t packet_len, uint16_t packet_id,
                                          uint8_t protocol, uint32_t src_addr_network, uint32_t dest_addr_network)
{
    memoryZero(ipheader, kPacketGeneratorIpv4HeaderLength);

    IPH_VHL_SET(ipheader, 4, kPacketGeneratorIpv4HeaderLength / 4U);
    IPH_TOS_SET(ipheader, 0);
    IPH_LEN_SET(ipheader, lwip_htons(packet_len));
    IPH_ID_SET(ipheader, lwip_htons(packet_id));
    IPH_OFFSET_SET(ipheader, lwip_htons(IP_DF));
    IPH_TTL_SET(ipheader, kPacketGeneratorDefaultTtl);
    IPH_PROTO_SET(ipheader, protocol);
    IPH_CHKSUM_SET(ipheader, 0);
    ipheader->src.addr  = src_addr_network;
    ipheader->dest.addr = dest_addr_network;
}

static void packetgeneratorBuildTcpPacket(const packetgenerator_tstate_t *state, uint8_t *packet,
                                          uint32_t src_addr_host, uint32_t src_addr_network)
{
    const uint32_t  seed      = packetgeneratorMix32(src_addr_host ^ state->dest_addr_host ^ 0xC001D00Du);
    const uint16_t  src_port  = packetgeneratorSelectSourcePort(state, src_addr_host, IP_PROTO_TCP);
    struct ip_hdr  *ipheader  = (struct ip_hdr *) packet;
    struct tcp_hdr *tcpheader = (struct tcp_hdr *) (packet + kPacketGeneratorIpv4HeaderLength);

    memoryZero(packet, kPacketGeneratorTcpPacketLength);

    packetgeneratorInitIpv4Header(ipheader,
                                  kPacketGeneratorTcpPacketLength,
                                  packetgeneratorPacketIdFromSeed(seed),
                                  IP_PROTO_TCP,
                                  src_addr_network,
                                  state->dest_addr_network);

    tcpheader->src   = lwip_htons(src_port);
    tcpheader->dest  = lwip_htons(state->dest_port);
    tcpheader->seqno = lwip_htonl(packetgeneratorMix32(seed ^ 0x13579bdfu));
    tcpheader->ackno = lwip_htonl(packetgeneratorMix32(seed ^ 0x2468ace0u) | 1U);
    TCPH_HDRLEN_FLAGS_SET(tcpheader, kPacketGeneratorTcpHeaderLength / 4U, TCP_ACK);
    tcpheader->wnd  = lwip_htons(64240U);
    tcpheader->urgp = 0;

    calcFullPacketChecksum(packet, kPacketGeneratorTcpPacketLength);
}

static void packetgeneratorBuildUdpPacket(const packetgenerator_tstate_t *state, uint8_t *packet,
                                          uint32_t src_addr_host, uint32_t src_addr_network)
{
    const uint32_t  seed      = packetgeneratorMix32(src_addr_host ^ state->dest_addr_host ^ 0x55aa10ffu);
    const uint16_t  src_port  = packetgeneratorSelectSourcePort(state, src_addr_host, IP_PROTO_UDP);
    struct ip_hdr  *ipheader  = (struct ip_hdr *) packet;
    struct udp_hdr *udpheader = (struct udp_hdr *) (packet + kPacketGeneratorIpv4HeaderLength);

    memoryZero(packet, kPacketGeneratorUdpPacketLength);

    packetgeneratorInitIpv4Header(ipheader,
                                  kPacketGeneratorUdpPacketLength,
                                  packetgeneratorPacketIdFromSeed(seed),
                                  IP_PROTO_UDP,
                                  src_addr_network,
                                  state->dest_addr_network);

    udpheader->src  = lwip_htons(src_port);
    udpheader->dest = lwip_htons(state->dest_port);
    udpheader->len  = lwip_htons(kPacketGeneratorUdpHeaderLength);

    calcFullPacketChecksum(packet, kPacketGeneratorUdpPacketLength);
}

static void packetgeneratorBuildIcmpPacket(const packetgenerator_tstate_t *state, uint8_t *packet,
                                           uint32_t src_addr_host, uint32_t src_addr_network)
{
    const uint32_t        seed       = packetgeneratorMix32(src_addr_host ^ state->dest_addr_host ^ 0xa11ce55eu);
    struct ip_hdr        *ipheader   = (struct ip_hdr *) packet;
    struct icmp_echo_hdr *icmpheader = (struct icmp_echo_hdr *) (packet + kPacketGeneratorIpv4HeaderLength);

    memoryZero(packet, kPacketGeneratorIcmpPacketLength);

    packetgeneratorInitIpv4Header(ipheader,
                                  kPacketGeneratorIcmpPacketLength,
                                  packetgeneratorPacketIdFromSeed(seed),
                                  IP_PROTO_ICMP,
                                  src_addr_network,
                                  state->dest_addr_network);

    ICMPH_TYPE_SET(icmpheader, ICMP_ECHO);
    ICMPH_CODE_SET(icmpheader, 0);
    icmpheader->id    = lwip_htons((uint16_t) seed);
    icmpheader->seqno = lwip_htons((uint16_t) (seed >> 16));

    calcFullPacketChecksum(packet, kPacketGeneratorIcmpPacketLength);
}

static void packetgeneratorBuildGenericPacket(const packetgenerator_tstate_t *state, uint8_t *packet,
                                              uint32_t src_addr_host, uint32_t src_addr_network, uint8_t protocol)
{
    const uint32_t seed =
        packetgeneratorMix32(src_addr_host ^ state->dest_addr_host ^ (((uint32_t) protocol) << 24) ^ 0x91e10da5u);
    struct ip_hdr *ipheader = (struct ip_hdr *) packet;
    uint8_t       *payload  = packet + kPacketGeneratorIpv4HeaderLength;

    memoryZero(packet, kPacketGeneratorGenericPacketLength);

    packetgeneratorInitIpv4Header(ipheader,
                                  kPacketGeneratorGenericPacketLength,
                                  packetgeneratorPacketIdFromSeed(seed),
                                  protocol,
                                  src_addr_network,
                                  state->dest_addr_network);

    for (uint32_t i = 0; i < kPacketGeneratorGenericPayloadLength; ++i)
    {
        const uint32_t mixed = packetgeneratorMix32(seed + i);
        payload[i]           = (uint8_t) (mixed & 0xFFU);
    }

    calcFullPacketChecksum(packet, kPacketGeneratorGenericPacketLength);
}

static void packetgeneratorBuildPacketForProtocol(const packetgenerator_tstate_t *state, uint8_t *packet,
                                                  uint32_t src_addr_host, uint32_t src_addr_network, uint8_t protocol)
{
    switch (protocol)
    {
    case IP_PROTO_TCP:
        packetgeneratorBuildTcpPacket(state, packet, src_addr_host, src_addr_network);
        return;
    case IP_PROTO_UDP:
        packetgeneratorBuildUdpPacket(state, packet, src_addr_host, src_addr_network);
        return;
    case IP_PROTO_ICMP:
        packetgeneratorBuildIcmpPacket(state, packet, src_addr_host, src_addr_network);
        return;
    default:
        packetgeneratorBuildGenericPacket(state, packet, src_addr_host, src_addr_network, protocol);
        return;
    }
}

_Static_assert(ARRAY_SIZE(kPingVariants) == kPacketGeneratorPingVariantCount, "Ping packet layout mismatch");

static bool packetgeneratorEncodePing6(sbuf_t *buf, bool nested, bool reply, uint16_t sequence)
{
    const ping6_wire_config_t config = pingvariantPing6Config(nested, false);
    if (! reply)
        return ping6wireBuildEchoRequest(buf, &config, sequence);

    // The reply encoder reverses both address pairs. Give it a request from the peer
    // so the emitted packet still uses the generator's configured source and destination.
    struct ip_hdr *ip              = (struct ip_hdr *) sbufGetMutablePtr(buf);
    const uint32_t source          = ip->src.addr;
    ip->src.addr                   = ip->dest.addr;
    ip->dest.addr                  = source;
    const ping6_wire_config_t peer = pingvariantPing6Config(nested, true);
    ping6_wire_envelope_t     request;
    return ping6wireBuildEchoRequest(buf, &peer, sequence) &&
           ping6wireParseInbound(sbufGetRawPtr(buf), sbufGetLength(buf), &config, &request) ==
               kPingWireInboundEchoRequest &&
           ping6wireBuildEchoReply(buf, &config, &request, sequence);
}

static bool packetgeneratorEncodePing(sbuf_t *buf, const ping_variant_t *variant, uint16_t sequence)
{
    const bool nested = variant->protocol == kPing6WireIpv6InIpv4Protocol;
    if (variant->protocol == IP_PROTO_ICMP)
    {
        const ping_ipv4_config_t config = {.type = variant->type, .code = variant->code, .role = kPingIpv4Client};
        if (pingipv4Encode(buf, &config, NULL) != NULL)
            return false;
    }
    else if (! packetgeneratorEncodePing6(buf, nested, variant->type == kPing6WireEchoReply, sequence))
    {
        return false;
    }
    if (variant->bad_checksum)
    {
        const size_t echo_offset = kPacketGeneratorIpv4HeaderLength + (nested ? kPing6WireIpv6HeaderLength : 0);
        sbufGetMutablePtr(buf)[echo_offset + 2] ^= 1U;
    }
    return true;
}

static uint32_t packetgeneratorGlobalDeadlineMs(const packetgenerator_tstate_t *state, uint64_t packet_index)
{
    if (state->total_packets <= 1U)
    {
        return 0;
    }

    return (uint32_t) ((packet_index * (uint64_t) state->duration_ms) / (state->total_packets - 1U));
}

static void packetgeneratorResolvePacketView(const packetgenerator_tstate_t *state, uint64_t packet_index,
                                             const uint8_t **packet_ptr_out, uint16_t *packet_len_out)
{
    const size_t   repeat = (size_t) (packet_index / state->packets_per_repeat);
    const uint32_t index  = (uint32_t) (packet_index % state->packets_per_repeat);
    const uint32_t offset = state->packet_offsets[index];
    *packet_ptr_out       = state->packet_bytes + repeat * state->bytes_per_source_repeat + offset;
    *packet_len_out       = (uint16_t) (state->packet_offsets[index + 1U] - offset);
}

static void packetgeneratorMarkWorkerComplete(packetgenerator_worker_state_t *slot)
{
    packetgenerator_tstate_t *state = tunnelGetState(slot->tunnel);
    const unsigned int     prev  = atomicIncRelaxed(&state->completed_workers);

    if (prev + 1U == (unsigned int) state->active_workers)
    {
        LOGI("PacketGenerator: finished transmitting %llu packets over %u ms",
             (unsigned long long) state->total_packets,
             (unsigned int) state->duration_ms);
    }
}

void packetgeneratorStopWorker(packetgenerator_worker_state_t *slot)
{
    assert(currentThreadOwnsWorker(slot->wid));

    slot->stopped = true;

    if (wloopDeferPending(&slot->wake))
        discard wloopDeferCancel(getWorkerLoop(slot->wid), &slot->wake);
    wtimerDeleteAndClear(&slot->timer);
}

static void packetgeneratorReportInitialTimerFailure(packetgenerator_worker_state_t *slot)
{
    if (UNLIKELY(wloopIsQuiescing(getWorkerLoop(slot->wid))))
    {
        return;
    }
    LOGF("PacketGenerator: failed to create worker timer on worker %u", (unsigned int) slot->wid);
    if (! requestProgramShutdown(1))
    {
        abortProgramNow(1);
    }
}

static void packetgeneratorReportTimerRearmFailure(packetgenerator_worker_state_t *slot)
{
    if (UNLIKELY(wloopIsQuiescing(getWorkerLoop(slot->wid))))
    {
        return;
    }
    LOGF("PacketGenerator: failed to rearm worker timer on worker %u", (unsigned int) slot->wid);
    if (! requestProgramShutdown(1))
    {
        abortProgramNow(1);
    }
}

static void packetgeneratorArmWorkerTimer(packetgenerator_worker_state_t *slot, uint32_t delay_ms)
{
    assert(delay_ms > 0 && ! slot->stopped);

    if (slot->timer == NULL)
    {
        slot->timer = wtimerAdd(getWorkerLoop(slot->wid), packetgeneratorWorkerTimerCallback, delay_ms, 1);
        if (slot->timer == NULL)
        {
            slot->stopped = true;
            packetgeneratorReportInitialTimerFailure(slot);
            return;
        }

        weventSetUserData(slot->timer, slot);
        return;
    }

    if (wtimerReset(slot->timer, delay_ms))
    {
        return;
    }

    wtimer_t *timer = slot->timer;
    slot->timer     = NULL;
    weventSetUserData(timer, NULL);
    slot->stopped = true;
    packetgeneratorReportTimerRearmFailure(slot);
}

static void packetgeneratorSendReadyPackets(void *userdata)
{
    packetgenerator_worker_state_t *slot  = userdata;
    packetgenerator_tstate_t *state = tunnelGetState(slot->tunnel);

    while (! slot->stopped && ! wloopDeferPending(&slot->wake))
    {
        /* A reverse Pause or Finish can outlast the dispatch turn. Leave the
         * next packet in the store and delay completion until feedback runs. */
        if (! tunnelDispatchCanStartBatch(slot->line))
        {
            slot->timer = NULL;
            packetgeneratorWakeWorker(slot);
            return;
        }
        if (slot->next_packet_index == slot->packet_index_end)
        {
            slot->timer = NULL;
            packetgeneratorMarkWorkerComplete(slot);
            return;
        }
        if (slot->paused)
        {
            slot->timer = NULL;
            return;
        }

        const uint64_t current_index = slot->next_packet_index;
        const uint32_t deadline_ms   = packetgeneratorGlobalDeadlineMs(state, current_index);
        const uint64_t now_ms        = packetgeneratorNowMs();
        const uint64_t elapsed_ms    = now_ms >= state->schedule_start_ms ? now_ms - state->schedule_start_ms : 0;

        // A one-shot can fire early. Recheck the shared schedule and leave
        // the packet queued whether the timer is armed or refused.
        if (elapsed_ms < deadline_ms)
        {
            packetgeneratorArmWorkerTimer(slot, (uint32_t) (deadline_ms - elapsed_ms));
            return;
        }

        const uint8_t *packet_ptr = NULL;
        uint16_t       packet_len = 0;
        packetgeneratorResolvePacketView(state, current_index, &packet_ptr, &packet_len);

        buffer_pool_t *pool = lineGetBufferPool(slot->line);
        sbuf_t        *buf  = bufferpoolGetBestFit(pool, packet_len, bufferpoolGetLargeBufferPadding(pool));
        sbufAppendBytesInPlace(buf, packet_ptr, packet_len);

        /* A due one-shot that was not reset is reclaimed by the loop.
         * Publish progress before a receiver can pause or stop this worker. */
        slot->timer             = NULL;
        slot->next_packet_index = current_index + 1U;
        tunnelNextUpstreamPayload(slot->tunnel, slot->line, buf);
    }
}

void packetgeneratorWakeWorker(packetgenerator_worker_state_t *slot)
{
    assert(currentThreadOwnsWorker(slot->wid) && ! slot->stopped && slot->timer == NULL);
    wloop_t *loop = getWorkerLoop(slot->wid);
    if (! wloopDeferPending(&slot->wake) && ! wloopDefer(loop, &slot->wake, packetgeneratorSendReadyPackets, slot))
        packetgeneratorStopWorker(slot);
}

void packetgeneratorPrepareRuntime(tunnel_t *t)
{
    packetgenerator_tstate_t *state = tunnelGetState(t);
    tunnel_chain_t           *chain = tunnelGetChain(t);

    if (t->next == NULL)
    {
        LOGF("PacketGenerator: must have a next tunnel");
        startupFailureRecord(1);
        return;
    }

    if (chain->workers_count == 0)
    {
        LOGF("PacketGenerator: the chain has zero workers");
        startupFailureRecord(1);
        return;
    }

    if (state->packets_per_ip == 0)
    {
        LOGF("PacketGenerator: internal error, packets-per-ip is zero");
        startupFailureRecord(1);
        return;
    }

    // A repeat is the selected base set followed by optional carriers. In ALL mode
    // wrap the existing ICMP packet once, independent of the number of base protocols.
    const bool     all             = state->protocol_mode == kPacketGeneratorProtocolAll;
    const uint32_t protocol_count  = all ? kPacketGeneratorProtocolsPerSource : 1U;
    const uint8_t  native_protocol = all ? IP_PROTO_ICMP : packetgeneratorGetSingleProtocolNumber(state);
    const uint16_t native_length   = packetgeneratorStoredLengthForProtocol(native_protocol);
    const uint32_t variant_count   = state->include_ping_variants ? kPacketGeneratorPingVariantCount : 0U;

    for (uint32_t i = 0; i < protocol_count; ++i)
    {
        const uint8_t protocol       = all ? (uint8_t) i : native_protocol;
        state->packet_offsets[i + 1] = state->packet_offsets[i] + packetgeneratorStoredLengthForProtocol(protocol);
    }
    for (uint32_t i = 0; i < variant_count; ++i)
    {
        const uint32_t index = protocol_count + i;
        state->packet_offsets[index + 1] =
            state->packet_offsets[index] + native_length + pingvariantOverhead(kPingVariants[i].protocol);
    }
    state->packets_per_repeat      = protocol_count + variant_count;
    state->bytes_per_source_repeat = state->packet_offsets[state->packets_per_repeat];

    if (state->bytes_per_source_repeat == 0)
    {
        LOGF("PacketGenerator: internal error, computed zero bytes per source repeat");
        startupFailureRecord(1);
        return;
    }

    if (state->packets_per_ip > 1U && state->bytes_per_source_repeat > (SIZE_MAX / (size_t) state->packets_per_ip))
    {
        LOGF("PacketGenerator: refusing packet store: per-source allocation geometry overflows "
             "(bytes_per_repeat=%zu, packets_per_ip=%u, allocation_limit_bytes=%zu)",
             state->bytes_per_source_repeat,
             (unsigned) state->packets_per_ip,
             SIZE_MAX);
        startupFailureRecord(1);
        return;
    }

    const size_t bytes_per_source = state->bytes_per_source_repeat * (size_t) state->packets_per_ip;

    if (state->source_count > 0 && bytes_per_source > (SIZE_MAX / (size_t) state->source_count))
    {
        LOGF("PacketGenerator: refusing packet store: total allocation geometry overflows "
             "(bytes_per_source=%zu, source_count=%" PRIu64 ", allocation_limit_bytes=%zu)",
             bytes_per_source,
             (uint64_t) state->source_count,
             SIZE_MAX);
        startupFailureRecord(1);
        return;
    }

    state->total_packet_bytes = (size_t) state->source_count * bytes_per_source;

    const uint64_t packets_per_source = (uint64_t) state->packets_per_ip * state->packets_per_repeat;
    if (state->source_count > (UINT64_MAX / packets_per_source))
    {
        LOGF("PacketGenerator: total packet count would overflow "
             "(source_count=%" PRIu64 ", packets_per_source=%" PRIu64 ", count_limit=%" PRIu64 ")",
             (uint64_t) state->source_count,
             packets_per_source,
             UINT64_MAX);
        startupFailureRecord(1);
        return;
    }
    state->total_packets = state->source_count * packets_per_source;

    if (state->total_packet_bytes == 0 || state->total_packets == 0)
    {
        LOGF("PacketGenerator: internal error, computed zero packets or zero bytes per source");
        startupFailureRecord(1);
        return;
    }
    const uint64_t total_packet_bytes_u64 = (uint64_t) state->total_packet_bytes;

    if (total_packet_bytes_u64 > kPacketGeneratorMaxMaterializedBytes)
    {
        LOGF("PacketGenerator: generated packet store needs %llu bytes, exceeding the %llu-byte safety cap; shrink "
             "source-ipv4-range or split traffic across multiple PacketGenerator nodes",
             (unsigned long long) total_packet_bytes_u64,
             (unsigned long long) kPacketGeneratorMaxMaterializedBytes);
        startupFailureRecord(1);
        return;
    }

    state->packet_bytes = memoryAllocate(state->total_packet_bytes);
    // Only the private preparation buffer needs prepend space. Worker payloads are complete packets.
    sbuf_t *scratch =
        state->include_ping_variants ? sbufCreateWithPadding(native_length, kPing6WireIpv6InIpv4Overhead) : NULL;
    for (uint64_t source_index = 0; source_index < state->source_count; ++source_index)
    {
        uint32_t src_addr_host    = 0;
        uint32_t src_addr_network = 0;
        uint8_t *source_base      = state->packet_bytes + ((size_t) source_index * bytes_per_source);

        packetgeneratorResolveSourceAddress(state, source_index, &src_addr_host, &src_addr_network);

        for (uint32_t repeat = 0; repeat < state->packets_per_ip; ++repeat)
        {
            uint8_t *repeat_base = source_base + ((size_t) repeat * state->bytes_per_source_repeat);

            for (uint32_t i = 0; i < protocol_count; ++i)
            {
                packetgeneratorBuildPacketForProtocol(state,
                                                      repeat_base + state->packet_offsets[i],
                                                      src_addr_host,
                                                      src_addr_network,
                                                      all ? (uint8_t) i : native_protocol);
            }
            // Ping6 duplicate detection excludes addresses. Continue the sequence across sources.
            const uint16_t sequence = (uint16_t) (source_index * state->packets_per_ip + repeat + 1U);
            const uint8_t *native   = repeat_base + state->packet_offsets[all ? IP_PROTO_ICMP : 0];
            for (uint32_t i = 0; i < variant_count; ++i)
            {
                const uint32_t index = protocol_count + i;
                sbufReset(scratch);
                sbufAppendBytesInPlace(scratch, native, native_length);
                if (! packetgeneratorEncodePing(scratch, &kPingVariants[i], sequence) ||
                    sbufGetLength(scratch) != state->packet_offsets[index + 1] - state->packet_offsets[index])
                {
                    LOGF("PacketGenerator: failed to build Ping variant %u", (unsigned) i);
                    sbufDestroy(scratch);
                    startupFailureRecord(1);
                    return;
                }
                memoryCopy(repeat_base + state->packet_offsets[index], sbufGetRawPtr(scratch), sbufGetLength(scratch));
            }
        }
    }
    if (scratch != NULL)
        sbufDestroy(scratch);

    state->workers_count = chain->workers_count;
    state->workers        = memoryAllocateZero(sizeof(*state->workers) * state->workers_count);
    state->active_workers = state->workers_count;

    uint64_t       start_index = 0;
    const uint64_t base_count  = state->total_packets / state->workers_count;
    const uint64_t extra       = state->total_packets % state->workers_count;

    for (wid_t wi = 0; wi < state->workers_count; ++wi)
    {
        const uint64_t               assigned = base_count + ((wi < extra) ? 1ULL : 0ULL);
        packetgenerator_worker_state_t *slot     = &state->workers[wi];

        slot->tunnel             = t;
        slot->wid                = wi;
        slot->packet_index_begin = start_index;
        slot->packet_index_end   = start_index + assigned;
        slot->next_packet_index  = start_index;

        start_index += assigned;
    }

    LOGI("PacketGenerator: prepared %llu IPv4 packets (%llu bytes) across %u workers for %u ms",
         (unsigned long long) state->total_packets,
         (unsigned long long) state->total_packet_bytes,
         (unsigned int) state->workers_count,
         (unsigned int) state->duration_ms);
}

void packetgeneratorStartWorker(void *worker_ptr, void *arg1, void *arg2, void *arg3)
{
    worker_t                    *worker = worker_ptr;
    tunnel_t                    *t      = arg1;
    packetgenerator_tstate_t       *state  = tunnelGetState(t);
    packetgenerator_worker_state_t *slot   = &state->workers[worker->wid];

    discard arg2;
    discard arg3;

    if (UNLIKELY(slot->stopped))
    {
        return;
    }

    slot->line              = tunnelchainCheckedPacketLine(tunnelGetChain(t), worker->wid, kPacketLineRequired);
    slot->next_packet_index = slot->packet_index_begin;
    packetgeneratorSendReadyPackets(slot);
}

void packetgeneratorWorkerTimerCallback(wtimer_t *timer)
{
    packetgenerator_worker_state_t *slot = weventGetUserdata(timer);
    assert(slot != NULL && slot->timer == timer && ! slot->stopped);

    packetgeneratorSendReadyPackets(slot);
}
