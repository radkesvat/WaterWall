#include "structure.h"

#include "PingCommon/ping_variants.h"
#include "loggers/network_logger.h"
#include "lwip/prot/tcp.h"
#include "lwip/prot/udp.h"

enum
{
    kPacketCounterFileBufferSize = 4096
};

static void packetcounterFormatIpv4(char *dest, size_t size, uint32_t host_addr)
{
    stringNPrintf(dest,
                  size,
                  "%u.%u.%u.%u",
                  (host_addr >> 24U) & 0xFFU,
                  (host_addr >> 16U) & 0xFFU,
                  (host_addr >> 8U) & 0xFFU,
                  host_addr & 0xFFU);
}

static bool packetcounterWriteFormat(FILE *file, const char *fmt, ...)
{
    va_list args;

    va_start(args, fmt);
    const int written = vfprintf(file, fmt, args);
    const int error   = written < 0 ? errno : 0;
    va_end(args);

    if (written < 0)
        LOGE("PacketCounter: report write failed (errno=%d)", error);

    return written >= 0;
}

static bool packetcounterResolveSourceIndex(const packetcounter_tstate_t *state, uint32_t src_addr_network,
                                            uint64_t *source_index_out)
{
    const uint32_t src_addr_host = lwip_ntohl(src_addr_network);
    uint64_t       offset        = 0;

    for (uint32_t ri = 0; ri < state->source_range_count; ++ri)
    {
        const packetcounter_source_range_t  *range     = &state->source_ranges[ri];
        const uint64_t                       range_end = (uint64_t) range->base_host + range->count;

        if ((uint64_t) src_addr_host >= (uint64_t) range->base_host && (uint64_t) src_addr_host < range_end)
        {
            *source_index_out = offset + ((uint64_t) src_addr_host - (uint64_t) range->base_host);
            return true;
        }

        offset += range->count;
    }

    return false;
}

static void packetcounterBuildHistogramBar(char *bar, size_t bar_size, uint64_t expected, uint64_t received)
{
    if (bar_size == 0)
    {
        return;
    }

    const size_t width =
        (kPacketCounterHistogramWidth < (bar_size - 1U)) ? kPacketCounterHistogramWidth : (bar_size - 1U);
    size_t filled = 0;

    if (width == 0)
    {
        bar[0] = '\0';
        return;
    }

    if (expected > 0)
    {
        filled = (received >= expected) ? width : (size_t) ((received * width) / expected);
    }
    else
    {
        filled = (received > 0) ? width : 0;
    }

    if (filled > width)
    {
        filled = width;
    }

    for (size_t i = 0; i < width; ++i)
    {
        bar[i] = (i < filled) ? '#' : '-';
    }
    bar[width] = '\0';
}

// The store has one independent counter per base protocol and per enabled
// variant. Group them by outer protocol only after computing each shortfall.
static uint16_t packetcounterSlotsPerSource(const packetcounter_tstate_t *state)
{
    return state->base_protocol_count + (state->include_ping_variants ? ARRAY_SIZE(kPingVariants) : 0U);
}

typedef struct packetcounter_totals_s
{
    uint64_t expected;
    uint64_t received;
    uint64_t lost;
} packetcounter_totals_t;

static packetcounter_totals_t packetcounterSourceTotals(const packetcounter_tstate_t *state, uint64_t source_index,
                                                        packetcounter_totals_t *by_protocol)
{
    const uint16_t         slots    = packetcounterSlotsPerSource(state);
    const uint64_t         expected = state->expected_packets_per_ip;
    const uint64_t        *counts   = state->received_counts + source_index * slots;
    packetcounter_totals_t total    = {.expected = expected * slots};
    if (by_protocol)
        memoryZero(by_protocol, state->protocol_count * sizeof(*by_protocol));

    for (uint16_t slot = 0; slot < slots; ++slot)
    {
        const uint64_t received = counts[slot];
        const uint64_t lost     = received < expected ? expected - received : 0;
        total.received += received;
        total.lost += lost;
        if (by_protocol)
        {
            uint16_t index = slot;
            if (slot >= state->base_protocol_count)
            {
                const uint8_t protocol = kPingVariants[slot - state->base_protocol_count].protocol;
                index                  = state->protocol_slots[protocol] - 1U;
            }
            by_protocol[index].expected += expected;
            by_protocol[index].received += received;
            by_protocol[index].lost += lost;
        }
    }
    return total;
}

static bool packetcounterWritePingVariants(FILE *file, const packetcounter_tstate_t *state)
{
    if (! packetcounterWriteFormat(file, "\nsource-ip | protocol-number | ping-variant | expected | received | lost\n"))
        return false;

    const uint64_t expected = state->expected_packets_per_ip;
    const uint16_t slots    = packetcounterSlotsPerSource(state);
    uint64_t       source   = 0;
    for (uint32_t ri = 0; ri < state->source_range_count; ++ri)
    {
        const packetcounter_source_range_t *range = &state->source_ranges[ri];
        for (uint64_t i = 0; i < range->count; ++i, ++source)
        {
            char ipbuf[32];
            packetcounterFormatIpv4(ipbuf, sizeof(ipbuf), range->base_host + (uint32_t) i);
            const uint64_t *variants = state->received_counts + source * slots + state->base_protocol_count;
            for (size_t j = 0; j < ARRAY_SIZE(kPingVariants); ++j)
            {
                const uint64_t received = variants[j];
                if (! packetcounterWriteFormat(file,
                                               "%s | %u | %s | %" PRIu64 " | %" PRIu64 " | %" PRIu64 "\n",
                                               ipbuf,
                                               (unsigned) kPingVariants[j].protocol,
                                               kPingVariants[j].name,
                                               expected,
                                               received,
                                               received < expected ? expected - received : 0))
                    return false;
            }
        }
    }
    return true;
}

static bool packetcounterWriteReport(const packetcounter_tstate_t *state)
{
    char                     file_buffer[kPacketCounterFileBufferSize];
    FILE                    *file = fopen(state->output_file, "wb");

    if (file == NULL)
    {
        const int error = errno;
        LOGE("PacketCounter: report open failed (errno=%d)", error);
        return false;
    }

    setvbuf(file, file_buffer, _IOFBF, sizeof(file_buffer));

    uint64_t total_received = 0;
    uint64_t total_lost     = 0;

    for (uint64_t source_index = 0; source_index < state->source_count; ++source_index)
    {
        const packetcounter_totals_t total = packetcounterSourceTotals(state, source_index, NULL);
        total_received += total.received;
        total_lost += total.lost;
    }

    bool ok = true;
    ok      = ok && packetcounterWriteFormat(file, "PacketCounter report\n");
    ok      = ok && packetcounterWriteFormat(file, "output-file: %s\n", state->output_file);
    ok      = ok && packetcounterWriteFormat(file, "source-ip-count: %llu\n", (unsigned long long) state->source_count);
    ok      = ok &&
         packetcounterWriteFormat(file, "expected-packets-per-ip: %u\n", (unsigned int) state->expected_packets_per_ip);
    ok = ok && packetcounterWriteFormat(file, "selected-protocol-count: %u\n", (unsigned int) state->protocol_count);
    ok = ok && packetcounterWriteFormat(
                   file, "expected-total-packets: %llu\n", (unsigned long long) state->total_expected_packets);
    ok = ok && packetcounterWriteFormat(file, "received-total-packets: %llu\n", (unsigned long long) total_received);
    ok = ok && packetcounterWriteFormat(file, "lost-total-packets: %llu\n", (unsigned long long) total_lost);
    ok = ok &&
         packetcounterWriteFormat(file, "unexpected-packets: %llu\n", (unsigned long long) state->unexpected_packets);
    ok = ok && packetcounterWriteFormat(
                   file, "\nsource-ip | protocol-number | expected | received | lost | loss-percent | histogram\n");

    uint64_t index = 0;
    for (uint32_t ri = 0; ok && ri < state->source_range_count; ++ri)
    {
        const packetcounter_source_range_t *range = &state->source_ranges[ri];

        for (uint64_t i = 0; ok && i < range->count; ++i)
        {
            packetcounter_totals_t       by_protocol[256];
            const packetcounter_totals_t total        = packetcounterSourceTotals(state, index++, by_protocol);
            const double                 loss_percent = (double) total.lost * 100.0 / (double) total.expected;
            char           ipbuf[32];
            char           bar[kPacketCounterHistogramWidth + 1U];

            packetcounterFormatIpv4(ipbuf, sizeof(ipbuf), range->base_host + (uint32_t) i);
            packetcounterBuildHistogramBar(bar, sizeof(bar), total.expected, total.received);

            ok = packetcounterWriteFormat(file,
                                          "%s | total | %llu | %llu | %llu | %.2f%% | [%s]\n",
                                          ipbuf,
                                          (unsigned long long) total.expected,
                                          (unsigned long long) total.received,
                                          (unsigned long long) total.lost,
                                          loss_percent,
                                          bar);

            for (uint16_t slot = 0; ok && slot < state->protocol_count; ++slot)
            {
                const packetcounter_totals_t row                   = by_protocol[slot];
                const double                 protocol_loss_percent = (double) row.lost * 100.0 / (double) row.expected;
                packetcounterBuildHistogramBar(bar, sizeof(bar), row.expected, row.received);
                ok = packetcounterWriteFormat(file,
                                              "%s | %u | %llu | %llu | %llu | %.2f%% | [%s]\n",
                                              ipbuf,
                                              (unsigned int) state->protocol_numbers[slot],
                                              (unsigned long long) row.expected,
                                              (unsigned long long) row.received,
                                              (unsigned long long) row.lost,
                                              protocol_loss_percent,
                                              bar);
            }
        }
    }

    if (state->include_ping_variants)
        ok = ok && packetcounterWritePingVariants(file, state);

    ok = ok && packetcounterWriteFormat(file, "\nsummary\n");
    ok = ok && packetcounterWriteFormat(file, "received-total-packets: %llu\n", (unsigned long long) total_received);
    ok = ok && packetcounterWriteFormat(file, "lost-total-packets: %llu\n", (unsigned long long) total_lost);
    ok = ok && packetcounterWriteFormat(
                   file, "expected-total-packets: %llu\n", (unsigned long long) state->total_expected_packets);

    if (fclose(file) != 0)
    {
        const int error = errno;
        LOGE("PacketCounter: report close or buffered flush failed (errno=%d)", error);
        ok = false;
    }
    return ok;
}

void packetcounterPrepareRuntime(tunnel_t *t)
{
    packetcounter_tstate_t  *state = tunnelGetState(t);
    tunnel_chain_t          *chain = tunnelGetChain(t);

    if (t->prev == NULL && t->next == NULL)
    {
        LOGF("PacketCounter: must have a previous or next tunnel to receive packets from");
        startupFailureRecord(1);
        return;
    }

    if (chain == NULL || chain->workers_count == 0)
    {
        LOGF("PacketCounter: the chain has zero workers");
        startupFailureRecord(1);
        return;
    }

    state->base_protocol_count = state->protocol_count;
    if (state->include_ping_variants)
    {
        // Append previously unselected protocols for reporting. Only a matching
        // variant may be credited on one of these implicit protocols.
        for (size_t i = 0; i < ARRAY_SIZE(kPingVariants); ++i)
        {
            const uint8_t protocol = kPingVariants[i].protocol;
            if (state->protocol_slots[protocol] == 0)
            {
                state->protocol_numbers[state->protocol_count] = protocol;
                state->protocol_slots[protocol]                = ++state->protocol_count;
            }
        }
    }
    const uint16_t slots               = packetcounterSlotsPerSource(state);
    const uint64_t expected_per_source = (uint64_t) state->expected_packets_per_ip * slots;
    if (state->source_count > (UINT64_MAX / expected_per_source))
    {
        LOGF("PacketCounter: total expected packet count would overflow");
        startupFailureRecord(1);
        return;
    }

    if (state->source_count > (SIZE_MAX / sizeof(uint64_t) / slots))
    {
        LOGF("PacketCounter: expected source count exceeds addressable memory");
        startupFailureRecord(1);
        return;
    }

    state->received_counts        = memoryAllocateZero((size_t) state->source_count * slots * sizeof(uint64_t));
    state->total_expected_packets = state->source_count * expected_per_source;
}

// Return the one-based variant number, or zero to apply the base protocol rules.
static uint16_t packetcounterPingVariant(const uint8_t *bytes, const ipv4_packet_view_t *packet)
{
    const uint8_t protocol = packet->protocol;
    if (packet->fragmented ||
        (protocol != IP_PROTO_ICMP && protocol != kPing6WireProtocol && protocol != kPing6WireIpv6InIpv4Protocol))
        return 0;

    // The generator wraps one header-only TCP, UDP or ICMP packet. Check this
    // even for Ping6 replies, whose normal decoder permits arbitrary Echo data.
    const uint16_t overhead = pingvariantOverhead(protocol);
    if (packet->transport_length < overhead)
        return 0;
    const bool     ping4       = protocol == IP_PROTO_ICMP;
    const bool     nested      = protocol == kPing6WireIpv6InIpv4Protocol;
    const uint8_t *echo        = bytes + packet->transport_offset + (nested ? kPing6WireIpv6HeaderLength : 0);
    const uint8_t *trailer     = bytes + packet->ip_total_length - (ping4 ? kPingIpv4TrailerLength : 1);
    const uint16_t body_length = packet->transport_length - overhead;
    const uint8_t  native      = trailer[0];
    if (! ((native == IP_PROTO_ICMP && body_length == sizeof(struct icmp_echo_hdr)) ||
           (native == IP_PROTO_UDP && body_length == sizeof(struct udp_hdr)) ||
           (native == IP_PROTO_TCP && body_length == sizeof(struct tcp_hdr))) ||
        ! pingwireNativeShape(trailer - body_length, body_length, native))
        return 0;

    bool checksum_valid;
    if (ping4)
    {
        if (trailer[1] != kPingIpv4Client)
            return 0;
        checksum_valid = calcGenericChecksum(echo, packet->transport_length, 0) == 0;
    }
    else
    {
        const ping6_wire_config_t receiver = pingvariantPing6Config(nested, true);
        if (! ping6wireObserveEcho(bytes, packet->ip_total_length, &receiver, &checksum_valid))
            return 0;
    }

    for (uint16_t i = 0; i < ARRAY_SIZE(kPingVariants); ++i)
    {
        const ping_variant_t *variant = &kPingVariants[i];
        if (variant->protocol == protocol && variant->type == echo[0] && variant->code == echo[1] &&
            variant->bad_checksum == ! checksum_valid)
            return i + 1U;
    }
    return 0;
}

void packetcounterHandlePacket(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    packetcounter_tstate_t  *state         = tunnelGetState(t);
    bool                     match         = false;
    uint64_t                 source_index  = 0;
    uint16_t                 slot          = 0;

    ipv4_packet_view_t packet;
    if (ipv4packetviewParseExact(sbufGetRawPtr(buf), sbufGetLength(buf), &packet))
    {
        slot  = state->protocol_slots[packet.protocol];
        match = slot != 0 && packetcounterResolveSourceIndex(state, packet.source_address, &source_index);
        if (match && state->include_ping_variants)
        {
            const uint16_t variant = packetcounterPingVariant(sbufGetRawPtr(buf), &packet);
            if (variant != 0)
                slot = state->base_protocol_count + variant;
            else
                match = slot <= state->base_protocol_count;
        }
    }

    mutexLock(&state->state_mutex);
    if (! state->report_started)
    {
        if (match)
        {
            state->received_counts[source_index * packetcounterSlotsPerSource(state) + (slot - 1U)] += 1ULL;
        }
        else
        {
            state->unexpected_packets += 1ULL;
        }
    }
    mutexUnlock(&state->state_mutex);

    lineReuseBuffer(l, buf);
}

void packetcounterFinalizeReport(tunnel_t *t, bool terminate_after_write)
{
    packetcounter_tstate_t *state = tunnelGetState(t);

    if (state->received_counts == NULL)
    {
        return;
    }

    // Freeze all workers' counters before writing the report outside the mutex.
    mutexLock(&state->state_mutex);
    if (state->report_started)
    {
        mutexUnlock(&state->state_mutex);
        return;
    }
    state->report_started = true;
    mutexUnlock(&state->state_mutex);

    if (! packetcounterWriteReport(state))
    {
        LOGF("PacketCounter: failed to write report to \"%s\"", state->output_file);
        if (! requestProgramShutdown(1))
        {
            abortProgramNow(1);
        }
        return;
    }

    LOGI("PacketCounter: wrote packet analysis report to \"%s\"", state->output_file);

    if (terminate_after_write)
    {
        // The worker-0 timer requests shutdown only after the file has been closed.
        if (! requestProgramShutdown(0))
        {
            LOGF("PacketCounter: report written, but orderly shutdown unavailable");
            abortProgramNow(1);
        }
        return;
    }
}

void packetcounterReportTimerTask(void *worker, void *arg1, void *arg2, void *arg3)
{
    discard worker;
    discard arg2;
    discard arg3;

    packetcounterFinalizeReport((tunnel_t *) arg1, true);
}
