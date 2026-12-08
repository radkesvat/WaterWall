#include "structure.h"

#include "loggers/network_logger.h"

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

static void packetcounterSourceTotals(const packetcounter_tstate_t *state, uint64_t source_index,
                                      uint64_t *received_out, uint64_t *lost_out)
{
    uint64_t received = 0;
    uint64_t lost     = 0;

    for (uint16_t slot = 0; slot < state->protocol_count; ++slot)
    {
        const uint64_t count = state->received_counts[source_index * state->protocol_count + slot];
        received += count;
        if (count < state->expected_packets_per_ip)
        {
            lost += (uint64_t) state->expected_packets_per_ip - count;
        }
    }

    *received_out = received;
    *lost_out     = lost;
}

static bool packetcounterWriteReport(tunnel_t *t)
{
    packetcounter_tstate_t  *state = tunnelGetState(t);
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

    uint64_t index = 0;
    for (uint32_t ri = 0; ri < state->source_range_count; ++ri)
    {
        const packetcounter_source_range_t *range = &state->source_ranges[ri];

        for (uint64_t i = 0; i < range->count; ++i)
        {
            const uint64_t source_index = index++;
            uint64_t       received;
            uint64_t       lost;
            packetcounterSourceTotals(state, source_index, &received, &lost);

            total_received += received;
            total_lost += lost;
        }
    }

    state->total_received_packets = total_received;
    state->total_lost_packets     = total_lost;

    bool ok = true;
    ok      = ok && packetcounterWriteFormat(file, "PacketCounter report\n");
    ok      = ok && packetcounterWriteFormat(file, "output-file: %s\n", state->output_file);
    ok      = ok && packetcounterWriteFormat(file, "source-ip-count: %llu\n", (unsigned long long) state->source_count);
    ok      = ok &&
         packetcounterWriteFormat(file, "expected-packets-per-ip: %u\n", (unsigned int) state->expected_packets_per_ip);
    ok = ok && packetcounterWriteFormat(file, "selected-protocol-count: %u\n", (unsigned int) state->protocol_count);
    ok = ok && packetcounterWriteFormat(
                   file, "expected-total-packets: %llu\n", (unsigned long long) state->total_expected_packets);
    ok = ok && packetcounterWriteFormat(
                   file, "received-total-packets: %llu\n", (unsigned long long) state->total_received_packets);
    ok = ok &&
         packetcounterWriteFormat(file, "lost-total-packets: %llu\n", (unsigned long long) state->total_lost_packets);
    ok = ok &&
         packetcounterWriteFormat(file, "unexpected-packets: %llu\n", (unsigned long long) state->unexpected_packets);
    ok = ok && packetcounterWriteFormat(
                   file, "\nsource-ip | protocol-number | expected | received | lost | loss-percent | histogram\n");

    index = 0;
    for (uint32_t ri = 0; ok && ri < state->source_range_count; ++ri)
    {
        const packetcounter_source_range_t *range = &state->source_ranges[ri];

        for (uint64_t i = 0; ok && i < range->count; ++i)
        {
            const uint64_t source_index = index++;
            uint64_t       received;
            uint64_t       lost;
            packetcounterSourceTotals(state, source_index, &received, &lost);
            const uint64_t expected     = (uint64_t) state->expected_packets_per_ip * state->protocol_count;
            const double   loss_percent = (expected > 0) ? ((double) lost * 100.0 / (double) expected) : 0.0;
            char           ipbuf[32];
            char           bar[kPacketCounterHistogramWidth + 1U];

            packetcounterFormatIpv4(ipbuf, sizeof(ipbuf), range->base_host + (uint32_t) i);
            packetcounterBuildHistogramBar(bar, sizeof(bar), expected, received);

            ok = packetcounterWriteFormat(file,
                                          "%s | total | %llu | %llu | %llu | %.2f%% | [%s]\n",
                                          ipbuf,
                                          (unsigned long long) expected,
                                          (unsigned long long) received,
                                          (unsigned long long) lost,
                                          loss_percent,
                                          bar);

            for (uint16_t slot = 0; ok && slot < state->protocol_count; ++slot)
            {
                const uint64_t protocol_received = state->received_counts[source_index * state->protocol_count + slot];
                const uint64_t protocol_expected = state->expected_packets_per_ip;
                const uint64_t protocol_lost =
                    (protocol_received < protocol_expected) ? (protocol_expected - protocol_received) : 0ULL;
                const double protocol_loss_percent = (double) protocol_lost * 100.0 / (double) protocol_expected;
                packetcounterBuildHistogramBar(bar, sizeof(bar), protocol_expected, protocol_received);
                ok = packetcounterWriteFormat(file,
                                              "%s | %u | %llu | %llu | %llu | %.2f%% | [%s]\n",
                                              ipbuf,
                                              (unsigned int) state->protocol_numbers[slot],
                                              (unsigned long long) protocol_expected,
                                              (unsigned long long) protocol_received,
                                              (unsigned long long) protocol_lost,
                                              protocol_loss_percent,
                                              bar);
            }
        }
    }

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

    state->workers_count = chain->workers_count;

    const uint64_t expected_per_source = (uint64_t) state->expected_packets_per_ip * state->protocol_count;
    if (state->source_count > (UINT64_MAX / expected_per_source))
    {
        LOGF("PacketCounter: total expected packet count would overflow");
        startupFailureRecord(1);
        return;
    }

    if (state->source_count > (SIZE_MAX / sizeof(uint64_t) / state->protocol_count))
    {
        LOGF("PacketCounter: expected source count exceeds addressable memory");
        startupFailureRecord(1);
        return;
    }

    state->received_counts =
        memoryAllocateZero((size_t) state->source_count * state->protocol_count * sizeof(uint64_t));
    state->total_expected_packets = state->source_count * expected_per_source;
    state->report_written         = false;
    state->report_in_progress     = false;
}

void packetcounterHandlePacket(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    packetcounter_tstate_t  *state         = tunnelGetState(t);
    bool                     match         = false;
    uint64_t                 source_index  = 0;
    uint16_t                 protocol_slot = 0;

    if (sbufGetLength(buf) >= sizeof(struct ip_hdr))
    {
        const uint8_t *raw = sbufGetRawPtr(buf);
        if ((raw[0] >> 4U) == 4U)
        {
            const struct ip_hdr *ipheader = (const struct ip_hdr *) raw;
            protocol_slot                 = state->protocol_slots[IPH_PROTO(ipheader)];
            match = protocol_slot != 0 && packetcounterResolveSourceIndex(state, ipheader->src.addr, &source_index);
        }
    }

    mutexLock(&state->state_mutex);
    if (! state->report_written)
    {
        if (match)
        {
            state->received_counts[source_index * state->protocol_count + (protocol_slot - 1U)] += 1ULL;
            state->total_received_packets += 1ULL;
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
    packetcounter_tstate_t  *state        = tunnelGetState(t);
    bool                     should_write = false;

    if (state->received_counts == NULL)
    {
        return;
    }

    mutexLock(&state->state_mutex);
    if (! state->report_written)
    {
        state->report_written     = true;
        state->report_in_progress = true;
        should_write              = true;
    }
    mutexUnlock(&state->state_mutex);

    if (! should_write)
    {
        return;
    }

    const bool write_ok = packetcounterWriteReport(t);

    mutexLock(&state->state_mutex);
    state->report_in_progress = false;
    mutexUnlock(&state->state_mutex);

    if (! write_ok)
    {
        LOGF("PacketCounter: failed to write report to \"%s\"", state->output_file);
        // Category B: report_in_progress is cleared and state_mutex is released
        // above, so this thread owns nothing that shutdown needs.
        if (! requestProgramShutdown(1))
        {
            abortProgramNow(1);
        }
        return;
    }

    LOGI("PacketCounter: wrote packet analysis report to \"%s\"", state->output_file);

    if (terminate_after_write)
    {
        /*
         * Category A (expected successful completion). The report is fully
         * written and closed before the request, and this runs on whichever
         * worker observed the last packet - which is exactly the case that used
         * to _Exit() off-main and skip route/DNS/iptables cleanup.
         */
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
