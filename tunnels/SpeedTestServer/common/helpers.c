#include "structure.h"
#include "tunnel_admission.h"

#include "loggers/network_logger.h"

static void speedtestserverWriteU16(uint8_t *ptr, uint16_t value)
{
    const uint16_t be = lwip_htons(value);
    memoryCopy(ptr, &be, sizeof(be));
}

static void speedtestserverWriteU32(uint8_t *ptr, uint32_t value)
{
    const uint32_t be = lwip_htonl(value);
    memoryCopy(ptr, &be, sizeof(be));
}

static void speedtestserverWriteU64(uint8_t *ptr, uint64_t value)
{
    const uint64_t be = htonll(value);
    memoryCopy(ptr, &be, sizeof(be));
}

static uint16_t speedtestserverReadU16(const uint8_t *ptr)
{
    uint16_t value;
    memoryCopy(&value, ptr, sizeof(value));
    return lwip_ntohs(value);
}

static uint32_t speedtestserverReadU32(const uint8_t *ptr)
{
    uint32_t value;
    memoryCopy(&value, ptr, sizeof(value));
    return lwip_ntohl(value);
}

static uint64_t speedtestserverReadU64(const uint8_t *ptr)
{
    uint64_t value;
    memoryCopy(&value, ptr, sizeof(value));
    return ntohll(value);
}

uint64_t speedtestserverNowMs(void)
{
    return getHRTimeUs() / 1000U;
}

uint64_t speedtestserverNowUs(void)
{
    return getHRTimeUs();
}

uint16_t speedtestserverBaseFlags(const speedtestserver_lstate_t *ls)
{
    uint16_t flags = 0;

    if (ls->upload)
    {
        flags |= kSpeedTestServerFlagUpload;
    }
    if (ls->download)
    {
        flags |= kSpeedTestServerFlagDownload;
    }
    flags |= (ls->mode == kSpeedTestServerModeUdp) ? kSpeedTestServerFlagUdp : kSpeedTestServerFlagTcp;
    if (ls->json_summary)
    {
        flags |= kSpeedTestServerFlagJson;
    }
    if (ls->verify_payload)
    {
        flags |= kSpeedTestServerFlagVerifyPayload;
    }
    return flags;
}

void speedtestserverFormatBytes(uint64_t bytes, char *out, size_t out_len)
{
    static const char *units[] = {"Bytes", "KBytes", "MBytes", "GBytes", "TBytes"};
    double             value   = (double) bytes;
    size_t             unit    = 0;

    while (value >= 1024.0 && unit + 1U < (sizeof(units) / sizeof(units[0])))
    {
        value /= 1024.0;
        unit += 1U;
    }

    stringNPrintf(out, out_len, "%.2f %s", value, units[unit]);
}

void speedtestserverFormatBitrate(double bits_per_sec, char *out, size_t out_len)
{
    static const char *units[] = {"bits/sec", "Kbits/sec", "Mbits/sec", "Gbits/sec", "Tbits/sec"};
    double             value   = bits_per_sec;
    size_t             unit    = 0;

    while (value >= 1000.0 && unit + 1U < (sizeof(units) / sizeof(units[0])))
    {
        value /= 1000.0;
        unit += 1U;
    }

    stringNPrintf(out, out_len, "%.2f %s", value, units[unit]);
}

bool speedtestserverLogsEnabled(tunnel_t *t)
{
    speedtestserver_tstate_t *state = tunnelGetState(t);
    return ! state->quiet;
}

void speedtestserverWriteHeader(uint8_t *ptr, uint8_t type, uint16_t flags, uint32_t stream_id, uint32_t payload_len,
                                uint64_t sequence, uint64_t timestamp_us, uint64_t aux1, uint64_t aux2)
{
    speedtestserverWriteU32(ptr + 0, kSpeedTestServerMagic);
    ptr[4] = kSpeedTestServerProtocolVersion;
    ptr[5] = type;
    speedtestserverWriteU16(ptr + 6, flags);
    speedtestserverWriteU32(ptr + 8, stream_id);
    speedtestserverWriteU32(ptr + 12, payload_len);
    speedtestserverWriteU64(ptr + 16, sequence);
    speedtestserverWriteU64(ptr + 24, timestamp_us);
    speedtestserverWriteU64(ptr + 32, aux1);
    speedtestserverWriteU64(ptr + 40, aux2);
}

bool speedtestserverReadHeader(const uint8_t *ptr, size_t len, speedtestserver_frame_t *frame)
{
    if (len < kSpeedTestServerFrameHeaderSize || speedtestserverReadU32(ptr + 0) != kSpeedTestServerMagic)
    {
        return false;
    }

    frame->version      = ptr[4];
    frame->type         = ptr[5];
    frame->flags        = speedtestserverReadU16(ptr + 6);
    frame->stream_id    = speedtestserverReadU32(ptr + 8);
    frame->payload_len  = speedtestserverReadU32(ptr + 12);
    frame->sequence     = speedtestserverReadU64(ptr + 16);
    frame->timestamp_us = speedtestserverReadU64(ptr + 24);
    frame->aux1         = speedtestserverReadU64(ptr + 32);
    frame->aux2         = speedtestserverReadU64(ptr + 40);
    frame->payload      = ptr + kSpeedTestServerFrameHeaderSize;

    if (frame->version != kSpeedTestServerProtocolVersion)
    {
        return false;
    }

    if (frame->payload_len > UINT32_MAX - kSpeedTestServerFrameHeaderSize)
    {
        return false;
    }

    return true;
}

static bool speedtestserverFramePayloadLengthValid(tunnel_t *t, line_t *l, const speedtestserver_frame_t *frame)
{
    speedtestserver_lstate_t *ls = lineGetState(l, t);

    switch (frame->type)
    {
    case kSpeedTestServerFrameHello:
        return frame->payload_len == kSpeedTestServerHelloSize;
    case kSpeedTestServerFrameData:
        return ls->hello_received && ls->upload && frame->payload_len > 0 && frame->payload_len <= ls->payload_size;
    case kSpeedTestServerFrameEnd:
        return ls->hello_received && ls->upload && frame->payload_len == 0;
    default:
        return false;
    }
}

static bool speedtestserverShouldIgnoreDuplicateUdpEnd(tunnel_t *t, line_t *l, const speedtestserver_frame_t *frame)
{
    speedtestserver_lstate_t *ls = lineGetState(l, t);

    if (frame->type != kSpeedTestServerFrameEnd || frame->payload_len != 0 ||
        (frame->flags & kSpeedTestServerFlagUdp) == 0)
    {
        return false;
    }

    return ! ls->hello_received || (ls->mode == kSpeedTestServerModeUdp && ls->receiver_finished);
}

static sbuf_t *speedtestserverAllocBuffer(line_t *l, uint32_t len)
{
    buffer_pool_t *pool = lineGetBufferPool(l);
    sbuf_t        *buf;

    if (len <= bufferpoolGetSmallBufferSize(pool))
    {
        buf = bufferpoolGetSmallBuffer(pool);
    }
    else if (len <= bufferpoolGetLargeBufferSize(pool))
    {
        buf = bufferpoolGetLargeBuffer(pool);
    }
    else
    {
        buf = sbufCreateWithPadding(len, bufferpoolGetLargeBufferPadding(pool));
    }

    assert(sbufGetWritableCapacity(buf) >= len);
    sbufSetLength(buf, len);
    return buf;
}

static sbuf_t *speedtestserverCreateFrame(tunnel_t *t, line_t *l, uint8_t type, uint16_t flags, uint32_t stream_id,
                                          uint64_t sequence, uint32_t payload_len, uint64_t timestamp_us, uint64_t aux1,
                                          uint64_t aux2)
{
    discard t;
    /* DATA sizes are validated in settings/HELLO; control bodies are fixed and smaller. */
    assert(payload_len <= kSpeedTestServerMaxPayloadSize);

    sbuf_t *buf = speedtestserverAllocBuffer(l, kSpeedTestServerFrameHeaderSize + payload_len);
    speedtestserverWriteHeader(
        sbufGetMutablePtr(buf), type, flags, stream_id, payload_len, sequence, timestamp_us, aux1, aux2);
    return buf;
}

void speedtestserverFillPattern(uint8_t *ptr, uint32_t len, uint32_t stream_id, uint64_t sequence, uint16_t flags)
{
    const uint32_t direction_salt = (flags & kSpeedTestServerFlagDownload) ? 0xA5A55A5AU : 0x5A5AA5A5U;
    uint32_t seed = (uint32_t) sequence ^ (uint32_t) (sequence >> 32U) ^ (stream_id * 0x45D9F3BU) ^ direction_salt;

    for (uint32_t i = 0; i < len; ++i)
    {
        uint32_t value = seed + i;
        value ^= value >> 13U;
        value *= 0x85EBCA6BU;
        value ^= value >> 16U;
        ptr[i] = (uint8_t) value;
    }
}

bool speedtestserverVerifyPattern(const uint8_t *ptr, uint32_t len, uint32_t stream_id, uint64_t sequence,
                                  uint16_t flags)
{
    const uint32_t direction_salt = (flags & kSpeedTestServerFlagDownload) ? 0xA5A55A5AU : 0x5A5AA5A5U;
    uint32_t seed = (uint32_t) sequence ^ (uint32_t) (sequence >> 32U) ^ (stream_id * 0x45D9F3BU) ^ direction_salt;

    for (uint32_t i = 0; i < len; ++i)
    {
        uint32_t value = seed + i;
        value ^= value >> 13U;
        value *= 0x85EBCA6BU;
        value ^= value >> 16U;
        if (ptr[i] != (uint8_t) value)
        {
            return false;
        }
    }
    return true;
}

static bool speedtestserverReadHelloPayload(speedtestserver_lstate_t *ls, const speedtestserver_frame_t *frame)
{
    assert(frame->payload_len == kSpeedTestServerHelloSize);

    ls->duration_ms          = speedtestserverReadU32(frame->payload + 0);
    ls->warmup_ms            = speedtestserverReadU32(frame->payload + 4);
    ls->report_interval_ms   = speedtestserverReadU32(frame->payload + 8);
    ls->payload_size         = speedtestserverReadU32(frame->payload + 12);
    ls->target_bandwidth_bps = speedtestserverReadU64(frame->payload + 16);
    ls->total_streams        = speedtestserverReadU32(frame->payload + 24);
    ls->stream_id            = speedtestserverReadU32(frame->payload + 28);

    return ls->duration_ms > 0 && ls->report_interval_ms > 0 && ls->payload_size > 0 &&
           ls->payload_size <= kSpeedTestServerMaxPayloadSize && ls->total_streams > 0;
}

static void speedtestserverWriteReportPayload(uint8_t *ptr, const speedtestserver_stats_t *stats, uint64_t duration_us)
{
    speedtestserverWriteU64(ptr + 0, stats->bytes);
    speedtestserverWriteU64(ptr + 8, stats->packets);
    speedtestserverWriteU64(ptr + 16, stats->valid_packets);
    speedtestserverWriteU64(ptr + 24, stats->lost_packets);
    speedtestserverWriteU64(ptr + 32, stats->duplicate_packets);
    speedtestserverWriteU64(ptr + 40, stats->out_of_order_packets);
    speedtestserverWriteU64(ptr + 48, stats->validation_errors);
    speedtestserverWriteU64(ptr + 56, duration_us);
    speedtestserverWriteU64(ptr + 64, (uint64_t) stats->jitter_us);
}

static bool speedtestserverSendReport(tunnel_t *t, line_t *l, speedtestserver_lstate_t *ls, bool sender_report)
{
    const speedtestserver_stats_t *stats = sender_report ? &ls->sender : &ls->receiver;
    uint16_t                       flags = speedtestserverBaseFlags(ls);

    flags |= sender_report ? kSpeedTestServerFlagSender : kSpeedTestServerFlagReceiver;
    flags |= sender_report ? kSpeedTestServerFlagDownload : kSpeedTestServerFlagUpload;
    flags &= sender_report ? (uint16_t) ~kSpeedTestServerFlagUpload : (uint16_t) ~kSpeedTestServerFlagDownload;

    const uint64_t duration_us = ((uint64_t) ls->duration_ms) * 1000ULL;
    const int      repeats     = (ls->mode == kSpeedTestServerModeUdp) ? kSpeedTestServerUdpFinalRepeats : 1;

    /* The first admitted copy satisfies this direction. A later refusal
     * cannot revoke it, and an inline recipient may terminate the stream. */
    bool *admitted = sender_report ? &ls->download_report_sent : &ls->upload_report_sent;
    for (int i = 0; i < repeats; ++i)
    {
        sbuf_t *buf = speedtestserverCreateFrame(t,
                                                 l,
                                                 kSpeedTestServerFrameReport,
                                                 flags,
                                                 ls->stream_id,
                                                 stats->packets,
                                                 kSpeedTestServerReportSize,
                                                 speedtestserverNowUs(),
                                                 stats->bytes,
                                                 stats->lost_packets);
        speedtestserverWriteReportPayload(sbufGetMutablePtr(buf) + kSpeedTestServerFrameHeaderSize, stats, duration_us);
        if (tunnelSubmitPayload(t, l, false, buf, admitted, NULL) == kTunnelPayloadRefused)
        {
            return false;
        }
    }

    return true;
}

static void speedtestserverSendAck(tunnel_t *t, line_t *l, speedtestserver_lstate_t *ls)
{
    sbuf_t *buf = speedtestserverCreateFrame(t,
                                             l,
                                             kSpeedTestServerFrameAck,
                                             speedtestserverBaseFlags(ls),
                                             ls->stream_id,
                                             0,
                                             0,
                                             speedtestserverNowUs(),
                                             ls->duration_ms,
                                             ls->target_bandwidth_bps);
    tunnelPrevDownStreamPayload(t, l, buf);
}

bool speedtestserverScheduleSend(tunnel_t *t, line_t *l, speedtestserver_lstate_t *ls)
{
    if (ls->closing || ls->send_scheduled || ls->sender_finished || ls->send_paused || ! ls->hello_received)
    {
        return true;
    }

    ls->send_scheduled                     = true;
    const line_task_submit_result_e result = lineScheduleTask(l, speedtestserverSendTask, t, NULL);
    if (UNLIKELY(result == kLineTaskSubmitRejectedSettled))
    {
        ls->send_scheduled = false;
        speedtestserverFailLine(t, l, "failed to schedule send progress");
        return false;
    }
    assert(result == kLineTaskSubmitAcceptedAsync);
    return true;
}

bool speedtestserverScheduleReport(tunnel_t *t, line_t *l, speedtestserver_lstate_t *ls)
{
    assert(ls->recv_stream != NULL);
    if (ls->report_scheduled || ls->closing)
    {
        return true;
    }

    ls->report_scheduled = true;
    const line_task_submit_result_e result =
        lineScheduleDelayedTask(l, speedtestserverReportTask, ls->report_interval_ms, t, NULL);
    if (UNLIKELY(result == kLineTaskSubmitRejectedSettled))
    {
        ls->report_scheduled = false;
        speedtestserverFailLine(t, l, "failed to schedule report progress");
        return false;
    }
    assert(result == kLineTaskSubmitTimerArmed);
    return true;
}

static bool speedtestserverShouldWaitForPace(speedtestserver_lstate_t *ls, uint64_t now_us, uint32_t *delay_ms_out)
{
    if (ls->target_bandwidth_bps == 0)
    {
        return false;
    }

    const uint64_t start_us   = ls->start_ms * 1000ULL;
    const uint64_t elapsed_us = (now_us > start_us) ? (now_us - start_us) : 0;
    uint64_t       expected_us;
    if (ls->paced_bytes <= UINT64_MAX / 8000000ULL)
    {
        expected_us = (ls->paced_bytes * 8000000ULL) / ls->target_bandwidth_bps;
    }
    else
    {
        /* Long tests can exceed the integer product's range. Clamp before narrowing. */
        const long double scaled_us = (long double) ls->paced_bytes * 8000000.0L / ls->target_bandwidth_bps;
        expected_us                 = scaled_us >= 0x1p64L ? UINT64_MAX : (uint64_t) scaled_us;
    }

    if (expected_us <= elapsed_us)
    {
        return false;
    }

    /* The positive difference makes this ceiling nonzero without overflowing. */
    uint64_t wait_ms = 1 + (expected_us - elapsed_us - 1) / 1000ULL;
    if (wait_ms > UINT32_MAX)
    {
        wait_ms = UINT32_MAX;
    }
    *delay_ms_out = (uint32_t) wait_ms;
    return true;
}

static void speedtestserverTryComplete(tunnel_t *t, line_t *l);

static void speedtestserverBurstSettled(void *userdata)
{
    speedtestserver_lstate_t *ls = userdata;
    ls->send_scheduled           = false;
    if (ls->sender_finished)
        speedtestserverTryComplete(ls->tunnel, ls->line);
    else
        discard speedtestserverScheduleSend(ls->tunnel, ls->line, ls);
}

static void speedtestserverSettleBurst(speedtestserver_lstate_t *ls)
{
    if (! tunnelDispatchHasFeedback(ls->line))
        speedtestserverBurstSettled(ls);
    else if (! tunnelAfterFeedback(ls->line, &ls->feedback, speedtestserverBurstSettled, ls))
        ls->send_scheduled = false;
}

static void speedtestserverSendEnd(tunnel_t *t, line_t *l, speedtestserver_lstate_t *ls)
{
    uint16_t  flags   = (uint16_t) ((speedtestserverBaseFlags(ls) | kSpeedTestServerFlagDownload) &
                                 (uint16_t) ~kSpeedTestServerFlagUpload);
    const int repeats = (ls->mode == kSpeedTestServerModeUdp) ? kSpeedTestServerUdpFinalRepeats : 1;

    assert(! ls->sender_finished);
    ls->sender_finished = true;

    for (int i = 0; i < repeats; ++i)
    {
        sbuf_t *buf = speedtestserverCreateFrame(t,
                                                 l,
                                                 kSpeedTestServerFrameEnd,
                                                 flags,
                                                 ls->stream_id,
                                                 ls->next_send_sequence,
                                                 0,
                                                 speedtestserverNowUs(),
                                                 ls->sender.bytes,
                                                 ls->sender.packets);
        tunnelPrevDownStreamPayload(t, l, buf);
    }

    if (! speedtestserverSendReport(t, l, ls, true))
    {
        return;
    }
    // The peer can send its own END or Finish while accepting REPORT.
    // Keep this sender reserved until either cleanup or settled completion.
    speedtestserverSettleBurst(ls);
}

void speedtestserverSendTask(tunnel_t *t, line_t *l)
{
    speedtestserver_lstate_t *ls    = lineGetState(l, t);
    if (! ls->send_scheduled)
        return;
    if (ls->closing || ls->send_paused || ls->sender_finished || ! ls->hello_received)
    {
        ls->send_scheduled = false;
        return;
    }

    // Several streams can share one worker wake before a carrier can send Pause.
    const int burst_limit = ls->mode == kSpeedTestServerModeUdp ? kSpeedTestServerMaxBurstFrames : 1;
    for (int burst = 0; burst < burst_limit && tunnelDispatchCanStartBatch(l); ++burst)
    {
        const uint64_t now_ms = speedtestserverNowMs();
        const uint64_t now_us = speedtestserverNowUs();
        const bool     warmup = now_ms < ls->measure_start_ms;

        if (now_ms >= ls->measure_end_ms)
        {
            /* Keep this sender reserved across the final UDP copies. A
             * returning upload END can complete the other direction. */
            speedtestserverSendEnd(t, l, ls);
            return;
        }

        uint32_t delay_ms = 0;
        if (speedtestserverShouldWaitForPace(ls, now_us, &delay_ms))
        {
            const line_task_submit_result_e result =
                lineScheduleDelayedTask(l, speedtestserverSendTask, delay_ms, t, NULL);
            if (UNLIKELY(result == kLineTaskSubmitRejectedSettled))
            {
                ls->send_scheduled = false;
                speedtestserverFailLine(t, l, "failed to schedule paced send");
            }
            else
            {
                assert(result == kLineTaskSubmitTimerArmed);
            }
            return;
        }

        uint16_t flags = (uint16_t) ((speedtestserverBaseFlags(ls) | kSpeedTestServerFlagDownload) &
                                     (uint16_t) ~kSpeedTestServerFlagUpload);
        uint64_t sequence;

        if (warmup)
        {
            flags |= kSpeedTestServerFlagWarmup;
            sequence = ls->next_warmup_sequence++;
        }
        else
        {
            sequence = ls->next_send_sequence++;
        }

        sbuf_t *buf = speedtestserverCreateFrame(
            t, l, kSpeedTestServerFrameData, flags, ls->stream_id, sequence, ls->payload_size, now_us, 0, 0);
        uint8_t *payload = sbufGetMutablePtr(buf) + kSpeedTestServerFrameHeaderSize;
        if (ls->verify_payload)
        {
            speedtestserverFillPattern(payload, ls->payload_size, ls->stream_id, sequence, flags);
        }
        else
        {
            memoryZero(payload, ls->payload_size);
        }

        if (! warmup)
        {
            ls->sender.bytes += ls->payload_size;
            ls->sender.packets += 1U;
            if (ls->verify_payload)
            {
                ls->sender.valid_packets += 1U;
            }
        }
        ls->paced_bytes += ls->payload_size;
        tunnelPrevDownStreamPayload(t, l, buf);
    }

    speedtestserverSettleBurst(ls);
}

static void speedtestserverLogInterval(tunnel_t *t, line_t *l, speedtestserver_lstate_t *ls, bool final)
{
    discard        l;
    const uint64_t now_ms  = speedtestserverNowMs();
    uint64_t       from_ms = ls->last_report_ms;
    uint64_t       to_ms   = now_ms;

    if (! speedtestserverLogsEnabled(t))
    {
        return;
    }

    if (! ls->hello_received)
    {
        return;
    }

    if (from_ms < ls->measure_start_ms)
    {
        from_ms = ls->measure_start_ms;
    }
    if (to_ms > ls->measure_end_ms)
    {
        to_ms = ls->measure_end_ms;
    }
    if (to_ms <= from_ms)
    {
        return;
    }

    const double interval_sec = (double) (to_ms - from_ms) / 1000.0;
    char         bytes_buf[64];
    char         rate_buf[64];

    if (ls->upload)
    {
        uint64_t delta = ls->receiver.bytes - ls->receiver_last_report_bytes;
        speedtestserverFormatBytes(delta, bytes_buf, sizeof(bytes_buf));
        speedtestserverFormatBitrate((double) delta * 8.0 / interval_sec, rate_buf, sizeof(rate_buf));
        LOGI("SpeedTestServer: stream %u receiver %.2f-%.2f sec %s %s lost=%llu dup=%llu errors=%llu jitter=%.3f ms%s",
             (unsigned int) ls->stream_id,
             (double) (from_ms - ls->measure_start_ms) / 1000.0,
             (double) (to_ms - ls->measure_start_ms) / 1000.0,
             bytes_buf,
             rate_buf,
             (unsigned long long) ls->receiver.lost_packets,
             (unsigned long long) ls->receiver.duplicate_packets,
             (unsigned long long) ls->receiver.validation_errors,
             ls->receiver.jitter_us / 1000.0,
             final ? " final" : "");
        ls->receiver_last_report_bytes = ls->receiver.bytes;
    }

    if (ls->download)
    {
        uint64_t delta = ls->sender.bytes - ls->sender_last_report_bytes;
        speedtestserverFormatBytes(delta, bytes_buf, sizeof(bytes_buf));
        speedtestserverFormatBitrate((double) delta * 8.0 / interval_sec, rate_buf, sizeof(rate_buf));
        LOGI("SpeedTestServer: stream %u sender %.2f-%.2f sec %s %s%s",
             (unsigned int) ls->stream_id,
             (double) (from_ms - ls->measure_start_ms) / 1000.0,
             (double) (to_ms - ls->measure_start_ms) / 1000.0,
             bytes_buf,
             rate_buf,
             final ? " final" : "");
        ls->sender_last_report_bytes = ls->sender.bytes;
    }

    ls->last_report_ms = to_ms;
}

void speedtestserverReportTask(tunnel_t *t, line_t *l)
{
    speedtestserver_lstate_t *ls = lineGetState(l, t);

    /* A live task target alone does not prove that this report is still pending. */
    if (! ls->report_scheduled)
    {
        return;
    }
    ls->report_scheduled = false;
    if (ls->closing)
    {
        return;
    }

    speedtestserverLogInterval(t, l, ls, false);
    discard speedtestserverScheduleReport(t, l, ls);
}

static void speedtestserverUpdateJitter(speedtestserver_stats_t *stats, speedtestserver_lstate_t *ls,
                                        const speedtestserver_frame_t *frame)
{
    if (frame->timestamp_us == 0)
    {
        return;
    }

    const uint64_t now_us  = speedtestserverNowUs();
    const uint64_t transit = (now_us > frame->timestamp_us) ? (now_us - frame->timestamp_us) : 0;
    if (ls->last_transit_us != 0)
    {
        const uint64_t diff =
            (transit > ls->last_transit_us) ? (transit - ls->last_transit_us) : (ls->last_transit_us - transit);
        stats->jitter_us += ((double) diff - stats->jitter_us) / 16.0;
    }
    ls->last_transit_us = transit;
}

static void speedtestserverHandleData(tunnel_t *t, line_t *l, const speedtestserver_frame_t *frame)
{
    speedtestserver_lstate_t *ls = lineGetState(l, t);

    assert(ls->hello_received);

    if (frame->flags & kSpeedTestServerFlagWarmup)
    {
        if (ls->mode == kSpeedTestServerModeTcp)
            ++ls->expected_warmup_sequence;
        if (ls->verify_payload)
        {
            discard speedtestserverVerifyPattern(
                frame->payload, frame->payload_len, frame->stream_id, frame->sequence, frame->flags);
        }
        return;
    }

    if (frame->sequence == ls->expected_recv_sequence)
    {
        ls->expected_recv_sequence += 1U;
    }
    else if (frame->sequence > ls->expected_recv_sequence)
    {
        ls->receiver.lost_packets += frame->sequence - ls->expected_recv_sequence;
        ls->receiver.out_of_order_packets += 1U;
        ls->expected_recv_sequence = frame->sequence + 1U;
    }
    else
    {
        ls->receiver.duplicate_packets += 1U;
        ls->receiver.out_of_order_packets += 1U;
    }

    ls->receiver.bytes += frame->payload_len;
    ls->receiver.packets += 1U;
    if (ls->verify_payload)
    {
        if (speedtestserverVerifyPattern(
                frame->payload, frame->payload_len, frame->stream_id, frame->sequence, frame->flags))
        {
            ls->receiver.valid_packets += 1U;
        }
        else
        {
            ls->receiver.validation_errors += 1U;
        }
    }
    speedtestserverUpdateJitter(&ls->receiver, ls, frame);
}

static void speedtestserverFinishUpload(void *userdata)
{
    speedtestserver_lstate_t *ls = userdata;
    tunnel_t                 *t  = ls->tunnel;
    line_t                   *l  = ls->line;
    if (speedtestserverSendReport(t, l, ls, false))
        speedtestserverTryComplete(t, l);
}

static bool speedtestserverHandleEnd(tunnel_t *t, line_t *l, const speedtestserver_frame_t *frame)
{
    speedtestserver_lstate_t *ls = lineGetState(l, t);

    if (ls->mode == kSpeedTestServerModeUdp && ls->receiver_finished)
    {
        return true;
    }

    if (ls->mode == kSpeedTestServerModeTcp)
    {
        if (frame->sequence != ls->expected_recv_sequence || frame->aux1 != ls->receiver.bytes ||
            frame->aux2 != ls->receiver.packets)
        {
            speedtestserverFailLine(t, l, "upload END does not match received DATA");
            return false;
        }
        if (splicestreamLength(ls->recv_stream) != 0)
        {
            speedtestserverFailLine(t, l, "unexpected bytes after upload END");
            return false;
        }
    }
    else if (frame->sequence > ls->expected_recv_sequence)
    {
        ls->receiver.lost_packets += frame->sequence - ls->expected_recv_sequence;
        ls->expected_recv_sequence = frame->sequence;
    }

    ls->receiver_finished = true;
    speedtestserverLogInterval(t, l, ls, true);
    // Let already queued input reach the receiver before committing its REPORT.
    // The download sender can have its own decision pending on this line.
    if (ls->mode == kSpeedTestServerModeTcp && linePendingDispatchCount(l) != 0)
    {
        if (! tunnelAfterFeedback(l, &ls->upload_feedback, speedtestserverFinishUpload, ls))
            speedtestserverFailLine(t, l, "failed to settle upload END");
    }
    else
        speedtestserverFinishUpload(ls);
    return false;
}

static bool speedtestserverHandleHello(tunnel_t *t, line_t *l, const speedtestserver_frame_t *frame)
{
    speedtestserver_lstate_t *ls = lineGetState(l, t);

    if (ls->hello_received)
    {
        if (ls->mode == kSpeedTestServerModeTcp)
        {
            speedtestserverFailLine(t, l, "duplicate TCP HELLO");
            return false;
        }
        speedtestserverSendAck(t, l, ls);
        return true;
    }

    if (! speedtestserverReadHelloPayload(ls, frame))
    {
        speedtestserverFailLine(t, l, "received invalid hello payload");
        return false;
    }

    ls->mode         = (frame->flags & kSpeedTestServerFlagUdp) ? kSpeedTestServerModeUdp : kSpeedTestServerModeTcp;
    ls->upload       = (frame->flags & kSpeedTestServerFlagUpload) != 0;
    ls->download     = (frame->flags & kSpeedTestServerFlagDownload) != 0;
    ls->json_summary = (frame->flags & kSpeedTestServerFlagJson) != 0;
    ls->verify_payload = (frame->flags & kSpeedTestServerFlagVerifyPayload) != 0;

    if (! ls->upload && ! ls->download)
    {
        speedtestserverFailLine(t, l, "hello requested neither upload nor download");
        return false;
    }

    if (ls->mode == kSpeedTestServerModeUdp && ls->payload_size > kSpeedTestServerMaxUdpPayloadSize)
    {
        char reason[160];
        snprintf(reason,
                 sizeof(reason),
                 "UDP payload exceeds protocol limit (payload_bytes=%u, protocol_limit_bytes=%u)",
                 ls->payload_size,
                 (unsigned) kSpeedTestServerMaxUdpPayloadSize);
        speedtestserverFailLine(t, l, reason);
        return false;
    }

    const uint64_t now_ms = speedtestserverNowMs();
    ls->start_ms          = now_ms;
    ls->measure_start_ms  = now_ms + ls->warmup_ms;
    ls->measure_end_ms    = now_ms + ls->warmup_ms + ls->duration_ms;
    ls->last_report_ms    = ls->measure_start_ms;
    ls->sender_finished   = ! ls->download;
    ls->receiver_finished = ! ls->upload;
    ls->hello_received    = true;

    if (speedtestserverLogsEnabled(t))
    {
        LOGI("SpeedTestServer: stream %u accepted (%s, %s%s%s, duration=%u ms, warmup=%u ms, payload=%u bytes)",
             (unsigned int) ls->stream_id,
             ls->mode == kSpeedTestServerModeUdp ? "udp" : "tcp",
             ls->upload ? "upload" : "",
             (ls->upload && ls->download) ? "+" : "",
             ls->download ? "download" : "",
             (unsigned int) ls->duration_ms,
             (unsigned int) ls->warmup_ms,
             (unsigned int) ls->payload_size);
    }

    speedtestserverSendAck(t, l, ls);
    if (ls->download && ! speedtestserverScheduleSend(t, l, ls))
        return false;
    return speedtestserverScheduleReport(t, l, ls);
}

/* False stops the parser immediately, even while the owner still awaits Finish. */
static bool speedtestserverHandleFrame(tunnel_t *t, line_t *l, const speedtestserver_frame_t *frame)
{
    speedtestserver_lstate_t *ls = lineGetState(l, t);

    if (ls->hello_received && frame->stream_id != ls->stream_id)
    {
        speedtestserverFailLine(t, l, "received a frame for a different stream id");
        return false;
    }

    switch (frame->type)
    {
    case kSpeedTestServerFrameHello:
        return speedtestserverHandleHello(t, l, frame);
    case kSpeedTestServerFrameData:
        speedtestserverHandleData(t, l, frame);
        return true;
    case kSpeedTestServerFrameEnd:
        return speedtestserverHandleEnd(t, l, frame);
    default:
        speedtestserverFailLine(t, l, "received an unexpected client frame");
        return false;
    }
}

static void speedtestserverProcessFrameBuffer(tunnel_t *t, line_t *l, sbuf_t *frame_buf)
{
    speedtestserver_frame_t frame;


    bool header_valid = speedtestserverReadHeader(sbufGetRawPtr(frame_buf), sbufGetLength(frame_buf), &frame);
    if (! header_valid || ! speedtestserverFramePayloadLengthValid(t, l, &frame) ||
        sbufGetLength(frame_buf) < (size_t) kSpeedTestServerFrameHeaderSize + frame.payload_len)
    {
        if (header_valid && speedtestserverShouldIgnoreDuplicateUdpEnd(t, l, &frame))
        {
            lineReuseBuffer(l, frame_buf);
            return;
        }

        lineReuseBuffer(l, frame_buf);
        speedtestserverFailLine(t, l, "received an invalid speed-test frame");
        return;
    }

    discard speedtestserverHandleFrame(t, l, &frame);
    lineReuseBuffer(l, frame_buf);
}

static void speedtestserverBoundReceiveStorage(tunnel_t *t, line_t *l, speedtestserver_lstate_t *ls)
{
    if (! splicestreamSettleCharge(ls->recv_stream, kSpeedTestServerMaxRecvCharge))
    {
        char reason[192];
        snprintf(reason,
                 sizeof(reason),
                 "receive storage charge limit exceeded (retained_charge_bytes=%zu, limit_charge_bytes=%u)",
                 splicestreamCharge(ls->recv_stream),
                 (unsigned) kSpeedTestServerMaxRecvCharge);
        speedtestserverFailLine(t, l, reason);
    }
}

void speedtestserverProcessIncoming(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    speedtestserver_lstate_t *ls = lineGetState(l, t);

    if (ls->mode == kSpeedTestServerModeTcp && ls->hello_received && ls->upload && ls->receiver_finished)
    {
        const bool extra = sbufGetLength(buf) != 0;
        lineReuseBuffer(l, buf);
        if (extra)
            speedtestserverFailLine(t, l, "unexpected bytes after upload END");
        return;
    }

    if (ls->mode == kSpeedTestServerModeUdp)
    {
        buf = sbufEnsureOrdinary(lineGetBufferPool(l), buf);
        speedtestserverProcessFrameBuffer(t, l, buf);
        return;
    }

    if (! ls->hello_received && splicestreamLength(ls->recv_stream) == 0 && ! sbufIsSplice(buf) &&
        sbufGetLength(buf) >= kSpeedTestServerFrameHeaderSize)
    {
        speedtestserver_frame_t probe;
        if (speedtestserverReadHeader(sbufGetRawPtr(buf), sbufGetLength(buf), &probe) &&
            ((probe.flags & kSpeedTestServerFlagUdp) != 0))
        {
            speedtestserverProcessFrameBuffer(t, l, buf);
            return;
        }
    }

    if (! splicestreamPush(ls->recv_stream, buf))
    {
        speedtestserverFailLine(t, l, "failed to queue received frame bytes");
        return;
    }

    for (;;)
    {
        const uint8_t *header = splicestreamPeekHeader(ls->recv_stream);
        if (header == NULL)
        {
            speedtestserverBoundReceiveStorage(t, l, ls);
            return;
        }

        speedtestserver_frame_t frame;
        if (! speedtestserverReadHeader(header, kSpeedTestServerFrameHeaderSize, &frame) ||
            ! speedtestserverFramePayloadLengthValid(t, l, &frame))
        {
            speedtestserverFailLine(t, l, "received an invalid stream frame header");
            return;
        }

        if (frame.type == kSpeedTestServerFrameData)
        {
            const bool warmup = (frame.flags & kSpeedTestServerFlagWarmup) != 0;
            if ((warmup && (ls->warmup_ms == 0 || ls->expected_recv_sequence != 0)) ||
                frame.sequence != (warmup ? ls->expected_warmup_sequence : ls->expected_recv_sequence))
            {
                speedtestserverFailLine(t, l, "out-of-order TCP upload DATA");
                return;
            }
        }
        if (splicestreamBodyBytes(ls->recv_stream) < frame.payload_len)
        {
            speedtestserverBoundReceiveStorage(t, l, ls);
            return;
        }

        sbuf_t *body = NULL;
        if (frame.type == kSpeedTestServerFrameData && ! ls->verify_payload)
        {
            splicestreamDiscardFrame(ls->recv_stream, frame.payload_len);
            frame.payload = NULL;
        }
        else
        {
            body          = splicestreamMoveFrame(ls->recv_stream, NULL, frame.payload_len);
            frame.payload = sbufGetRawPtr(body);
        }

        const bool keep_parsing = speedtestserverHandleFrame(t, l, &frame);
        if (body != NULL)
        {
            lineReuseBuffer(l, body);
        }
        if (! keep_parsing)
        {
            return;
        }
    }
}

static void speedtestserverAddStats(speedtestserver_stats_t *dst, const speedtestserver_stats_t *src)
{
    dst->bytes += src->bytes;
    dst->packets += src->packets;
    dst->valid_packets += src->valid_packets;
    dst->lost_packets += src->lost_packets;
    dst->duplicate_packets += src->duplicate_packets;
    dst->out_of_order_packets += src->out_of_order_packets;
    dst->validation_errors += src->validation_errors;
    if (src->jitter_us > dst->jitter_us)
    {
        dst->jitter_us = src->jitter_us;
    }
}

static bool speedtestserverReportsComplete(const speedtestserver_lstate_t *ls)
{
    return ! ls->closing && ls->hello_received && ls->sender_finished && ls->receiver_finished &&
           (! ls->upload || ls->upload_report_sent) && (! ls->download || ls->download_report_sent);
}

static void speedtestserverRecordStream(tunnel_t *t, const speedtestserver_lstate_t *ls, bool count_complete)
{
    speedtestserver_tstate_t *state = tunnelGetState(t);

    mutexLock(&state->aggregate_mutex);
    speedtestserverAddStats(&state->aggregate_sender, &ls->sender);
    speedtestserverAddStats(&state->aggregate_receiver, &ls->receiver);
    mutexUnlock(&state->aggregate_mutex);

    if (count_complete)
    {
        atomicIncRelaxed(&state->completed_streams);
    }

    if (ls->json_summary && speedtestserverLogsEnabled(t))
    {
        LOGI("SpeedTestServer: json-summary "
             "{\"stream\":%u,\"verification_enabled\":%s,\"sent_bytes\":%llu,\"received_bytes\":%llu,\"lost_packets\":%"
             "llu,\"validation_errors\":%"
             "llu}",
             (unsigned int) ls->stream_id,
             ls->verify_payload ? "true" : "false",
             (unsigned long long) ls->sender.bytes,
             (unsigned long long) ls->receiver.bytes,
             (unsigned long long) ls->receiver.lost_packets,
             (unsigned long long) ls->receiver.validation_errors);
    }
}

void speedtestserverReleaseStream(tunnel_t *t, line_t *l)
{
    speedtestserver_lstate_t *ls = lineGetState(l, t);

    /* A received Finish can win during the final REPORT. Both terminal
     * paths run this cleanup once, without reflecting Finish. */
    if (speedtestserverReportsComplete(ls))
    {
        speedtestserverRecordStream(t, ls, true);
    }
    speedtestserverLinestateDestroy(ls);
}

static void speedtestserverTryComplete(tunnel_t *t, line_t *l)
{
    speedtestserver_lstate_t *ls = lineGetState(l, t);

    if (! ls->send_scheduled && speedtestserverReportsComplete(ls))
        tunnelCloseFrom(t, l, speedtestserverReleaseStream);
}

void speedtestserverFailLine(tunnel_t *t, line_t *l, const char *reason)
{
    speedtestserver_lstate_t *ls = lineGetState(l, t);

    if (ls->closing)
    {
        return;
    }

    if (speedtestserverLogsEnabled(t))
    {
        LOGE("SpeedTestServer: stream %u failed: %s", (unsigned int) ls->stream_id, reason);
    }
    ls->closing = true;

    sbuf_t *buf = speedtestserverCreateFrame(t,
                                             l,
                                             kSpeedTestServerFrameError,
                                             speedtestserverBaseFlags(ls),
                                             ls->stream_id,
                                             0,
                                             0,
                                             speedtestserverNowUs(),
                                             0,
                                             0);
    /* Local failure runs in a receive frame or an owner task. Its
     * downstream handoff cannot deliver a reverse Finish in that frame. */
    tunnelPrevDownStreamPayload(t, l, buf);
    speedtestserverRecordStream(t, ls, false);
    tunnelCloseFrom(t, l, speedtestserverReleaseStream);
}
