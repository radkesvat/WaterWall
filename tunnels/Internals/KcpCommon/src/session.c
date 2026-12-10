#include "KcpCommon/session.h"
#include "buffer_budget.h"
#include "loggers/network_logger.h"

/* Library callbacks only stage output. User callbacks run with an engine reference
 * and a serialized driver; nested inputs become ordered, bounded work. */
typedef struct kcp_work_s
{
    sbuf_t                     *buffer;
    bool                        wire;
    buffer_budget_reservation_t reservation;
} kcp_work_t;
#define i_type kcp_work_queue_t
#define i_key  kcp_work_t
#include "stc/deque.h"

typedef struct kcp_packet_s
{
    uint8_t *bytes;
    size_t   size;
} kcp_packet_t;
#define i_type kcp_packet_queue_t
#define i_key  kcp_packet_t
#include "stc/deque.h"

struct kcp_session_s
{
    kcp_config_t       config;
    kcp_callbacks_t    callbacks;
    void              *user;
    size_t             references;
    ikcpcb            *kcp;
    kcp_fec_encoder_t *encoder;
    kcp_fec_decoder_t *decoder;
    wtimer_t          *timer;
    kcp_work_queue_t   work;
    kcp_packet_queue_t output;
    size_t             output_bytes;
    size_t             output_byte_limit;
    size_t             output_packet_limit;
    buffer_budget_t    budget;
    kcp_settings_t     settings;
    uint8_t            client_nonce[kKcpNonceSize];
    uint8_t            server_nonce[kKcpNonceSize];
    uint64_t           last_recv;
    uint64_t           handshake_deadline;
    uint64_t           retry_at;
    uint64_t           close_started;
    uint64_t           send_deadline;
    uint64_t           retention_deadline;
    uint64_t           current_now;
    bool               client : 1;
    bool               started : 1;
    bool               ready : 1;
    bool               challenge_received : 1;
    bool               driving : 1;
    bool               dirty : 1;
    bool               flush : 1;
    bool               dead : 1;
    bool               quiesced : 1;
    bool               closing : 1;
    bool               local_finish : 1;
    bool               peer_closed : 1;
    bool               close_enqueued : 1;
    bool               send_settled : 1;
    bool               confirmed : 1;
    bool               send_completed : 1;
    bool               pressure : 1;
    bool               ping_sent : 1;
    bool               output_failed : 1;
};

static uint64_t sessionNow(kcp_session_t *s)
{
    return s->config.now != NULL    ? s->config.now(s->config.clock_user)
           : s->config.loop != NULL ? wloopNowMonotonicMS(s->config.loop)
                                    : s->current_now;
}

int kcpProtocolMtu(const kcp_config_t *c)
{
    return min((int) c->send_mtu - 20 - 8 - kKcpEnvelopeSize - (c->fec_enabled ? kKcpFecOuterHeaderSize : 0),
               kKcpMaximumPacketSize);
}

void kcpSessionRetain(kcp_session_t *s)
{
    assert(s != NULL && s->references > 0);
    ++s->references;
}

void kcpSessionRelease(kcp_session_t *s)
{
    assert(s != NULL && s->references > 0);
    if (--s->references != 0)
    {
        return;
    }
    assert(s->dead);
    if (s->timer != NULL)
    {
        weventSetUserData(s->timer, NULL);
        wtimerDelete(s->timer);
    }
    while (! kcp_work_queue_t_is_empty(&s->work))
    {
        kcp_work_t event = kcp_work_queue_t_pull_front(&s->work);
        bufferbudgetReservationRelease(&event.reservation);
        bufferpoolReuseBuffer(s->config.pool, event.buffer);
    }
    kcp_work_queue_t_drop(&s->work);
    while (! kcp_packet_queue_t_is_empty(&s->output))
    {
        kcp_packet_t packet = kcp_packet_queue_t_pull_front(&s->output);
        memoryFree(packet.bytes);
    }
    kcp_packet_queue_t_drop(&s->output);
    bufferbudgetAssertEmpty(&s->budget);
    kcpFecEncoderDestroy(&s->encoder);
    kcpFecDecoderDestroy(&s->decoder);
    ikcp_release(s->kcp);
    if (s->callbacks.destroy_user != NULL)
    {
        s->callbacks.destroy_user(s->user);
    }
    memoryFree(s);
}

void kcpSessionAbort(kcp_session_t *s, kcp_result_t result)
{
    kcpSessionRetain(s);
    if (! s->dead)
    {
        s->dead = true;
        if (s->timer != NULL)
        {
            weventSetUserData(s->timer, NULL);
            wtimerDelete(s->timer);
            s->timer = NULL;
        }
        if (s->callbacks.terminal != NULL)
        {
            s->callbacks.terminal(s->user, result);
        }
    }
    kcpSessionRelease(s);
}

static bool stagePacket(kcp_session_t *s, uint8_t kind, const uint8_t *body, size_t length)
{
    if (length > UINT16_MAX)
    {
        if (! s->output_failed)
            LOGW("Kcp%s: aborting session: output envelope length cannot be represented "
                 "(body_bytes=%zu, body_limit_bytes=%u)",
                 s->client ? "Client" : "Server",
                 length,
                 (unsigned) UINT16_MAX);
        s->output_failed = true;
        return false;
    }
    const size_t size = kKcpEnvelopeSize + length;
    if (s->output_bytes > s->output_byte_limit || size > s->output_byte_limit - s->output_bytes ||
        (size_t) kcp_packet_queue_t_size(&s->output) >= s->output_packet_limit)
    {
        if (! s->output_failed)
            LOGW("Kcp%s: aborting session: encoded output staging admission refused "
                 "(queued_bytes=%zu, incoming_bytes=%zu, byte_limit=%zu, queued_packets=%zu, packet_limit=%zu)",
                 s->client ? "Client" : "Server",
                 s->output_bytes,
                 size,
                 s->output_byte_limit,
                 (size_t) kcp_packet_queue_t_size(&s->output),
                 s->output_packet_limit);
        s->output_failed = true;
        return false;
    }
    uint8_t   *bytes   = memoryAllocate(size);
    const bool encoded = kcpWireEncode(bytes, size, kind, s->client_nonce, s->server_nonce, body, length);
    assert(encoded);
    discard encoded;
    kcp_packet_queue_t_push_back(&s->output, (kcp_packet_t) {.bytes = bytes, .size = size});
    s->output_bytes += size;
    return true;
}

static bool stageOuter(void *user, const uint8_t *packet, size_t length)
{
    kcp_session_t *s = user;
    return stagePacket(s, s->config.fec_enabled ? kKcpWireFec : kKcpWirePacket, packet, length);
}

static bool beginOutputBatch(kcp_session_t *s)
{
    assert(kcp_packet_queue_t_is_empty(&s->output) && s->output_bytes == 0);
    /* One driver batch performs update plus an optional explicit flush.
     * Each call can emit at most the existing flight plus one send-window of
     * queued PUSHes, ackcount ACKs and two probes. Every datagram contains at
     * least one such segment. FEC completes at most ceil(packet_count/data)
     * parity blocks, including a previously partial block. This bounds exact
     * owned wire copies without capping KCP's configured window or queued data. */
    const uint64_t window    = min(s->kcp->snd_wnd, s->kcp->rmt_wnd);
    const uint64_t pushes    = (uint64_t) s->kcp->nsnd_buf + min((uint64_t) s->kcp->nsnd_que, window);
    const uint64_t records   = 2U * (pushes + s->kcp->ackcount + 2U);
    const uint64_t mtu       = (uint64_t) kcpProtocolMtu(&s->config);
    const uint64_t raw_bytes = 2U * (pushes * mtu + (uint64_t) s->kcp->ackcount * 24U + 48U);
    const uint64_t parity =
        s->config.fec_enabled
            ? ((records + s->config.fec_data_shards - 1U) / s->config.fec_data_shards) * s->config.fec_parity_shards
            : 0;
    const uint64_t packets = records + parity;
    const uint64_t bytes   = raw_bytes +
                           records * (kKcpEnvelopeSize + (s->config.fec_enabled ? kKcpFecOuterHeaderSize : 0)) +
                           parity * (mtu + kKcpEnvelopeSize + kKcpFecOuterHeaderSize);
    if (packets > SIZE_MAX || bytes > SIZE_MAX)
    {
        LOGW("Kcp%s: aborting session: encoded output batch geometry is unrepresentable "
             "(required_packets=%" PRIu64 ", required_bytes=%" PRIu64 ", size_limit=%zu)",
             s->client ? "Client" : "Server",
             packets,
             bytes,
             SIZE_MAX);
        return false;
    }
    s->output_packet_limit = (size_t) packets;
    s->output_byte_limit   = (size_t) bytes;
    return true;
}

static uint32_t readLE32(const uint8_t *p)
{
    return p[0] | ((uint32_t) p[1] << 8U) | ((uint32_t) p[2] << 16U) | ((uint32_t) p[3] << 24U);
}

static bool validKcp(const uint8_t *packet, size_t size, bool *has_ping)
{
    if (size < 24)
    {
        return false;
    }
    while (size != 0)
    {
        if (size < 24 || readLE32(packet) != 0 || packet[4] < 81 || packet[4] > 84)
        {
            return false;
        }
        const uint32_t length = readLE32(packet + 20);
        if (length > size - 24 || (packet[4] != 81 && length != 0))
        {
            return false;
        }
        /* Only PUSH carries a payload. A PING is one byte with no following fragments. */
        if (length == 1 && packet[5] == 0 && packet[24] == kKcpFramePing)
        {
            *has_ping = true;
        }
        packet += 24 + length;
        size -= 24 + length;
    }
    return true;
}

static bool inputKcp(void *user, const uint8_t *packet, size_t size)
{
    kcp_session_t *s        = user;
    bool           has_ping = false;
    if (! validKcp(packet, size, &has_ping))
    {
        return false;
    }
    const IUINT32 previous_ack_count = s->kcp->ackcount;
    if (ikcp_input(s->kcp, (const char *) packet, (long) size) < 0)
    {
        return false;
    }
    /* A retransmitted PING queues another ACK without delivering another record. */
    if (has_ping && s->kcp->ackcount > previous_ack_count)
    {
        s->dirty = true;
        s->flush = true;
    }
    return true;
}

static int outputKcp(const char *data, int length, ikcpcb *kcp, void *user)
{
    discard        kcp;
    kcp_session_t *s      = user;
    const uint8_t *packet = (const uint8_t *) data;
    uint8_t        filtered[kKcpMaximumPacketSize];
    size_t         output_size = 0;
    if (s->send_settled)
    {
        /* A duplicate CLOSE can make flush combine ACK and expired PUSH. Preserve
         * KCP's ACK/probe segments, removing each PUSH before FEC sees the packet. */
        size_t remaining = (size_t) length;
        while (remaining >= 24)
        {
            const size_t segment = 24U + readLE32(packet + 20);
            assert(segment <= remaining);
            if (packet[4] != 81)
            {
                memoryCopyLarge(filtered + output_size, packet, segment);
                output_size += segment;
            }
            packet += segment;
            remaining -= segment;
        }
        assert(remaining == 0);
        if (output_size == 0)
        {
            return 0;
        }
        packet = filtered;
    }
    else
    {
        output_size = (size_t) length;
    }
    bool ok = s->encoder != NULL ? kcpFecEncodePacket(s->encoder, packet, output_size, stageOuter, s)
                                 : stageOuter(s, packet, output_size);
    return ok ? 0 : -1;
}

static void beginClose(kcp_session_t *s, uint64_t now)
{
    if (! s->closing)
    {
        s->closing       = true;
        s->close_started = now;
        s->send_deadline = kcpDeadline(now, s->settings.close_ms);
    }
    s->dirty = true;
}

static void discardOutput(kcp_session_t *s)
{
    while (! kcp_packet_queue_t_is_empty(&s->output))
    {
        kcp_packet_t packet = kcp_packet_queue_t_pull_front(&s->output);
        memoryFree(packet.bytes);
    }
    s->output_bytes = 0;
}

static bool expire(kcp_session_t *s, uint64_t now);

static void emitOutput(kcp_session_t *s)
{
    if (s->dead || s->quiesced || kcp_packet_queue_t_is_empty(&s->output) || expire(s, sessionNow(s)) ||
        kcp_packet_queue_t_is_empty(&s->output))
    {
        return;
    }
    kcp_packet_t packet = kcp_packet_queue_t_pull_front(&s->output);
    s->output_bytes -= packet.size;
    sbuf_t *buffer = bufferpoolTryGetBestFit(s->config.pool, packet.size, 0);
    if (buffer == NULL)
    {
        LOGW("Kcp%s: aborting session: output buffer geometry refused (packet_bytes=%zu)",
             s->client ? "Client" : "Server",
             packet.size);
        memoryFree(packet.bytes);
        kcpSessionAbort(s, kKcpCapacityFailure);
        return;
    }
    sbufSetLength(buffer, packet.size);
    memoryCopyLarge(sbufGetMutablePtr(buffer), packet.bytes, packet.size);
    memoryFree(packet.bytes);
    s->callbacks.emit(s->user, buffer);
}

static bool expire(kcp_session_t *s, uint64_t now)
{
    if (s->client && ! s->ready && now >= s->handshake_deadline)
    {
        LOGW("KcpClient: closing session: handshake deadline expired "
             "(overdue_ms=%" PRIu64 ", no-recv-timeout-ms=%u)",
             now - s->handshake_deadline,
             s->config.no_recv_timeout_ms);
        kcpSessionAbort(s, kKcpHandshakeTimeout);
        return true;
    }
    if (s->closing)
    {
        if (! s->send_settled && now >= s->send_deadline)
        {
            s->send_settled = true;
            kcpFecEncoderDiscardPending(s->encoder);
            discardOutput(s);
        }
        if (s->send_settled && (s->retention_deadline == 0 || now >= s->retention_deadline))
        {
            if (! s->confirmed && ! s->send_completed)
                LOGW("Kcp%s: close delivery unconfirmed at fixed deadline "
                     "(elapsed_ms=%" PRIu64 ", negotiated_close_drain_ms=%u, pending_segments=%u)",
                     s->client ? "Client" : "Server",
                     now - s->close_started,
                     s->settings.close_ms,
                     (unsigned) ikcp_waitsnd(s->kcp));
            kcpSessionAbort(s, s->confirmed ? kKcpConfirmed : s->send_completed ? kKcpPeerDrained : kKcpUnconfirmed);
            return true;
        }
    }
    else if (s->ready && now >= kcpDeadline(s->last_recv, s->config.no_recv_timeout_ms))
    {
        LOGW("Kcp%s: closing session: receive idle deadline expired "
             "(idle_ms=%" PRIu64 ", no-recv-timeout-ms=%u)",
             s->client ? "Client" : "Server",
             now - s->last_recv,
             s->config.no_recv_timeout_ms);
        kcpSessionAbort(s, kKcpIdleTimeout);
        return true;
    }
    return s->dead;
}

static void stageHandshake(kcp_session_t *s)
{
    assert(kcp_packet_queue_t_is_empty(&s->output));
    s->output_byte_limit   = kKcpEnvelopeSize + kKcpSettingsSize;
    s->output_packet_limit = 1;
    uint8_t body[kKcpSettingsSize];
    kcpSettingsEncode(body, &s->settings);
    /* HELLO's server nonce is initially zero; once challenged this becomes CONFIRM. */
    stagePacket(s, s->challenge_received ? kKcpConfirm : kKcpHello, body, sizeof(body));
}

static bool matchingNonces(const kcp_session_t *s, const kcp_wire_t *wire)
{
    return memoryCompare(s->client_nonce, wire->client_nonce, kKcpNonceSize) == 0 &&
           memoryCompare(s->server_nonce, wire->server_nonce, kKcpNonceSize) == 0;
}

static void processWire(kcp_session_t *s, sbuf_t *buffer, uint64_t now)
{
    kcp_wire_t wire;
    if (! kcpWireDecode(sbufGetRawPtr(buffer), sbufGetLength(buffer), &wire))
    {
        return;
    }
    if (s->client && ! s->ready && wire.kind == kKcpChallenge &&
        memoryCompare(s->client_nonce, wire.client_nonce, kKcpNonceSize) == 0)
    {
        kcp_settings_t accepted;
        if (! kcpSettingsDecode(wire.body, wire.body_len, &accepted) || accepted.close_ms > s->settings.close_ms ||
            accepted.data_shards != s->settings.data_shards || accepted.parity_shards != s->settings.parity_shards ||
            (s->challenge_received && ! matchingNonces(s, &wire)))
        {
            return;
        }
        memoryCopy(s->server_nonce, wire.server_nonce, kKcpNonceSize);
        s->settings           = accepted;
        s->challenge_received = true;
        if (s->closing)
        {
            s->send_deadline = kcpDeadline(s->close_started, accepted.close_ms);
            if (now >= s->send_deadline)
            {
                return;
            }
        }
        stageHandshake(s);
        s->retry_at = kcpDeadline(now, kKcpHandshakeRetryMs);
        return;
    }
    if (! matchingNonces(s, &wire))
    {
        return;
    }
    if (s->client && ! s->ready && s->challenge_received && wire.kind == kKcpReady)
    {
        kcp_settings_t accepted;
        if (kcpSettingsDecode(wire.body, wire.body_len, &accepted) && kcpSettingsEqual(&accepted, &s->settings))
        {
            s->ready     = true;
            s->last_recv = now;
            s->dirty     = true;
        }
        return;
    }
    if (! s->ready || wire.kind != (s->config.fec_enabled ? kKcpWireFec : kKcpWirePacket))
    {
        return;
    }
    /* Each peer chooses its own sending budget. Receive against the protocol
     * maximum, not this endpoint's potentially smaller outgoing packet size. */
    if (wire.body_len > (size_t) kKcpMaximumPacketSize + (s->config.fec_enabled ? kKcpFecOuterHeaderSize : 0))
    {
        return;
    }
    if (s->config.fec_enabled)
    {
        if (wire.body_len < 24U + kKcpFecOuterHeaderSize)
        {
            return;
        }
        const unsigned index = readLE32(wire.body) % ((unsigned) s->settings.data_shards + s->settings.parity_shards);
        const unsigned flag  = wire.body[4] | ((unsigned) wire.body[5] << 8U);
        if ((flag == 0xf1U && index >= s->settings.data_shards) || (flag == 0xf2U && index < s->settings.data_shards) ||
            (flag != 0xf1U && flag != 0xf2U))
        {
            return;
        }
        if (flag == 0xf1U && (size_t) (wire.body[6] | ((unsigned) wire.body[7] << 8U)) != wire.body_len - 6U)
        {
            return;
        }
    }
    const bool valid = s->decoder != NULL ? kcpFecDecodePacket(s->decoder, wire.body, wire.body_len, inputKcp, s)
                                          : inputKcp(s, wire.body, wire.body_len);
    if (valid)
    {
        s->last_recv = now;
        s->ping_sent = false;
        s->dirty     = true;
        /* Ordinary input follows kcp-ack-batch. ACK-only retention has no interval update,
         * so every valid input flushes there, including window probes. */
        const int ack_batch = s->config.kcp_ack_batch;
        if (ack_batch == 1 || (s->closing && s->send_settled) ||
            (ack_batch > 1 && s->kcp->ackcount >= (IUINT32) ack_batch))
        {
            s->flush = true;
        }
    }
}

static void sendRecord(kcp_session_t *s, const char *record, int length)
{
    const int result = ikcp_send(s->kcp, record, length);
    if (result != length)
    {
        LOGF("Kcp: KCP refused a validated record (length %d, result %d)", length, result);
        abortProgramNow(1);
    }
}

static void processApplication(kcp_session_t *s, sbuf_t *buffer)
{
    if (s->send_settled)
    {
        return;
    }
    const size_t   chunk_size = (size_t) kcpProtocolMtu(&s->config) - 24U - 1U;
    const uint8_t *data       = sbufGetRawPtr(buffer);
    size_t         remaining  = sbufGetLength(buffer);
    uint8_t        frame[kKcpMaximumPacketSize];
    frame[0] = kKcpFrameData;
    while (remaining > 0)
    {
        size_t chunk = min(remaining, chunk_size);
        memoryCopyLarge(frame + 1, data, chunk);
        sendRecord(s, (const char *) frame, (int) chunk + 1);
        remaining -= chunk;
        data += chunk;
    }
    s->dirty = true;
}

static void receiveRecords(kcp_session_t *s, uint64_t now)
{
    while (! s->dead && ! s->quiesced)
    {
        now = sessionNow(s);
        if (expire(s, now))
        {
            return;
        }
        const int peek = ikcp_peeksize(s->kcp);
        if (peek < 0)
        {
            return;
        }
        if (peek == 0 || (size_t) peek > bufferpoolGetLargeBufferSize(s->config.pool))
        {
            LOGW("Kcp%s: closing session: completed record size is unsupported "
                 "(record_bytes=%d, minimum_bytes=1, receive_limit_bytes=%u)",
                 s->client ? "Client" : "Server",
                 peek,
                 (unsigned) bufferpoolGetLargeBufferSize(s->config.pool));
            kcpSessionAbort(s, kKcpProtocolFailure);
            return;
        }
        /* Small records must not pin a large allocation in the next node's queue.
         * Preserve the former receive buffer's onward prepend headroom. */
        sbuf_t   *buffer = bufferpoolGetBestFit(s->config.pool, peek, bufferpoolGetLargeBufferPadding(s->config.pool));
        const int count  = ikcp_recv(s->kcp, (char *) sbufGetMutablePtr(buffer), (int) sbufGetWritableCapacity(buffer));
        if (count <= 0)
        {
            LOGW("Kcp%s: closing session: complete record receive failed "
                 "(peek_bytes=%d, receive_result=%d)",
                 s->client ? "Client" : "Server",
                 peek,
                 count);
            bufferpoolReuseBuffer(s->config.pool, buffer);
            kcpSessionAbort(s, kKcpProtocolFailure);
            return;
        }
        sbufSetLength(buffer, count);
        const uint8_t flag = (sbufGetRawPtr(buffer))[0];
        sbufShiftRight(buffer, 1);
        if (flag == kKcpFrameData)
        {
            if (! s->closing && sbufGetLength(buffer) != 0 && s->callbacks.payload != NULL)
            {
                s->callbacks.payload(s->user, buffer);
                continue;
            }
        }
        else if (flag == kKcpFrameClose && count == 1)
        {
            if (! s->peer_closed)
            {
                /* Fix the peer's sending budget before publishing any ACK that
                 * acknowledges this CLOSE, including on direct-pair reentry. */
                beginClose(s, now);
                s->peer_closed = true;
                if (! s->confirmed)
                {
                    s->retention_deadline = kcpDeadline(now, s->settings.close_ms);
                }
                /* Let the driver acknowledge the first CLOSE after application retirement. */
                s->flush = true;
                bufferpoolReuseBuffer(s->config.pool, buffer);
                if (s->callbacks.peer_close != NULL)
                {
                    s->callbacks.peer_close(s->user);
                }
                continue;
            }
        }
        else if (flag != kKcpFramePing || count != 1)
        {
            LOGW("Kcp%s: closing session: invalid record flag or control length "
                 "(flag=%u, record_bytes=%d, control_length_bytes=1)",
                 s->client ? "Client" : "Server",
                 (unsigned) flag,
                 count);
            bufferpoolReuseBuffer(s->config.pool, buffer);
            kcpSessionAbort(s, kKcpProtocolFailure);
            return;
        }
        bufferpoolReuseBuffer(s->config.pool, buffer);
    }
}

static void closeProgress(kcp_session_t *s, uint64_t now)
{
    if (! s->closing || s->send_settled || ! s->ready || ! kcp_work_queue_t_is_empty(&s->work))
    {
        return;
    }
    if (ikcp_waitsnd(s->kcp) != 0)
    {
        return;
    }
    if (s->local_finish && ! s->close_enqueued)
    {
        const uint8_t close = kKcpFrameClose;
        s->close_enqueued   = true;
        sendRecord(s, (const char *) &close, 1);
        s->dirty = true;
        s->flush = true;
    }
    else
    {
        s->send_settled   = true;
        s->send_completed = true;
        kcpFecEncoderDiscardPending(s->encoder);
        if (s->close_enqueued)
        {
            s->confirmed          = true;
            s->retention_deadline = kcpDeadline(now, s->settings.close_ms);
        }
    }
}

static void reconcilePressure(kcp_session_t *s)
{
    if (s->closing || s->callbacks.pressure == NULL)
    {
        return;
    }
    const uint64_t inferred = (uint64_t) s->kcp->snd_wnd + s->kcp->rmt_wnd + 10U;
    const int      limit    = s->config.kcp_send_buffer_limit > 0 ? s->config.kcp_send_buffer_limit
                              : inferred > INT_MAX                ? INT_MAX
                                                                  : (int) inferred;
    const int      queued   = ikcp_waitsnd(s->kcp);
    if ((! s->pressure && queued > limit) || (s->pressure && queued < limit))
    {
        s->pressure = ! s->pressure;
        s->callbacks.pressure(s->user, s->pressure);
    }
}

static uint64_t nextKcpUpdate(const kcp_session_t *s, uint64_t now)
{
    const IUINT32 current = (IUINT32) now;
    return kcpDeadline(now, ikcp_check(s->kcp, current) - current);
}

static void armTimer(kcp_session_t *s, uint64_t now)
{
    if (s->timer == NULL || s->dead || s->quiesced || ! s->started)
    {
        return;
    }
    uint64_t next;
    if (s->closing && s->send_settled)
    {
        next = s->retention_deadline;
    }
    else if (! s->ready)
    {
        next = min(s->retry_at, s->handshake_deadline);
    }
    else
    {
        next = nextKcpUpdate(s, now);
        if (! s->closing)
        {
            next = min(next, kcpDeadline(s->last_recv, s->config.no_recv_timeout_ms));
            if (! s->ping_sent)
                next = min(next, kcpDeadline(s->last_recv, s->config.ping_interval_ms));
        }
    }
    if (s->closing && ! s->send_settled)
    {
        next = min(next, s->send_deadline);
    }
    uint64_t delay = next > now ? next - now : 1U;
    wtimerReset(s->timer, delay > UINT32_MAX ? UINT32_MAX : (uint32_t) delay);
}

static void drive(kcp_session_t *s)
{
    if (s->driving || s->dead || s->quiesced)
    {
        return;
    }
    kcpSessionRetain(s);
    s->driving = true;
    for (;;)
    {
        uint64_t now = sessionNow(s);
        if (expire(s, now))
        {
            break;
        }
        while (! s->dead && ! s->quiesced && ! kcp_work_queue_t_is_empty(&s->work))
        {
            now = sessionNow(s);
            if (expire(s, now))
                break;
            const kcp_work_t *front = kcp_work_queue_t_front(&s->work);
            if (front->wire && ! s->client && ! s->ready)
                break;
            kcp_work_t event = kcp_work_queue_t_pull_front(&s->work);
            if (event.wire)
                processWire(s, event.buffer, now);
            else
                processApplication(s, event.buffer);
            bufferpoolReuseBuffer(s->config.pool, event.buffer);
            bufferbudgetReservationRelease(&event.reservation);
            if (! s->dead && s->ready)
                receiveRecords(s, now);
            if (s->dead || s->quiesced || expire(s, sessionNow(s)) || ! kcp_packet_queue_t_is_empty(&s->output))
                break;
        }
        if (s->dead || s->quiesced)
            break;
        if (s->ready)
        {
            receiveRecords(s, now);
            if (s->dead || s->quiesced)
                break;
            now = sessionNow(s);
            if (expire(s, now))
                break;
            closeProgress(s, now);
        }
        /* Nested ACK/input work is consumed between handoffs to release its
         * sbuf budget. The immutable older output batch retains FIFO priority;
         * no new update/flush may append another library batch before it drains. */
        if (! kcp_packet_queue_t_is_empty(&s->output))
        {
            if (! s->started)
                break;
            emitOutput(s);
            continue;
        }
        if (s->started && s->client && ! s->ready && now >= s->retry_at)
        {
            stageHandshake(s);
            s->retry_at = kcpDeadline(now, kKcpHandshakeRetryMs);
        }
        if (s->started && s->ready && ! s->closing && ! s->ping_sent &&
            now >= kcpDeadline(s->last_recv, s->config.ping_interval_ms))
        {
            const uint8_t ping = kKcpFramePing;
            sendRecord(s, (const char *) &ping, 1);
            s->ping_sent = true;
            s->dirty     = true;
            s->flush     = true;
        }
        /* Duplicate CLOSEs queue ACKs even while reverse data is still draining. */
        const bool flush_close_acks = (s->peer_closed || s->send_settled) && s->kcp->ackcount != 0;
        /* Input can reach the driver just before timer dispatch. Run due work
         * here as well so an ignored packet cannot keep resetting its wakeup. */
        if (s->started && s->ready &&
            (s->dirty || flush_close_acks || (! s->send_settled && now >= nextKcpUpdate(s, now))))
        {
            assert(kcp_packet_queue_t_is_empty(&s->output));
            if (! beginOutputBatch(s))
            {
                kcpSessionAbort(s, kKcpCapacityFailure);
                break;
            }
            const IUINT32 current = (IUINT32) now;
            s->dirty              = false;
            ikcp_update(s->kcp, current);
            /* ikcp_update handles periodic flushes. If ikcp_check still returns
             * the current tick, an outstanding segment is due for retransmission. */
            if (s->flush || flush_close_acks ||
                (! s->send_settled && s->kcp->nsnd_buf != 0 && ikcp_check(s->kcp, current) == current))
            {
                s->flush = false;
                ikcp_flush(s->kcp);
            }
        }
        if (s->output_failed)
        {
            kcpSessionAbort(s, kKcpCapacityFailure);
            break;
        }
        if (s->started)
            emitOutput(s);
        if (s->dead || s->quiesced)
            break;
        if (kcp_work_queue_t_is_empty(&s->work) && kcp_packet_queue_t_is_empty(&s->output))
            reconcilePressure(s);
        if (s->dead || s->quiesced || ! s->started || (! s->client && ! s->ready))
            break;
        if (kcp_work_queue_t_is_empty(&s->work) && ! (s->ready && s->dirty) && kcp_packet_queue_t_is_empty(&s->output))
            break;
    }
    s->driving = false;
    if (! s->dead)
        armTimer(s, sessionNow(s));
    kcpSessionRelease(s);
}

static void queueWork(kcp_session_t *s, sbuf_t *buffer, bool wire)
{
    kcpSessionRetain(s);
    if (s->dead || s->quiesced || (! wire && s->closing))
    {
        bufferpoolReuseBuffer(s->config.pool, buffer);
    }
    else
    {
        kcp_work_t event = {.buffer = buffer, .wire = wire};
        if (! bufferbudgetTryReserve(&s->budget, buffer, &event.reservation))
        {
            const buffer_budget_cost_t used   = bufferbudgetGetUsage(&s->budget);
            const buffer_budget_cost_t limits = bufferbudgetGetLimits(&s->budget);
            size_t                     charge;
            if (sbufTryGetQueueCharge(buffer, &charge))
                LOGW("Kcp%s: closing session: %s input retention admission refused "
                     "(retained_bytes=%zu, incoming_bytes=%zu, byte_limit=%zu, retained_charge_bytes=%zu, "
                     "incoming_charge_bytes=%zu, charge_limit_bytes=%zu)",
                     s->client ? "Client" : "Server",
                     wire ? "carrier" : "nested application",
                     used.bytes,
                     sbufGetLength(buffer),
                     limits.bytes,
                     used.charge,
                     charge,
                     limits.charge);
            else
                LOGW("Kcp%s: closing session: input allocation charge is unrepresentable (input_bytes=%zu)",
                     s->client ? "Client" : "Server",
                     sbufGetLength(buffer));
            bufferpoolReuseBuffer(s->config.pool, buffer);
            kcpSessionAbort(s, kKcpCapacityFailure);
        }
        else
        {
            kcp_work_queue_t_push_back(&s->work, event);
            drive(s);
        }
    }
    kcpSessionRelease(s);
}

void kcpSessionSend(kcp_session_t *s, sbuf_t *payload)
{
    /* An outer call can copy its entire accepted input directly into KCP before
     * any callback. Only nested work needs the retained-buffer admission budget. */
    if (! s->driving && ! s->dead && ! s->quiesced && ! s->closing && kcp_work_queue_t_is_empty(&s->work))
    {
        kcpSessionRetain(s);
        processApplication(s, payload);
        bufferpoolReuseBuffer(s->config.pool, payload);
        drive(s);
        kcpSessionRelease(s);
        return;
    }
    queueWork(s, payload, false);
}

void kcpSessionInput(kcp_session_t *s, sbuf_t *packet)
{
    queueWork(s, packet, true);
}

void kcpSessionAppFinish(kcp_session_t *s, void (*before_drain)(void *user))
{
    assert(before_drain != NULL && ! s->local_finish);
    kcpSessionRetain(s);
    if (s->quiesced)
    {
        kcpSessionAbort(s, kKcpAborted);
    }
    else if (! s->dead)
    {
        s->local_finish = true;
        beginClose(s, sessionNow(s));
        before_drain(s->user);
        drive(s);
    }
    kcpSessionRelease(s);
}

void kcpSessionStart(kcp_session_t *s)
{
    kcpSessionRetain(s);
    if (! s->dead && ! s->quiesced)
    {
        s->started = true;
        s->dirty   = true;
        drive(s);
    }
    kcpSessionRelease(s);
}

void kcpSessionSetReady(kcp_session_t *s)
{
    kcpSessionRetain(s);
    if (! s->dead && ! s->quiesced)
    {
        s->ready = true;
        s->dirty = true;
        drive(s);
    }
    kcpSessionRelease(s);
}

void kcpSessionTick(kcp_session_t *s, uint64_t now)
{
    kcpSessionRetain(s);
    s->current_now = now;
    if (! s->dead && ! s->quiesced && s->started)
    {
        s->dirty = ! s->send_settled;
        drive(s);
    }
    kcpSessionRelease(s);
}

void kcpSessionQuiesce(kcp_session_t *s)
{
    s->quiesced = true;
    if (s->timer != NULL)
    {
        weventSetUserData(s->timer, NULL);
        wtimerDelete(s->timer);
        s->timer = NULL;
    }
}

static void timerCallback(wtimer_t *timer)
{
    kcp_session_t *s = weventGetUserdata(timer);
    assert(s != NULL && s->timer == timer);
    kcpSessionTick(s, sessionNow(s));
}

kcp_session_t *kcpSessionCreate(const kcp_config_t *config, const kcp_callbacks_t *callbacks, void *user, bool client,
                                const uint8_t client_nonce[kKcpNonceSize], const uint8_t server_nonce[kKcpNonceSize],
                                const kcp_settings_t *accepted)
{
    assert(config != NULL && callbacks != NULL && callbacks->emit != NULL && config->pool != NULL);
    assert(kcpProtocolMtu(config) >= 50 && config->close_drain_timeout_ms > 0);
    kcp_session_t *s = memoryAllocate(sizeof(*s));
    *s               = (kcp_session_t) {.config     = *config,
                                        .callbacks  = *callbacks,
                                        .user       = user,
                                        .references = 1,
                                        .client     = client,
                                        .settings   = {.close_ms      = config->close_drain_timeout_ms,
                                                       .data_shards   = config->fec_enabled ? config->fec_data_shards : 0,
                                                       .parity_shards = config->fec_enabled ? config->fec_parity_shards : 0}};
    if (accepted != NULL)
    {
        s->settings = *accepted;
    }
    memoryCopy(s->client_nonce, client_nonce, kKcpNonceSize);
    memoryCopy(s->server_nonce, server_nonce, kKcpNonceSize);
    s->last_recv          = sessionNow(s);
    s->handshake_deadline = kcpDeadline(s->last_recv, config->no_recv_timeout_ms);
    s->retry_at           = s->last_recv;
    bufferbudgetInit(&s->budget, (buffer_budget_cost_t) {.bytes = 2U * 1024U * 1024U, .charge = 8U * 1024U * 1024U});
    s->kcp = ikcp_create(0, s);
    ikcp_setoutput(s->kcp, outputKcp);
    ikcp_nodelay(s->kcp,
                 config->kcp_nodelay ? 1 : 0,
                 config->kcp_interval_ms,
                 config->kcp_resend,
                 config->kcp_no_congestion_control ? 1 : 0);
    ikcp_wndsize(s->kcp, config->kcp_send_window, config->kcp_recv_window);
    const int mtu_result = ikcp_setmtu(s->kcp, kcpProtocolMtu(config));
    if (mtu_result != 0)
    {
        LOGF("Kcp: KCP rejected validated packet geometry");
        abortProgramNow(1);
    }
    s->kcp->cwnd      = (IUINT32) config->kcp_initial_cwnd;
    s->kcp->rx_minrto = config->kcp_rx_minrto_ms;
    if (config->fec_enabled)
    {
        s->encoder = kcpFecEncoderCreate(config->fec_data_shards, config->fec_parity_shards);
        s->decoder = kcpFecDecoderCreate(config->fec_data_shards, config->fec_parity_shards);
    }
    if (config->loop != NULL)
    {
        s->timer = wtimerAdd(config->loop, timerCallback, (uint32_t) config->kcp_interval_ms, INFINITE);
    }
    if ((config->fec_enabled && (s->encoder == NULL || s->decoder == NULL)) ||
        (config->loop != NULL && s->timer == NULL))
    {
        s->callbacks.destroy_user = NULL;
        s->dead                   = true;
        kcpSessionRelease(s);
        return NULL;
    }
    if (s->timer != NULL)
    {
        weventSetUserData(s->timer, s);
    }
    return s;
}

bool kcpSessionIsAlive(const kcp_session_t *s)
{
    return ! s->dead;
}
bool kcpSessionIsReady(const kcp_session_t *s)
{
    return s->ready && ! s->dead;
}
bool kcpSessionIsPressured(const kcp_session_t *s)
{
    return s->pressure;
}
const kcp_settings_t *kcpSessionSettings(const kcp_session_t *s)
{
    return &s->settings;
}
const uint8_t *kcpSessionClientNonce(const kcp_session_t *s)
{
    return s->client_nonce;
}
const uint8_t *kcpSessionServerNonce(const kcp_session_t *s)
{
    return s->server_nonce;
}
ikcpcb *kcpSessionControlBlock(kcp_session_t *s)
{
    return s->kcp;
}
uint64_t kcpSessionSendDeadline(const kcp_session_t *s)
{
    return s->send_deadline;
}
uint64_t kcpSessionRetentionDeadline(const kcp_session_t *s)
{
    return s->retention_deadline;
}
bool kcpSessionCloseConfirmed(const kcp_session_t *s)
{
    return s->confirmed;
}
