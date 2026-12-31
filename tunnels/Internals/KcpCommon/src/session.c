#include "KcpCommon/session.h"
#include "../../session_output.h"
#include "buffer_budget.h"
#include "loggers/network_logger.h"

// A complete record can have up to 256 fragments. Its remaining pieces
// must fit even if all shared space belongs to out-of-order segments.
_Static_assert(LARGE_BUFFER_SIZE_RAM_HIGH + 256 * sizeof(struct IKCPSEG) <= IKCP_RECV_RESERVED,
               "KCP head record must fit inside the private reserve");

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

typedef enum kcp_send_phase_e
{
    kSendingData,
    kWaitingForCloseAck,
    kSendConfirmed,
    kPeerDrainComplete,
    kSendExpired,
} kcp_send_phase_t;

struct kcp_session_s
{
    kcp_config_t       config;
    kcp_callbacks_t    callbacks;
    void              *user;
    size_t             references;
    unsigned           sent;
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
    uint64_t           next_update;
    kcp_send_phase_t   send_phase;
    bool               client : 1;
    bool               started : 1;
    bool               ready : 1;
    bool               challenge_received : 1;
    bool               driving : 1;
    bool               receive_pending : 1;
    bool               dirty : 1;
    bool               flush : 1;
    bool               dead : 1;
    bool               quiesced : 1;
    bool               application_closed : 1;
    bool               local_finish : 1;
    bool               peer_closed : 1;
    bool               pressure : 1;
    bool               ping_sent : 1;
    bool               output_failed : 1;
};

/* Peer CLOSE starts the deadline immediately. The application can still
 * own earlier writes while its own Finish waits behind the send gate. */
static bool closing(const kcp_session_t *s)
{
    return s->local_finish || s->peer_closed;
}

static bool sendSettled(const kcp_session_t *s)
{
    return s->send_phase != kSendingData && s->send_phase != kWaitingForCloseAck;
}

static uint64_t sessionNow(kcp_session_t *s)
{
    return s->config.now != NULL    ? s->config.now(s->config.clock_user)
           : s->config.loop != NULL ? wloopNowMonotonicMS(s->config.loop)
                                    : s->current_now;
}

void kcpSessionRetain(kcp_session_t *s)
{
    assert(s != NULL && s->references > 0);
    ++s->references;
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

void kcpSessionRelease(kcp_session_t *s)
{
    assert(s != NULL && s->references > 0);
    if (--s->references != 0)
    {
        return;
    }
    assert(s->dead);
    wtimerDeleteAndClear(&s->timer);
    while (! kcp_work_queue_t_is_empty(&s->work))
    {
        kcp_work_t event = kcp_work_queue_t_pull_front(&s->work);
        bufferbudgetReservationRelease(&event.reservation);
        bufferpoolReuseBuffer(s->config.pool, event.buffer);
    }
    kcp_work_queue_t_drop(&s->work);
    discardOutput(s);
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
        // A service slot can outlive membership in the carrier's 64-session map.
        ikcp_drop_receive(s->kcp);
        wtimerDeleteAndClear(&s->timer);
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
    return stagePacket(s, s->config.options.fec_enabled ? kKcpWireFec : kKcpWirePacket, packet, length);
}

static bool beginOutputBatch(kcp_session_t *s)
{
    assert(kcp_packet_queue_t_is_empty(&s->output) && s->output_bytes == 0);
    /* Budget conservatively for both update and an explicit flush.
     * Each call can emit at most the existing flight plus one send-window of
     * queued PUSHes, ackcount ACKs and two probes. Every datagram contains at
     * least one such segment. FEC completes at most ceil(packet_count/data)
     * parity blocks, including a previously partial block. This bounds exact
     * owned wire copies without capping KCP's configured window or queued data. */
    const kcp_options_t *options   = &s->config.options;
    const uint64_t       window    = min(s->kcp->snd_wnd, s->kcp->rmt_wnd);
    const uint64_t       pushes    = (uint64_t) s->kcp->nsnd_buf + min((uint64_t) s->kcp->nsnd_que, window);
    const uint64_t       records   = 2U * (pushes + s->kcp->ackcount + 2U);
    const uint64_t       mtu       = (uint64_t) s->kcp->mtu;
    const uint64_t       raw_bytes = 2U * (pushes * mtu + ((uint64_t) s->kcp->ackcount + 2U) * kKcpSegmentHeaderSize);
    const uint64_t       parity =
        options->fec_enabled
                  ? ((records + options->fec_data_shards - 1U) / options->fec_data_shards) * options->fec_parity_shards
                  : 0;
    const uint64_t packets = records + parity;
    const uint64_t bytes   = raw_bytes +
                           records * (kKcpEnvelopeSize + (options->fec_enabled ? kKcpFecOuterHeaderSize : 0)) +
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

/* KCP commands PUSH, ACK, WASK and WINS are consecutive on the wire. */
enum
{
    kKcpPush           = 81,
    kKcpWindowTell     = 84,
    kKcpCommandOffset  = 4,
    kKcpFragmentOffset = 5,
    kKcpLengthOffset   = 20,
};

static bool validKcp(const uint8_t *packet, size_t size, bool *has_ping)
{
    if (size == 0)
        return false;

    while (size != 0)
    {
        if (size < kKcpSegmentHeaderSize || readLE32(packet) != 0)
            return false;

        const uint8_t  command = packet[kKcpCommandOffset];
        const uint32_t length  = readLE32(packet + kKcpLengthOffset);
        if (command < kKcpPush || command > kKcpWindowTell || length > size - kKcpSegmentHeaderSize ||
            (command != kKcpPush && length != 0))
            return false;

        /* Only PUSH carries a payload. A PING is one byte with no following fragments. */
        if (length == 1 && packet[kKcpFragmentOffset] == 0 && packet[kKcpSegmentHeaderSize] == kKcpFramePing)
            *has_ping = true;

        packet += kKcpSegmentHeaderSize + length;
        size -= kKcpSegmentHeaderSize + length;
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
    if (ikcp_input(s->kcp, (const char *) packet, (long) size) < 0)
    {
        return false;
    }
    /* A PING retry needs an ACK without another record delivery.
     * Answer window probes promptly even with long update intervals. */
    if (has_ping || s->kcp->probe || s->kcp->ackcount == IKCP_ACK_LIMIT)
    {
        s->dirty = true;
        s->flush = true;
    }
    return true;
}

static int outputKcp(const char *data, int length, ikcpcb *kcp, void *user)
{
    discard        kcp;
    kcp_session_t *s           = user;
    const uint8_t *packet      = (const uint8_t *) data;
    size_t         output_size = (size_t) length;
    if (sendSettled(s))
    {
        /* ikcp_flush emits all ACKs and window probes (header only) before
         * any PUSH. After expiry keep only that control prefix, even for FEC. */
        output_size = 0;
        while (output_size + kKcpSegmentHeaderSize <= (size_t) length &&
               packet[output_size + kKcpCommandOffset] != kKcpPush)
        {
            assert(readLE32(packet + output_size + kKcpLengthOffset) == 0);
            output_size += kKcpSegmentHeaderSize;
        }
        if (output_size == 0)
            return 0;
    }
    bool ok = s->encoder != NULL ? kcpFecEncodePacket(s->encoder, packet, output_size, stageOuter, s)
                                 : stageOuter(s, packet, output_size);
    return ok ? 0 : -1;
}

static void beginClose(kcp_session_t *s, uint64_t now)
{
    if (! closing(s) || now < s->close_started)
    {
        s->close_started = now;
        s->send_deadline = kcpDeadline(now, s->settings.close_ms);
    }
    s->dirty = true;
}

static bool expire(kcp_session_t *s, uint64_t now);

/* Both carrier datagrams and decoded records can queue before the next
 * participant runs. Bound the tier overhead before that first handoff,
 * preserving the selected buffer's prepend space for onward transforms. */
static sbuf_t *deliveryBuffer(buffer_pool_t *pool, size_t size)
{
    const uint16_t    padding = bufferpoolGetLargeBufferPadding(pool);
    buffer_pool_fit_t fit;
    if (! bufferpoolQueryBestFit(pool, size, padding, &fit))
        return NULL;
    if (fit.pooled && fit.allocation_charge - size > kKcpFlightChargeSlack)
        return sbufCreateWithPadding(size, fit.left_padding);
    return bufferpoolGetBestFit(pool, size, padding);
}

static bool emitOutput(kcp_session_t *s)
{
    if (s->dead || s->quiesced || kcp_packet_queue_t_is_empty(&s->output) || expire(s, sessionNow(s)) ||
        kcp_packet_queue_t_is_empty(&s->output))
    {
        return true;
    }
    if (s->callbacks.check_output != NULL && s->callbacks.check_output(s->user, true, s->sent) != kSessionOutputReady)
        return false;
    kcp_packet_t packet = kcp_packet_queue_t_pull_front(&s->output);
    s->output_bytes -= packet.size;
    sbuf_t *buffer = deliveryBuffer(s->config.pool, packet.size);
    if (buffer == NULL)
    {
        LOGW("Kcp%s: aborting session: output buffer geometry refused (packet_bytes=%zu)",
             s->client ? "Client" : "Server",
             packet.size);
        memoryFree(packet.bytes);
        kcpSessionAbort(s, kKcpCapacityFailure);
        return false;
    }
    sbufSetLength(buffer, packet.size);
    memoryCopyLarge(sbufGetMutablePtr(buffer), packet.bytes, packet.size);
    memoryFree(packet.bytes);
    ++s->sent;
    s->callbacks.emit(s->user, buffer);
    return true;
}

static bool expire(kcp_session_t *s, uint64_t now)
{
    if (s->client && ! s->ready && now >= s->handshake_deadline)
    {
        LOGW("KcpClient: closing session: handshake deadline expired "
             "(overdue_ms=%" PRIu64 ", no-recv-timeout-ms=%d)",
             now - s->handshake_deadline,
             s->config.options.no_recv_timeout_ms);
        kcpSessionAbort(s, kKcpHandshakeTimeout);
        return true;
    }
    if (closing(s))
    {
        if (! sendSettled(s) && now >= s->send_deadline)
        {
            s->send_phase = kSendExpired;
            kcpFecEncoderDiscardPending(s->encoder);
            discardOutput(s);
        }
        if (sendSettled(s) && (s->retention_deadline == 0 || now >= s->retention_deadline))
        {
            if (s->send_phase == kSendExpired)
                LOGW("Kcp%s: close delivery unconfirmed at fixed deadline "
                     "(elapsed_ms=%" PRIu64 ", negotiated_close_drain_ms=%u, pending_segments=%u)",
                     s->client ? "Client" : "Server",
                     now - s->close_started,
                     s->settings.close_ms,
                     (unsigned) ikcp_waitsnd(s->kcp));
            const kcp_result_t result = s->send_phase == kSendConfirmed       ? kKcpConfirmed
                                        : s->send_phase == kPeerDrainComplete ? kKcpPeerDrained
                                                                              : kKcpUnconfirmed;
            kcpSessionAbort(s, result);
            return true;
        }
    }
    else if (s->ready && now >= kcpDeadline(s->last_recv, s->config.options.no_recv_timeout_ms))
    {
        LOGW("Kcp%s: closing session: receive idle deadline expired "
             "(idle_ms=%" PRIu64 ", no-recv-timeout-ms=%d)",
             s->client ? "Client" : "Server",
             now - s->last_recv,
             s->config.options.no_recv_timeout_ms);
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

static void markReady(kcp_session_t *s)
{
    /* Only the negotiated deadline is authoritative. A partial batch must
     * not consume the peer's entire close budget under automatic tuning. */
    if (s->config.options.default_ack_batch && s->settings.close_ms <= s->kcp->interval)
        s->config.options.kcp_ack_batch = 1;
    s->ready = true;
    s->dirty = true;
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
        if (closing(s))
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
            s->last_recv = now;
            markReady(s);
        }
        return;
    }
    if (! s->ready || wire.kind != (s->config.options.fec_enabled ? kKcpWireFec : kKcpWirePacket))
    {
        return;
    }
    /* Each peer chooses its own sending budget. Receive against the protocol
     * maximum, not this endpoint's potentially smaller outgoing packet size. */
    if (wire.body_len > (size_t) kKcpMaximumPacketSize + (s->config.options.fec_enabled ? kKcpFecOuterHeaderSize : 0))
    {
        return;
    }
    if (s->config.options.fec_enabled)
    {
        if (wire.body_len < kKcpSegmentHeaderSize + kKcpFecOuterHeaderSize)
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
    /* ikcp_input samples RTT from current. Updating the clock must not run a
     * periodic flush ahead of the ACKs (including any recovered by FEC). */
    s->kcp->current  = (IUINT32) now;
    const bool valid = s->decoder != NULL ? kcpFecDecodePacket(s->decoder, wire.body, wire.body_len, inputKcp, s)
                                          : inputKcp(s, wire.body, wire.body_len);
    if (valid)
    {
        s->last_recv = now;
        s->ping_sent = false;
        s->dirty     = true;
        /* Ordinary input follows kcp-ack-batch. ACK-only retention has no interval update,
         * so every valid input flushes there, including window probes. */
        const int ack_batch = s->config.options.kcp_ack_batch;
        if (ack_batch == 1 || sendSettled(s) || (ack_batch > 1 && s->kcp->ackcount >= (IUINT32) ack_batch))
        {
            s->flush = true;
        }
    }
}

static void sendRecord(kcp_session_t *s, const char *record, int length)
{
    // Each local record occupies one segment, including the DATA flag.
    assert(! s->kcp->stream && length > 0 && (IUINT32) length <= s->kcp->mss);
    const int result = ikcp_send(s->kcp, record, length);
    if (result != length)
    {
        LOGF("Kcp: KCP refused a validated record (length %d, result %d)", length, result);
        abortProgramNow(1);
    }
}

static void processApplication(kcp_session_t *s, sbuf_t *buffer)
{
    if (sendSettled(s))
    {
        return;
    }
    /* ikcp_send copies the record synchronously. Each consumed chunk leaves
     * headroom for the next flag, even if the original buffer had none. */
    const size_t chunk_size = s->kcp->mss - kKcpFrameHeaderSize;
    while (sbufGetLength(buffer) != 0)
    {
        const size_t chunk  = min(sbufGetLength(buffer), chunk_size);
        const int    length = (int) chunk + kKcpFrameHeaderSize;
        if (sbufGetHeadroom(buffer) >= kKcpFrameHeaderSize)
        {
            uint8_t *frame = sbufShiftLeft(buffer, kKcpFrameHeaderSize);
            frame[0]       = kKcpFrameData;
            sendRecord(s, (const char *) frame, length);
            sbufShiftRight(buffer, length);
        }
        else
        {
            uint8_t *frame = memoryAllocate(length);
            frame[0]       = kKcpFrameData;
            memoryCopyLarge(frame + kKcpFrameHeaderSize, sbufGetRawPtr(buffer), chunk);
            sendRecord(s, (const char *) frame, length);
            memoryFree(frame);
            sbufShiftRight(buffer, chunk);
        }
    }
    s->dirty = true;
}

static void receiveRecords(kcp_session_t *s)
{
    s->receive_pending = false;
    while (! s->dead && ! s->quiesced)
    {
        const uint64_t now = sessionNow(s);
        if (expire(s, now))
        {
            return;
        }
        const int peek = ikcp_peeksize(s->kcp);
        if (peek < 0)
        {
            // An incomplete head must still be able to finish in the
            // configured window and the worker's receive buffer.
            const ikcpcb *kcp = s->kcp;
            if (kcp->nrcv_que &&
                (kcp->nrcv_que >= kcp->rcv_wnd || kcp->rcv_queued_bytes - kcp->nrcv_que * sizeof(struct IKCPSEG) >
                                                      bufferpoolGetLargeBufferSize(s->config.pool)))
            {
                LOGW("Kcp%s: incomplete record exceeds receive capacity (fragments=%u, queued_bytes=%zu)",
                     s->client ? "Client" : "Server",
                     (unsigned) kcp->nrcv_que,
                     kcp->rcv_queued_bytes);
                kcpSessionAbort(s, kKcpProtocolFailure);
                return;
            }
            if (s->kcp->rcv_paused)
            {
                // Don't wait for a peer probe to resume a stalled upload.
                ikcp_pause_receive(s->kcp, 0);
                s->flush = true;
            }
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
        /* A live reader can hold a suffix, including an ordered CLOSE.
         * Consume and validate obsolete replies so later ACKs can release
         * the last write. Single-byte controls need no Payload admission. */
        session_output_result_t output = kSessionOutputReady;
        if (peek > 1 && ! closing(s) && s->callbacks.check_output != NULL)
            output = s->callbacks.check_output(s->user, false, s->sent);
        if (output == kSessionOutputWait || output == kSessionOutputPaused)
        {
            // A dispatcher handoff or a yield is transient. Only actual
            // application pressure should close the advertised window.
            if (output == kSessionOutputPaused && ! s->kcp->rcv_paused)
            {
                ikcp_pause_receive(s->kcp, 1);
                s->flush = true;
            }
            s->receive_pending = true;
            return;
        }
        sbuf_t *buffer = deliveryBuffer(s->config.pool, (size_t) peek);
        if (buffer == NULL)
        {
            kcpSessionAbort(s, kKcpCapacityFailure);
            return;
        }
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
            if (output == kSessionOutputReady && ! closing(s) && sbufGetLength(buffer) != 0 &&
                s->callbacks.payload != NULL)
            {
                ++s->sent;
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
                if (s->send_phase != kSendConfirmed)
                {
                    s->retention_deadline = kcpDeadline(now, s->settings.close_ms);
                }
                /* The peer's ACK can now progress. A sealed application
                 * still owns the sends ahead of its pending local Finish. */
                s->flush = true;
                bufferpoolReuseBuffer(s->config.pool, buffer);
                s->application_closed = ! s->callbacks.peer_close || s->callbacks.peer_close(s->user);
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
    if (! s->application_closed || sendSettled(s) || ! s->ready || ! kcp_work_queue_t_is_empty(&s->work))
    {
        return;
    }
    if (ikcp_waitsnd(s->kcp) != 0)
    {
        return;
    }
    if (s->local_finish && s->send_phase == kSendingData)
    {
        const uint8_t close = kKcpFrameClose;
        sendRecord(s, (const char *) &close, 1);
        s->send_phase = kWaitingForCloseAck;
        s->dirty      = true;
        s->flush      = true;
        return;
    }

    kcpFecEncoderDiscardPending(s->encoder);
    if (s->send_phase == kWaitingForCloseAck)
    {
        s->send_phase         = kSendConfirmed;
        s->retention_deadline = kcpDeadline(now, s->settings.close_ms);
    }
    else
    {
        s->send_phase = kPeerDrainComplete;
    }
}

static void reconcilePressure(kcp_session_t *s)
{
    if (s->application_closed || s->callbacks.pressure == NULL)
    {
        return;
    }
    int limit = s->config.options.kcp_send_buffer_limit;
    if (limit == 0)
    {
        const uint64_t inferred = (uint64_t) s->kcp->snd_wnd + s->kcp->rmt_wnd + 10U;
        limit                   = (int) min(inferred, (uint64_t) INT_MAX);
    }
    const int queued = ikcp_waitsnd(s->kcp);
    if ((! s->pressure && queued > limit) || (s->pressure && queued < limit))
    {
        s->pressure = ! s->pressure;
        s->callbacks.pressure(s->user, s->pressure);
    }
}

static bool hasKcpWork(const ikcpcb *kcp)
{
    return kcp->nsnd_que != 0 || kcp->nsnd_buf != 0 || kcp->ackcount != 0 || kcp->probe != 0 || kcp->rmt_wnd == 0;
}

static void armTimer(kcp_session_t *s, uint64_t now)
{
    if (s->timer == NULL || s->dead || s->quiesced || ! s->started)
    {
        return;
    }
    uint64_t next;
    const bool waiting = ! kcp_packet_queue_t_is_empty(&s->output);
    if (sendSettled(s))
    {
        next = s->retention_deadline;
    }
    else if (! s->ready)
    {
        next = waiting ? s->handshake_deadline : min(s->retry_at, s->handshake_deadline);
        if (closing(s))
            next = min(next, s->send_deadline);
    }
    else
    {
        next = closing(s) ? s->send_deadline : kcpDeadline(s->last_recv, s->config.options.no_recv_timeout_ms);
        if (! waiting && ! closing(s) && ! s->ping_sent)
            next = min(next, kcpDeadline(s->last_recv, s->config.options.ping_interval_ms));
        /* Idle sessions need only ping/expiry. New input runs the driver immediately. */
        if (! waiting && hasKcpWork(s->kcp))
            next = min(next, s->next_update);
    }
    uint64_t delay = next > now ? next - now : 1U;
    wtimerReset(s->timer, delay > UINT32_MAX ? UINT32_MAX : (uint32_t) delay);
}

static void consumeWork(kcp_session_t *s)
{
    while (! s->dead && ! s->quiesced && ! kcp_work_queue_t_is_empty(&s->work))
    {
        const uint64_t now = sessionNow(s);
        if (expire(s, now))
            return;
        const kcp_work_t *front = kcp_work_queue_t_front(&s->work);
        if (front->wire && ! s->client && ! s->ready)
            return;

        kcp_work_t event = kcp_work_queue_t_pull_front(&s->work);
        if (event.wire)
            processWire(s, event.buffer, now);
        else
            processApplication(s, event.buffer);
        bufferpoolReuseBuffer(s->config.pool, event.buffer);
        bufferbudgetReservationRelease(&event.reservation);
        if (s->ready && event.wire && ! s->receive_pending)
            receiveRecords(s);
        if (! kcp_packet_queue_t_is_empty(&s->output))
            return;
    }
}

static void updateKcp(kcp_session_t *s, uint64_t now)
{
    if (! closing(s) && ! s->ping_sent && now >= kcpDeadline(s->last_recv, s->config.options.ping_interval_ms))
    {
        // A PING is a PUSH and cannot leave a zero-window sender. A
        // window probe can still make a round trip if both readers pause.
        if (s->kcp->rmt_wnd == 0)
            ikcp_probe_window(s->kcp);
        else
        {
            const uint8_t ping = kKcpFramePing;
            sendRecord(s, (const char *) &ping, 1);
        }
        s->ping_sent = true;
        s->flush     = true;
    }
    /* Duplicate CLOSEs need prompt ACKs even when reverse data is still draining. */
    const bool flush = s->flush || ((s->peer_closed || sendSettled(s)) && s->kcp->ackcount != 0);
    s->dirty         = false;
    s->flush         = false;
    if (! flush && (sendSettled(s) || now < s->next_update))
        return;

    if (! beginOutputBatch(s))
    {
        kcpSessionAbort(s, kKcpCapacityFailure);
        return;
    }
    ikcpcb       *kcp            = s->kcp;
    const IUINT32 current        = (IUINT32) now;
    const IUINT32 previous_flush = kcp->ts_flush;
    const bool    first_update   = ! kcp->updated;
    ikcp_update(kcp, current);
    /* A periodic update already flushes everything. Otherwise a retransmission
     * may be due between ticks, or a control record may require an early flush. */
    const bool flushed = first_update || previous_flush != kcp->ts_flush;
    if (! flushed && (flush || (kcp->nsnd_buf != 0 && ikcp_check(kcp, current) == current)))
        ikcp_flush(kcp);

    /* Only a flush can schedule a new retransmission. An intervening ACK can
     * remove one, so this cached deadline can wake us early but never late. */
    s->next_update = kcpDeadline(now, ikcp_check(kcp, current) - current);
}

static void drive(kcp_session_t *s)
{
    if (s->driving || s->dead || s->quiesced || (s->callbacks.admit && ! s->callbacks.admit(s->user)))
        return;

    kcpSessionRetain(s);
    s->driving = true;
    s->sent    = 0;
    // Retry a parked application once per entry, never once per outgoing
    // packet. Incoming ACKs and window probes can run independently.
    if (s->receive_pending)
        receiveRecords(s);
    for (;;)
    {
        if (s->ready || kcp_packet_queue_t_is_empty(&s->output))
            consumeWork(s);
        const uint64_t now = sessionNow(s);
        if (s->dead || s->quiesced || expire(s, now))
            break;
        if (s->ready)
            closeProgress(s, now);

        /* Nested ACK/input work is consumed between handoffs to release its
         * sbuf budget. The immutable older output batch retains FIFO priority;
         * no new update/flush may append another library batch before it drains. */
        if (! kcp_packet_queue_t_is_empty(&s->output))
        {
            if (! s->started || ! emitOutput(s))
                break;
            continue;
        }
        if (s->started && s->client && ! s->ready && now >= s->retry_at)
        {
            stageHandshake(s);
            s->retry_at = kcpDeadline(now, kKcpHandshakeRetryMs);
        }
        if (s->started && s->ready)
            updateKcp(s, now);
        if (s->dead)
            break;
        if (s->output_failed)
        {
            kcpSessionAbort(s, kKcpCapacityFailure);
            break;
        }
        if (s->started && ! emitOutput(s))
            break;
        if (s->dead || s->quiesced)
            break;
        if (kcp_work_queue_t_is_empty(&s->work) && kcp_packet_queue_t_is_empty(&s->output))
            reconcilePressure(s);
        if (s->dead || s->quiesced || ! s->started || (! s->client && ! s->ready))
            break;
        if (kcp_work_queue_t_is_empty(&s->work) && ! (s->ready && s->dirty) && kcp_packet_queue_t_is_empty(&s->output))
            break;
    }
    if (! s->dead && ! s->quiesced && ! s->pressure)
        reconcilePressure(s);
    s->driving = false;
    if (! s->dead)
        armTimer(s, sessionNow(s));
    kcpSessionRelease(s);
}

void kcpSessionContinue(void *session)
{
    drive(session);
}

static void queueWork(kcp_session_t *s, sbuf_t *buffer, bool wire)
{
    if (s->dead || s->quiesced || (! wire && s->application_closed))
    {
        bufferpoolReuseBuffer(s->config.pool, buffer);
    }
    else
    {
        if (wire && s->driving)
            buffer = kcpCompactWireInput(s->config.pool, buffer);
        kcp_work_t event = {.buffer = buffer, .wire = wire};
        if (! bufferbudgetTryReserve(&s->budget, buffer, &event.reservation))
        {
            const buffer_budget_cost_t used   = bufferbudgetGetUsage(&s->budget);
            const buffer_budget_cost_t limits = bufferbudgetGetLimits(&s->budget);
            LOGW("Kcp%s: closing session: %s input retention admission refused "
                 "(retained_bytes=%zu, incoming_bytes=%zu, byte_limit=%zu, retained_charge_bytes=%zu, "
                 "incoming_charge_bytes=%zu, charge_limit_bytes=%zu)",
                 s->client ? "Client" : "Server",
                 wire ? "carrier" : "nested application",
                 used.bytes,
                 sbufGetLength(buffer),
                 limits.bytes,
                 used.charge,
                 sbufGetQueueCharge(buffer),
                 limits.charge);
            bufferpoolReuseBuffer(s->config.pool, buffer);
            kcpSessionAbort(s, kKcpCapacityFailure);
        }
        else
        {
            kcp_work_queue_t_push_back(&s->work, event);
            drive(s);
        }
    }
}

void kcpSessionSend(kcp_session_t *s, sbuf_t *payload)
{
    /* An outer call can copy its entire accepted input directly into KCP before
     * any callback. Only nested work needs the retained-buffer admission budget. */
    if (! s->driving && ! s->dead && ! s->quiesced && ! s->application_closed && kcp_work_queue_t_is_empty(&s->work))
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

void kcpSessionAppFinish(kcp_session_t *s, uint64_t submitted_ms)
{
    assert(! s->local_finish);
    kcpSessionRetain(s);
    if (s->quiesced)
    {
        kcpSessionAbort(s, kKcpAborted);
    }
    else if (! s->dead)
    {
        beginClose(s, submitted_ms);
        s->local_finish = true;
        s->application_closed = true;
        /* The next periodic update can fall after the negotiated deadline. */
        s->flush = true;
        drive(s);
    }
    kcpSessionRelease(s);
}

void kcpSessionStart(kcp_session_t *s)
{
    if (! s->dead && ! s->quiesced)
    {
        s->started = true;
        s->dirty   = true;
        drive(s);
    }
}

void kcpSessionSetReady(kcp_session_t *s)
{
    if (! s->dead && ! s->quiesced)
    {
        markReady(s);
        drive(s);
    }
}

void kcpSessionTick(kcp_session_t *s, uint64_t now)
{
    s->current_now = now;
    if (! s->dead && ! s->quiesced && s->started)
    {
        s->dirty = ! sendSettled(s);
        drive(s);
    }
}

void kcpSessionQuiesce(kcp_session_t *s)
{
    s->quiesced = true;
    wtimerDeleteAndClear(&s->timer);
}

static void runSessionTimer(void *userdata)
{
    kcp_session_t *s = userdata;
    kcpSessionTick(s, sessionNow(s));
}

static void timerCallback(wtimer_t *timer)
{
    kcp_session_t *s = weventGetUserdata(timer);
    assert(s && s->timer == timer);
    sessionRunWake(s->config.output, runSessionTimer, s);
}

kcp_session_t *kcpSessionCreate(const kcp_config_t *config, const kcp_callbacks_t *callbacks, void *user, bool client,
                                const uint8_t client_nonce[kKcpNonceSize], const uint8_t server_nonce[kKcpNonceSize],
                                const kcp_settings_t *accepted)
{
    assert(config != NULL && callbacks != NULL && callbacks->emit != NULL && config->pool != NULL);
    const kcp_options_t *options = &config->options;
    assert(kcpProtocolMtu(options) >= kKcpMinimumPacketSize && options->close_drain_timeout_ms > 0);
    kcp_session_t *s = memoryAllocate(sizeof(*s));
    *s               = (kcp_session_t) {.config     = *config,
                                        .callbacks  = *callbacks,
                                        .user       = user,
                                        .references = 1,
                                        .client     = client,
                                        .settings   = {.close_ms      = options->close_drain_timeout_ms,
                                                       .data_shards   = options->fec_data_shards,
                                                       .parity_shards = options->fec_parity_shards}};
    if (accepted != NULL)
    {
        s->settings = *accepted;
    }
    memoryCopy(s->client_nonce, client_nonce, kKcpNonceSize);
    memoryCopy(s->server_nonce, server_nonce, kKcpNonceSize);
    s->last_recv          = sessionNow(s);
    s->handshake_deadline = kcpDeadline(s->last_recv, options->no_recv_timeout_ms);
    s->retry_at           = s->last_recv;
    bufferbudgetInit(&s->budget, (buffer_budget_cost_t) {.bytes = kKcpInputByteLimit, .charge = kKcpInputChargeLimit});
    s->kcp = ikcp_create(0, s);
    s->kcp->rcv_shared_bytes = config->carrier_receive_charge;
    // Keep an ordered CLOSE behind earlier unread records. Neither a
    // selective ACK nor cumulative UNA can escape in a reverse flush.
    s->kcp->defer_ack_byte = kKcpFrameClose;
    ikcp_setoutput(s->kcp, outputKcp);
    ikcp_nodelay(s->kcp,
                 options->kcp_nodelay ? 1 : 0,
                 options->kcp_interval_ms,
                 options->kcp_resend,
                 options->kcp_no_congestion_control ? 1 : 0);
    ikcp_wndsize(s->kcp, options->kcp_send_window, options->kcp_recv_window);
    const int mtu_result = ikcp_setmtu(s->kcp, kcpProtocolMtu(options));
    if (mtu_result != 0)
    {
        LOGF("Kcp: KCP rejected validated packet geometry");
        abortProgramNow(1);
    }
    s->kcp->cwnd = (IUINT32) options->kcp_initial_cwnd;
    /* Seed congestion credit in bytes as well as segments. Validated CWND
     * and MSS each fit in 16 bits, so their product fits in KCP's incr. */
    s->kcp->incr      = s->kcp->cwnd * s->kcp->mss;
    s->kcp->rx_minrto = options->kcp_rx_minrto_ms;
    s->kcp->rx_rto    = max(s->kcp->rx_rto, s->kcp->rx_minrto);
    if (options->fec_enabled)
    {
        s->encoder = kcpFecEncoderCreate(options->fec_data_shards, options->fec_parity_shards);
        s->decoder = kcpFecDecoderCreate(options->fec_data_shards, options->fec_parity_shards);
    }
    if (config->loop != NULL)
    {
        s->timer = wtimerAdd(config->loop, timerCallback, (uint32_t) options->kcp_interval_ms, INFINITE);
    }
    if ((options->fec_enabled && (s->encoder == NULL || s->decoder == NULL)) ||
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

static bool hasPendingData(const struct IQUEUEHEAD *queue)
{
    // processApplication splits DATA before sendRecord. Only controls
    // occupy a single byte. An unacknowledged PING can outlive all DATA.
    for (const struct IQUEUEHEAD *entry = queue->next; entry != queue; entry = entry->next)
    {
        const struct IKCPSEG *segment = iqueue_entry(entry, struct IKCPSEG, node);
        if (segment->len > kKcpFrameHeaderSize)
            return true;
    }
    return false;
}

bool kcpSessionCanFinishReader(const kcp_session_t *s)
{
    // An ordered peer CLOSE proves that all preceding DATA left KCP.
    // An attached reader can still owe writes in the opposite direction.
    if (! s->peer_closed || s->quiesced)
        return false;
    c_foreach(item, kcp_work_queue_t, s->work) if (! item.ref->wire && sbufGetLength(item.ref->buffer)) return false;
    return ! hasPendingData(&s->kcp->snd_queue) && ! hasPendingData(&s->kcp->snd_buf);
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
    return s->send_phase == kSendConfirmed;
}
