#include "GnsCommon/session.h"
#include "../../session_output.h"

#include "GnsCommon/engine.h"
#include "GnsCommon/port.h"
#include "buffer_budget.h"
#include "loggers/network_logger.h"

enum
{
    /* Input that arrives from inside a callback waits for the call that is already driving. These bound it. */
    kGnsSessionNestedBytes  = 2 * 1024 * 1024,
    kGnsSessionNestedCharge = 8 * 1024 * 1024,
    /* How often a drive takes what GNS's own thread left in the port before it lets the worker do other work. */
    kGnsSessionRounds = 4,
    /* GNS runs its own timers. The session's timer only carries its deadlines and looks for what GNS decided on
     * its service thread, such as a timeout. */
    kGnsSessionPollConnectingMs = 250,
    kGnsSessionPollConnectedMs  = 1000,
    /* GNS keeps a closed connection for five seconds to answer late packets. The session keeps its endpoint and its
     * carrier this long for the same purpose: long enough for what was already on its way. */
    kGnsSessionCloseLingerMs   = 1000,
    kGnsEndReasonTimeoutRemote = 4001, /* k_ESteamNetConnectionEnd_Remote_Timeout */
    kGnsEndReasonTimeoutLocal  = 5003, /* k_ESteamNetConnectionEnd_Misc_Timeout */
};

typedef struct gns_work_s
{
    sbuf_t                     *buffer;
    bool                        is_datagram; /* a carrier datagram; otherwise application bytes */
    buffer_budget_reservation_t reservation;
} gns_work_t;
#define i_type gns_work_queue_t
#define i_key  gns_work_t
#include "stc/deque.h"

#define i_type gns_staged_queue_t
#define i_key  sbuf_t *
#include "stc/deque.h"

struct gns_session_s
{
    gns_session_config_t     config;
    gns_session_callbacks_t  callbacks;
    void                    *user;
    size_t                   references;
    unsigned                 sent;
    gns_port_t              *port;
    gns_external_endpoint_t *endpoint;
    gns_external_addr_t      address; /* the endpoint's registration key */
    gns_external_addr_t      peer;    /* server: the source address its carrier's datagrams are given */
    uint32_t                 listen;
    uint32_t                 connection;
    wtimer_t                *timer;
    gns_work_queue_t         work;        /* input not yet given to GNS, oldest first */
    gns_staged_queue_t       inbound;     /* stream bytes taken from GNS and not yet handed to the owner */
    gns_port_datagram_t     *outbound;    /* remainder of one bounded batch taken from the port */
    buffer_budget_t          budget;      /* bounds what work may retain */
    uint64_t                 outstanding; /* queued plus unacknowledged bytes: last reading plus later writes */
    size_t                   outstanding_messages; /* native queued and retained messages, plus later writes */
    uint64_t                 timer_deadline_us;    /* requested wakeup of the armed one-shot */
    uint64_t                 connect_deadline_us;
    uint64_t                 close_deadline_us;
    uint64_t                 linger_deadline_us;
    uint64_t                 progress_deadline_us; /* zero when no ACK wait is active */
    bool                     started : 1;
    bool                     driving : 1;
    bool                     dead : 1;
    bool                     quiesced : 1;
    bool                     carrier_finishing : 1;
    bool                     closing : 1;    /* no more application bytes are accepted */
    bool                     close_sent : 1; /* this side closed the native connection */
    bool                     connected : 1;
    bool                     send_pressure : 1;
};

static uint64_t sessionDeadline(uint64_t start_us, uint32_t interval_ms)
{
    const uint64_t interval_us = (uint64_t) interval_ms * 1000U;
    return start_us > UINT64_MAX - interval_us ? UINT64_MAX : start_us + interval_us;
}

static const char *sessionRole(const gns_session_t *s)
{
    return s->config.client ? "Client" : "Server";
}

static void sessionDiscardInbound(gns_session_t *s)
{
    while (! gns_staged_queue_t_is_empty(&s->inbound))
    {
        bufferpoolReuseBuffer(s->config.pool, gns_staged_queue_t_pull_front(&s->inbound));
    }
}

static void sessionReceive(gns_session_t *s);

void gnsSessionRetain(gns_session_t *s)
{
    assert(s != NULL && s->references > 0);
    ++s->references;
}

void gnsSessionRelease(gns_session_t *s)
{
    assert(s != NULL && s->references > 0);
    if (--s->references != 0)
    {
        return;
    }
    assert(s->dead);
    wtimerDeleteAndClear(&s->timer);
    while (! gns_work_queue_t_is_empty(&s->work))
    {
        gns_work_t event = gns_work_queue_t_pull_front(&s->work);
        bufferbudgetReservationRelease(&event.reservation);
        bufferpoolReuseBuffer(s->config.pool, event.buffer);
    }
    gns_work_queue_t_drop(&s->work);
    sessionDiscardInbound(s);
    gns_staged_queue_t_drop(&s->inbound);
    while (s->outbound != NULL)
    {
        gns_port_datagram_t *packet = s->outbound;
        s->outbound                 = packet->next;
        gnsPortDatagramFree(packet);
    }
    bufferbudgetAssertEmpty(&s->budget);
    gnsPortRelease(s->port);
    if (s->callbacks.destroy_user != NULL)
    {
        s->callbacks.destroy_user(s->user);
    }
    memoryFree(s);
}

/* Gives back what GNS holds for the session and cuts the port off. Nothing reaches the session from GNS after it:
 * the close notice that GNS writes here is discarded with the rest of the port. */
static void sessionTeardown(gns_session_t *s)
{
    if (s->connection != 0 && ! s->close_sent)
    {
        s->close_sent = true;
        gnsEngineClose(s->connection);
    }
    if (s->listen != 0)
    {
        /* Also ends a connection that was admitted and never reached the session. */
        gnsEngineCloseListen(s->listen);
        s->listen = 0;
    }
    gnsPortDetach(s->port);
    const uint64_t refused = gnsPortRefusedDatagrams(s->port);
    if (refused != 0)
    {
        LOGD("Gns%s: carrier queue filled (carrier-queue-limit=%u, refused_datagrams=%llu)",
             sessionRole(s),
             s->config.settings.carrier_queue_limit,
             (unsigned long long) refused);
    }
    if (s->endpoint != NULL)
    {
        gns_external_endpoint_release(s->endpoint);
        s->endpoint = NULL;
    }
}

void gnsSessionAbort(gns_session_t *s, gns_session_result_t result)
{
    gnsSessionRetain(s);
    if (! s->dead)
    {
        s->dead = true;
        wtimerDeleteAndClear(&s->timer);
        if (s->endpoint != NULL)
            sessionTeardown(s);
        s->callbacks.terminal(s->user, result);
    }
    gnsSessionRelease(s);
}

/* Takes what GNS left in the port: the datagrams go to the carrier, and a server learns its connection here. Every
 * datagram is copied into a buffer of this worker's pool. */
static void sessionEmit(gns_session_t *s, bool terminal)
{
    if (s->outbound == NULL)
    {
        uint32_t incoming;
        s->outbound = gnsPortTake(s->port, &incoming);
        if (s->connection == 0 && ! s->close_sent)
            s->connection = incoming;
    }
    while (! s->dead && ! s->quiesced && s->outbound != NULL)
    {
        if (s->callbacks.check_output != NULL &&
            s->callbacks.check_output(s->user, true, s->sent, terminal) != kSessionOutputReady)
            return;
        gns_port_datagram_t *datagram = s->outbound;
        sbuf_t              *packet   = bufferpoolGetBestFit(s->config.pool, datagram->length, 0);
        sbufSetLength(packet, datagram->length);
        memoryCopy(sbufGetMutablePtr(packet), datagram->bytes, datagram->length);
        s->outbound = datagram->next;
        gnsPortDatagramFree(datagram);
        ++s->sent;
        s->callbacks.emit(s->user, packet);
    }
}

/* Ends a session that this side decided to stop. The native close goes out first, so the peer stops now and not
 * at its own timeout. Only the driving call uses this; an owner's abort emits nothing. */
static void sessionFail(gns_session_t *s, gns_session_result_t result)
{
    assert(s->driving && ! s->dead);
    s->closing = true;
    if (s->connection != 0 && ! s->close_sent)
    {
        s->close_sent = true;
        gnsEngineClose(s->connection);
        sessionEmit(s, true);
    }
    if (! s->dead)
    {
        gnsSessionAbort(s, result);
    }
}

static bool sessionExpire(gns_session_t *s, uint64_t now_us)
{
    if (s->close_sent)
    {
        if (now_us >= s->linger_deadline_us)
        {
            gnsSessionAbort(s, kGnsSessionClosed);
            return true;
        }
        return false;
    }
    if (s->closing && now_us >= s->close_deadline_us)
    {
        LOGW("Gns%s: close delivery unconfirmed at the fixed deadline "
             "(close-drain-timeout-ms=%u, unacknowledged_bytes=%llu)",
             sessionRole(s),
             s->config.settings.close_drain_timeout_ms,
             (unsigned long long) s->outstanding);
        sessionFail(s, kGnsSessionDrainTimeout);
        return true;
    }
    if (! s->connected && now_us >= s->connect_deadline_us)
    {
        LOGD("Gns%s: closing carrier: no native connection (timeout-initial-ms=%u)",
             sessionRole(s),
             s->config.settings.timeout_initial_ms);
        sessionFail(s, kGnsSessionConnectTimeout);
        return true;
    }
    return false;
}

/* Asks GNS for the listen socket or the connection. A client's first datagram is in the port when this returns. */
static bool sessionOpen(gns_session_t *s)
{
    const gns_settings_t      *settings = &s->config.settings;
    const gns_engine_options_t options  = {
         .packet_size          = (int32_t) settings->packet_size,
         .send_rate            = (int32_t) settings->send_rate,
         .nagle_time_us        = (int32_t) settings->nagle_time_us,
         .timeout_initial_ms   = (int32_t) settings->timeout_initial_ms,
         .timeout_connected_ms = (int32_t) settings->no_recv_timeout_ms,
         .receive_buffer       = (int32_t) settings->receive_buffer_limit,
         .receive_messages     = (int32_t) settings->receive_messages_limit,
         .receive_message_max  = (int32_t) (settings->receive_buffer_limit / 2U),
    };
    if (s->config.client)
    {
        s->connection = gnsEngineConnect(&s->address, &options);
        return s->connection != 0;
    }
    s->listen = gnsEngineListen(&s->address, &options, gnsPortToken(s->port));
    return s->listen != 0;
}

/* GNS's reliable stream header has one byte and a length varint above 31 bytes. This session exclusively
 * sends reliable messages on lane zero, so the native header has no message number gaps to encode. */
static uint32_t sessionFramingSize(uint32_t length)
{
    assert(length <= kGnsMessageBytesMaximum);
    return 1U + (length >= 32U) + (length >= 4096U);
}

/* Gives accepted application bytes to GNS as messages of at most 65,536 bytes. Check the absolute window
 * and native message ceiling before submitting any part of this write. */
static bool sessionWrite(gns_session_t *s, const sbuf_t *payload)
{
    const size_t length = sbufGetLength(payload);
    if (length == 0 || s->connection == 0 || s->close_sent)
    {
        return true;
    }
    const size_t   full_chunks = length / kGnsMessageBytesMaximum;
    const uint32_t tail        = (uint32_t) (length % kGnsMessageBytesMaximum);
    const size_t   chunks      = full_chunks + (tail != 0);
    const uint64_t framing     = (uint64_t) full_chunks * sessionFramingSize(kGnsMessageBytesMaximum) +
                             (tail != 0 ? sessionFramingSize(tail) : 0);
    const uint64_t window = gnsSettingsSendBudget(&s->config.settings);
    assert(s->config.settings.send_hard_limit <= window);
    assert(s->outstanding_messages <= kGnsMessagesHardLimit);
    if (length > window || s->outstanding > s->config.settings.send_hard_limit ||
        (uint64_t) length + framing > window - s->outstanding ||
        chunks > kGnsMessagesHardLimit - s->outstanding_messages)
    {
        LOGW("Gns%s: closing session: the send limit refused a payload "
             "(unacknowledged_bytes=%llu, unacknowledged_messages=%zu, send-buffer-limit=%u, payload_bytes=%zu)",
             sessionRole(s),
             (unsigned long long) s->outstanding,
             s->outstanding_messages,
             s->config.settings.send_buffer_limit,
             length);
        return false;
    }
    const uint8_t *bytes = sbufGetRawPtr(payload);
    for (size_t offset = 0; offset < length;)
    {
        const uint32_t          chunk  = (uint32_t) min(length - offset, (size_t) kGnsMessageBytesMaximum);
        const gns_engine_send_t result = gnsEngineSend(s->connection, bytes + offset, chunk);
        if (result == kGnsEngineSendFailed)
        {
            return true; /* the connection is gone; the status that is read next ends the session */
        }
        if (result == kGnsEngineSendRefused)
        {
            LOGW("Gns%s: closing session: GNS refused a message below the session's own limit", sessionRole(s));
            return false;
        }
        if (s->connected && s->outstanding == 0)
        {
            s->progress_deadline_us = sessionDeadline(getHRTimeUs(), s->config.settings.no_recv_timeout_ms);
        }
        offset += chunk;
        s->outstanding += chunk + sessionFramingSize(chunk);
        ++s->outstanding_messages;
    }
    return true;
}

static void sessionFlushInbound(gns_session_t *s)
{
    while (! s->dead && ! s->quiesced && ! gns_staged_queue_t_is_empty(&s->inbound))
    {
        session_output_result_t output = kSessionOutputReady;
        if (s->closing || ! s->callbacks.payload)
            output = kSessionOutputDiscard;
        else if (s->callbacks.check_output)
            output = s->callbacks.check_output(s->user, false, s->sent, s->carrier_finishing);
        if (output == kSessionOutputWait || output == kSessionOutputPaused)
            return;
        if (output == kSessionOutputDiscard)
        {
            sessionDiscardInbound(s);
            return;
        }
        ++s->sent;
        s->callbacks.payload(s->user, gns_staged_queue_t_pull_front(&s->inbound));
    }
}

/* The application sees a stream. Use spare room only within this batch, without delaying delivery
 * to wait for another message. Split larger messages at the worker pool's payload limit. */
static void sessionStageMessage(gns_session_t *s, const uint8_t *data, size_t length)
{
    if (! gns_staged_queue_t_is_empty(&s->inbound) &&
        sbufTryAppendBytesInPlace(*gns_staged_queue_t_back(&s->inbound), data, length))
    {
        return;
    }
    const size_t   largest = bufferpoolGetLargeBufferSize(s->config.pool);
    const uint16_t padding = bufferpoolGetLargeBufferPadding(s->config.pool);
    while (length > 0)
    {
        const size_t chunk  = min(length, largest);
        sbuf_t      *buffer = bufferpoolGetBestFit(s->config.pool, chunk, padding);
        sbufSetLength(buffer, chunk);
        memoryCopyLarge(sbufGetMutablePtr(buffer), data, chunk);
        gns_staged_queue_t_push_back(&s->inbound, buffer);
        data += chunk;
        length -= chunk;
    }
}

static int takeReceiveBatch(gns_session_t *s)
{
    gns_engine_message_t messages[kGnsEngineReceiveBatch];
    const int            count = gnsEngineReceive(s->connection, messages, kGnsEngineReceiveBatch);
    for (int i = 0; i < count && ! s->closing && s->callbacks.payload != NULL; ++i)
        sessionStageMessage(s, messages[i].data, messages[i].size);
    gnsEngineMessagesRelease(messages, count);
    return count;
}

void gnsSessionCarrierFinish(gns_session_t *s)
{
    assert(! s->dead && ! s->carrier_finishing);
    s->carrier_finishing = true;
    wtimerDeleteAndClear(&s->timer);
    // Take the finite, contiguous native receive backlog before the
    // connection and its service thread can discard it during a Pause.
    if (s->connection && ! s->close_sent && ! s->closing)
        while (takeReceiveBatch(s) == kGnsEngineReceiveBatch)
            continue;
    sessionTeardown(s);
}

sbuf_t *gnsSessionTakeReceived(gns_session_t *s)
{
    assert(s->carrier_finishing && ! s->dead);
    return gns_staged_queue_t_pull_front(&s->inbound);
}

static void sessionReceive(gns_session_t *s)
{
    /* A carrier can close during delivery of a previous batch. Hand off that batch before taking more. */
    sessionFlushInbound(s);
    if (s->connection == 0 || s->close_sent || s->quiesced || s->dead || ! gns_staged_queue_t_is_empty(&s->inbound))
    {
        return;
    }
    for (;;)
    {
        const int count = takeReceiveBatch(s);
        sessionFlushInbound(s);
        if (s->dead || s->quiesced)
        {
            sessionDiscardInbound(s);
            return;
        }
        if (count < kGnsEngineReceiveBatch || ! gns_staged_queue_t_is_empty(&s->inbound))
        {
            return;
        }
    }
}

static void sessionUpdateAcknowledgements(gns_session_t *s, const gns_engine_status_t *status)
{
    /* Retries move bytes between the native counters. Only acknowledgement reduces their sum. */
    const uint64_t reading  = (uint64_t) status->queued_bytes + status->unacked_bytes;
    const bool     progress = reading < s->outstanding;
    s->outstanding          = reading;
    s->outstanding_messages = status->outstanding_messages;
    if (! s->connected || reading == 0)
    {
        s->progress_deadline_us = 0;
        return;
    }
    const uint64_t now_us = getHRTimeUs();
    if (s->progress_deadline_us == 0 || progress)
    {
        s->progress_deadline_us = sessionDeadline(now_us, s->config.settings.no_recv_timeout_ms);
    }
    else if (now_us >= s->progress_deadline_us)
    {
        LOGD("Gns%s: closing session: the peer acknowledged nothing for no-recv-timeout-ms "
             "(%u, unacknowledged_bytes=%llu)",
             sessionRole(s),
             s->config.settings.no_recv_timeout_ms,
             (unsigned long long) reading);
        sessionFail(s, kGnsSessionPeerClosed);
    }
}

static void sessionUpdatePressure(gns_session_t *s)
{
    const uint32_t limit   = s->config.settings.send_buffer_limit;
    const size_t   waiting = s->outstanding_messages;
    bool           hold    = s->send_pressure;
    if (! s->started || s->outstanding > limit || waiting >= kGnsMessagesHold)
    {
        hold = true;
    }
    else if (s->outbound == NULL && gns_work_queue_t_is_empty(&s->work) && s->outstanding <= limit / 2U &&
             waiting <= kGnsMessagesHold / 2U)
    {
        hold = false;
    }
    if (hold != s->send_pressure)
    {
        s->send_pressure = hold;
        if (s->callbacks.pressure != NULL)
        {
            s->callbacks.pressure(s->user, hold);
        }
    }
}

static void sessionPoll(gns_session_t *s)
{
    if (s->connection == 0 || s->close_sent)
    {
        return;
    }
    gns_engine_status_t status;
    gnsEngineStatus(s->connection, &status);
    if (status.state == kGnsEngineClosedByPeer)
    {
        /* GNS can acknowledge and close while the application still owes
         * an earlier write. Stop the native driver and order a carrier
         * Finish so its normal receive drain preserves every ready batch. */
        if (s->config.output && ! s->closing)
        {
            gnsSessionQuiesce(s);
            tunnelCloseAfterInput(s->config.output->owner, s->config.output->carrier, ! s->config.client);
            return;
        }
        /* Standalone engines have no WW carrier to defer. */
        s->carrier_finishing = true;
        if (! s->closing)
            sessionReceive(s);
        gnsSessionAbort(s, kGnsSessionPeerClosed);
        return;
    }
    if (status.state == kGnsEngineFailed || status.state == kGnsEngineGone)
    {
        char       text[128] = "";
        const int  reason    = gnsEngineEndReason(s->connection, text, sizeof(text));
        const bool timeout   = reason == kGnsEndReasonTimeoutLocal || reason == kGnsEndReasonTimeoutRemote;
        LOGD("Gns%s: the native connection ended (%d: %s)", sessionRole(s), reason, text);
        gnsSessionAbort(s,
                        ! timeout      ? kGnsSessionProtocolFailure
                        : s->connected ? kGnsSessionPeerClosed
                                       : kGnsSessionConnectTimeout);
        return;
    }
    if (status.state == kGnsEngineConnected && ! s->connected)
    {
        s->connected = true;
        if (s->callbacks.connected != NULL)
        {
            s->callbacks.connected(s->user);
            if (! s->dead && ! s->quiesced && ! gns_staged_queue_t_is_empty(&s->inbound))
                sessionReceive(s);
            if (s->dead || s->quiesced)
            {
                return;
            }
        }
    }

    sessionUpdateAcknowledgements(s, &status);
    if (! s->dead && ! s->closing && ! s->quiesced)
    {
        sessionUpdatePressure(s);
    }
}

static bool sessionArmTimer(gns_session_t *s, wtimer_t *timer)
{
    const uint64_t now_us = getHRTimeUs();
    uint64_t       deadline_us =
        sessionDeadline(now_us, s->connected ? kGnsSessionPollConnectedMs : kGnsSessionPollConnectingMs);
    if (s->close_sent)
    {
        deadline_us = min(deadline_us, s->linger_deadline_us);
    }
    else
    {
        if (s->closing)
        {
            deadline_us = min(deadline_us, s->close_deadline_us);
        }
        if (! s->connected)
        {
            deadline_us = min(deadline_us, s->connect_deadline_us);
        }
        if (s->progress_deadline_us != 0)
        {
            deadline_us = min(deadline_us, s->progress_deadline_us);
        }
    }
    /* Keep an earlier wakeup. A due one-shot has left the owner slot and always needs a reset. */
    if (s->timer != NULL && s->timer_deadline_us <= deadline_us)
    {
        return true;
    }
    s->timer_deadline_us = deadline_us;
    /* Round up to avoid firing before the deadline. */
    const uint32_t delay_ms = deadline_us <= now_us ? 1U : (uint32_t) ((deadline_us - now_us + 999U) / 1000U);
    return wtimerReset(timer, delay_ms);
}

static bool sessionProcessInput(gns_session_t *s)
{
    gns_work_t event    = gns_work_queue_t_pull_front(&s->work);
    bool       accepted = true;
    if (event.is_datagram)
    {
        /* GNS drops the datagram if nothing is bound to the endpoint anymore. */
        discard gns_external_receive(
            s->endpoint, s->config.client ? NULL : &s->peer, sbufGetRawPtr(event.buffer), sbufGetLength(event.buffer));
    }
    else
    {
        accepted = sessionWrite(s, event.buffer);
    }
    bufferpoolReuseBuffer(s->config.pool, event.buffer);
    bufferbudgetReservationRelease(&event.reservation);
    return accepted;
}

static void sessionBeginLinger(gns_session_t *s)
{
    /* Every accepted write is acknowledged. Keep answering late packets within the original deadline. */
    s->close_sent = true;
    if (s->connection != 0)
    {
        gnsEngineClose(s->connection);
    }
    s->linger_deadline_us = min(sessionDeadline(getHRTimeUs(), kGnsSessionCloseLingerMs), s->close_deadline_us);
}

/* Process one input at a time. Nested callbacks append to the same FIFO. */
static void sessionDrive(gns_session_t *s)
{
    if (s->driving || s->dead || s->quiesced || s->carrier_finishing ||
        (s->callbacks.admit && ! s->callbacks.admit(s->user)))
    {
        return;
    }
    gnsSessionRetain(s);
    s->driving = true;
    s->sent    = 0;
    if (s->started)
    {
        gnsPortEnter(s->port);
    }
    for (uint32_t round = 0; ! s->dead && ! s->quiesced;)
    {
        /* A carrier paused in Init is still subject to the original connection and drain deadlines. */
        if (sessionExpire(s, getHRTimeUs()) || ! s->started)
        {
            break;
        }
        if (s->connection == 0 && s->listen == 0 && ! sessionOpen(s))
        {
            LOGE("Gns%s: GameNetworkingSockets did not open the session's %s",
                 sessionRole(s),
                 s->config.client ? "connection" : "listen socket");
            gnsSessionAbort(s, kGnsSessionProtocolFailure);
            break;
        }
        if (! gns_work_queue_t_is_empty(&s->work) && ! sessionProcessInput(s))
        {
            sessionFail(s, kGnsSessionCapacityFailure);
            break;
        }
        if (s->connection == 0 && ! s->config.client)
        {
            gnsEngineRunAccepts(); /* the accept callback leaves the server's connection in the port */
        }
        sessionEmit(s, false);
        if (s->dead || s->quiesced)
        {
            break;
        }
        sessionReceive(s);
        if (s->dead || s->quiesced)
        {
            break;
        }
        sessionPoll(s);
        if (s->dead || s->quiesced)
        {
            break;
        }
        if (! gns_work_queue_t_is_empty(&s->work))
        {
            continue;
        }
        if (s->closing && ! s->close_sent && s->outstanding == 0)
        {
            sessionBeginLinger(s);
            continue;
        }
        /* Keep the port in its driven state until the outstanding
         * handoff wakes us. Later native datagrams stay in the port. */
        if (s->outbound != NULL || gnsPortLeave(s->port))
        {
            break;
        }
        if (++round >= kGnsSessionRounds)
        {
            gnsPortYield(s->port);
            break;
        }
    }
    s->driving = false;
    if (s->timer != NULL && ! sessionArmTimer(s, s->timer))
    {
        gnsSessionAbort(s, kGnsSessionAborted);
    }
    gnsSessionRelease(s);
}

static void sessionSubmit(gns_session_t *s, sbuf_t *buffer, bool is_datagram)
{
    gnsSessionRetain(s);
    if (s->dead || s->quiesced || s->carrier_finishing || (! is_datagram && s->closing))
    {
        bufferpoolReuseBuffer(s->config.pool, buffer);
    }
    else
    {
        gns_work_t event = {.buffer = buffer, .is_datagram = is_datagram};
        /* Only input still waiting for startup or an older drive retains its buffer across work. */
        const bool must_wait = ! s->started || s->driving;
        if (must_wait && ! bufferbudgetTryReserve(&s->budget, buffer, &event.reservation))
        {
            const buffer_budget_cost_t used   = bufferbudgetGetUsage(&s->budget);
            const buffer_budget_cost_t limits = bufferbudgetGetLimits(&s->budget);
            LOGW("Gns%s: closing session: %s input retention admission refused "
                 "(retained_bytes=%zu, incoming_bytes=%zu, byte_limit=%zu)",
                 sessionRole(s),
                 is_datagram ? "carrier" : "nested application",
                 used.bytes,
                 (size_t) sbufGetLength(buffer),
                 limits.bytes);
            bufferpoolReuseBuffer(s->config.pool, buffer);
            gnsSessionAbort(s, kGnsSessionCapacityFailure);
        }
        else
        {
            gns_work_queue_t_push_back(&s->work, event);
            /* A producer may run before the client startup wake. Native
             * counters cannot yet include these bytes. Pause after admitting
             * the first write and keep the hold through the queued batch. */
            if (! s->started && ! is_datagram)
                sessionUpdatePressure(s);
            sessionDrive(s);
        }
    }
    gnsSessionRelease(s);
}

void gnsSessionSend(gns_session_t *s, sbuf_t *payload)
{
    sessionSubmit(s, payload, false);
}

void gnsSessionInput(gns_session_t *s, sbuf_t *packet)
{
    sessionSubmit(s, packet, true);
}

void gnsSessionAppFinish(gns_session_t *s)
{
    gnsSessionAppFinishAt(s, getHRTimeUs() / 1000U);
}

void gnsSessionAppFinishAt(gns_session_t *s, uint64_t submitted_ms)
{
    if (s->quiesced)
    {
        gnsSessionAbort(s, kGnsSessionAborted);
    }
    else if (! s->dead && ! s->closing)
    {
        /* The first closing event fixes the deadline; later progress never moves it. */
        s->closing           = true;
        s->close_deadline_us = sessionDeadline(submitted_ms > UINT64_MAX / 1000U ? UINT64_MAX : submitted_ms * 1000U,
                                               s->config.settings.close_drain_timeout_ms);
        sessionDrive(s);
    }
}

void gnsSessionStart(gns_session_t *s)
{
    if (! s->dead && ! s->quiesced && ! s->started)
    {
        s->started = true;
        sessionDrive(s);
    }
}

void gnsSessionQuiesce(gns_session_t *s)
{
    assert(currentThreadOwnsWorker(s->config.wid));
    s->quiesced = true;
    wtimerDeleteAndClear(&s->timer);
}

typedef struct
{
    gns_session_t *session;
    wtimer_t      *timer;
} gns_tick_t;

static void runSessionTimer(void *userdata)
{
    const gns_tick_t *tick  = userdata;
    gns_session_t    *s     = tick->session;
    wtimer_t         *timer = tick->timer;
    gnsSessionRetain(s);
    sessionDrive(s);
    if (! s->dead && ! s->quiesced)
    {
        if (sessionArmTimer(s, timer))
        {
            s->timer = timer;
            weventSetUserData(timer, s);
        }
        else
        {
            gnsSessionAbort(s, kGnsSessionAborted);
        }
    }
    gnsSessionRelease(s);
}

static void sessionTimerCallback(wtimer_t *timer)
{
    gns_session_t *s = weventGetUserdata(timer);
    assert(s && s->timer == timer);
    /* Dispatch owns this due one-shot until it is successfully reset. */
    s->timer = NULL;
    weventSetUserData(timer, NULL);
    gns_tick_t tick = {s, timer};
    sessionRunWake(s->config.output, runSessionTimer, &tick);
}

/* The port's wake: GNS's own thread left something for the session while no call of the session was running. */
static void sessionPortWake(void *user)
{
    gns_session_t *s = user;
    sessionRunWake(s->config.output, gnsSessionContinue, s);
}

void gnsSessionContinue(void *user)
{
    sessionDrive(user);
}

gns_session_t *gnsSessionCreate(const gns_session_config_t *config, const gns_session_callbacks_t *callbacks,
                                void *user)
{
    assert(config != NULL && callbacks != NULL && config->pool != NULL && config->loop != NULL &&
           config->port_admission != NULL);
    assert(callbacks->emit != NULL && callbacks->terminal != NULL);
    gns_session_t *s = memoryAllocate(sizeof(*s));
    *s               = (gns_session_t) {.config = *config, .callbacks = *callbacks, .user = user, .references = 1};
    bufferbudgetInit(&s->budget,
                     (buffer_budget_cost_t) {.bytes = kGnsSessionNestedBytes, .charge = kGnsSessionNestedCharge});
    s->connect_deadline_us = sessionDeadline(getHRTimeUs(), config->settings.timeout_initial_ms);
    s->port =
        gnsPortCreate(config->wid, config->settings.carrier_queue_limit, config->port_admission, sessionPortWake, s);

    /* Synthetic addresses are only registration keys. The port's token is unique among the ports that exist. */
    const uint64_t key = (uint64_t) gnsPortToken(s->port);
    s->address         = (gns_external_addr_t) {.ip = {0xfd, 0x57, 0x57, 0x01}, .port = 27015};
    for (int i = 0; i < 8; ++i)
    {
        s->address.ip[8 + i] = (uint8_t) (key >> (56 - 8 * i));
    }
    s->peer                   = s->address;
    s->peer.ip[3]             = 0x02;
    s->endpoint               = config->client ? gns_external_endpoint_create_connect(&s->address, gnsPortSend, s->port)
                                               : gns_external_endpoint_create_listen(&s->address, gnsPortSend, s->port);
    const uint32_t initial_ms = min(config->settings.timeout_initial_ms, (uint32_t) kGnsSessionPollConnectingMs);
    s->timer_deadline_us      = sessionDeadline(getHRTimeUs(), initial_ms);
    s->timer                  = wtimerAddDeadline(config->loop, sessionTimerCallback, initial_ms);
    if (s->endpoint == NULL || s->timer == NULL)
    {
        s->callbacks.destroy_user = NULL;
        s->dead                   = true;
        sessionTeardown(s);
        gnsSessionRelease(s);
        return NULL;
    }
    weventSetUserData(s->timer, s);
    return s;
}

bool gnsSessionIsAlive(const gns_session_t *s)
{
    return ! s->dead;
}

bool gnsSessionIsConnected(const gns_session_t *s)
{
    return s->connected && ! s->dead;
}

bool gnsSessionHasUndeliveredStream(const gns_session_t *s)
{
    return ! gns_staged_queue_t_is_empty(&s->inbound);
}

bool gnsSessionIsPressured(const gns_session_t *s)
{
    return s->send_pressure;
}

uint64_t gnsSessionOutstandingBytes(const gns_session_t *s)
{
    return s->outstanding;
}

size_t gnsSessionOutstandingMessages(const gns_session_t *s)
{
    return s->outstanding_messages;
}

uint64_t gnsSessionRefusedDatagrams(const gns_session_t *s)
{
    return gnsPortRefusedDatagrams(s->port);
}

uint64_t gnsSessionCloseDeadline(const gns_session_t *s)
{
    return s->close_deadline_us / 1000U;
}
