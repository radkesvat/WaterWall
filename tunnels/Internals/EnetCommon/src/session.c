#include "EnetCommon/session.h"
#include "../../session_output.h"

#include "EnetCommon/driver.h"
#include "buffer_budget.h"
#include "loggers/network_logger.h"

enum
{
    /* Input retained before startup or while another callback is running. */
    kEnetSessionNestedBytes  = 2 * 1024 * 1024,
    kEnetSessionNestedCharge = 8 * 1024 * 1024,
};

typedef struct enet_work_s
{
    sbuf_t                     *buffer;
    bool                        wire; /* a carrier datagram; otherwise application bytes */
    buffer_budget_reservation_t reservation;
} enet_work_t;
#define i_type enet_work_queue_t
#define i_key  enet_work_t
#include "stc/deque.h"

#define i_type enet_staged_queue_t
#define i_key  sbuf_t *
#include "stc/deque.h"

struct enet_session_s
{
    enet_session_config_t    config;
    enet_session_callbacks_t callbacks;
    void                    *user;
    size_t                   references;
    unsigned                 sent;
    enet_driver_t           *driver;
    wtimer_t                *timer;
    uint64_t                 timer_deadline;
    uint64_t                 connect_deadline;
    uint64_t                 close_deadline;
    uint64_t                 current_now;

    enet_work_queue_t   work;          /* input not yet given to the driver, oldest first */
    buffer_budget_t     budget;        /* retained input in both directions */
    size_t              pending_bytes; /* only application bytes in work */
    enet_staged_queue_t output;        /* datagrams ENet produced during the last driver call */
    enet_staged_queue_t inbound;       /* ordered stream buffers waiting for this application's reader */
    size_t              inbound_charge;

    enet_driver_close_t      close_reason;
    bool                     started : 1;
    bool                     driving : 1;
    bool                     service_due : 1;
    bool                     pressure : 1;
    bool                     connected : 1;
    bool                     connected_pending : 1;
    bool                     merge_tail : 1; /* coalesce only within one recovered flight */

    bool                     closing : 1;    /* no more application bytes are accepted */
    bool                     close_sent : 1; /* the driver was told to close or abort */
    bool                     closed_pending : 1;
    bool                     carrier_finishing : 1;
    bool                     quiesced : 1;
    bool                     dead : 1;
};

static uint64_t sessionNow(enet_session_t *s)
{
    return s->config.now != NULL    ? s->config.now(s->config.clock_user)
           : s->config.loop != NULL ? wloopNowMonotonicMS(s->config.loop)
                                    : s->current_now;
}

static uint64_t sessionDeadline(uint64_t start, uint32_t interval)
{
    return start > UINT64_MAX - interval ? UINT64_MAX : start + interval;
}

static const char *sessionRole(const enet_session_t *s)
{
    return s->config.client ? "Client" : "Server";
}

static void sessionDiscardStaged(enet_session_t *s, enet_staged_queue_t *queue)
{
    while (! enet_staged_queue_t_is_empty(queue))
    {
        bufferpoolReuseBuffer(s->config.pool, enet_staged_queue_t_pull_front(queue));
    }
    if (queue == &s->inbound)
        s->inbound_charge = 0;
}

static sbuf_t *sessionTakeInbound(enet_session_t *s)
{
    sbuf_t      *buffer = enet_staged_queue_t_pull_front(&s->inbound);
    const size_t charge = sbufGetQueueCharge(buffer);
    assert(s->inbound_charge >= charge);
    s->inbound_charge -= charge;
    return buffer;
}

static void sessionInputDatagram(enet_session_t *s, const sbuf_t *buffer, uint64_t now)
{
    s->merge_tail = false;
    enetDriverInput(s->driver, sbufGetRawPtr(buffer), sbufGetLength(buffer), s->inbound_charge, now);
}

static void sessionFlushInbound(enet_session_t *s)
{
    while (! s->dead && ! s->quiesced && ! enet_staged_queue_t_is_empty(&s->inbound))
    {
        session_output_result_t output = kSessionOutputReady;
        if (s->closing || ! s->callbacks.payload)
            output = kSessionOutputDiscard;
        else if (s->callbacks.check_output)
            output = s->callbacks.check_output(s->user, false, s->sent, s->carrier_finishing || s->closed_pending);
        if (output == kSessionOutputWait || output == kSessionOutputPaused)
            return;
        if (output == kSessionOutputDiscard)
        {
            sessionDiscardStaged(s, &s->inbound);
            return;
        }
        ++s->sent;
        s->callbacks.payload(s->user, sessionTakeInbound(s));
    }
}

/* Driver sinks. They run inside a driver call and only stage what they are given. */

static uint8_t *sessionDatagramSink(void *user, size_t length)
{
    enet_session_t *s = user;
    if (s->carrier_finishing || (size_t) enet_staged_queue_t_size(&s->output) >= s->config.settings.carrier_queue_limit)
    {
        return NULL; /* the driver counts the drop, and ENet retransmits what was reliable */
    }
    sbuf_t *buffer = bufferpoolTryGetBestFit(s->config.pool, length, 0);
    if (buffer == NULL)
    {
        return NULL;
    }
    sbufSetLength(buffer, length);
    enet_staged_queue_t_push_back(&s->output, buffer);
    return sbufGetMutablePtr(buffer);
}

static void sessionStreamSink(void *user, const uint8_t *data, size_t length)
{
    enet_session_t *s = user;
    /* Recovering a missing datagram can release many small messages at once. Reuse space only in
     * this driver's current batch, so ordinary delivery never waits for the next message. */
    if (s->merge_tail && length <= sbufGetTailroom(*enet_staged_queue_t_back(&s->inbound)))
    {
        sbuf_t *tail = enet_staged_queue_t_pull_back(&s->inbound);
        sbufAppendBytesInPlace(tail, data, length);
        enet_staged_queue_t_push_back(&s->inbound, tail);
        return;
    }

    const size_t    largest = bufferpoolGetLargeBufferSize(s->config.pool);
    const uint16_t  padding = bufferpoolGetLargeBufferPadding(s->config.pool);
    /* The stream has no message boundaries, so a large native message becomes several pool-sized buffers. Each
     * keeps the pool's left padding for the tunnels that receive it. */
    while (length > 0)
    {
        const size_t chunk  = min(length, largest);
        sbuf_t      *buffer = bufferpoolGetBestFit(s->config.pool, chunk, padding);
        sbufSetLength(buffer, chunk);
        memoryCopyLarge(sbufGetMutablePtr(buffer), data, chunk);
        s->inbound_charge += sbufGetQueueCharge(buffer);
        enet_staged_queue_t_push_back(&s->inbound, buffer);
        s->merge_tail = true;
        data += chunk;
        length -= chunk;
    }
}

static void sessionConnectedSink(void *user)
{
    enet_session_t *s    = user;
    s->connected         = true;
    s->connected_pending = true;
}

static void sessionClosedSink(void *user, enet_driver_close_t why)
{
    enet_session_t *s = user;
    s->closed_pending = true;
    s->close_reason   = why;
}

void enetSessionRetain(enet_session_t *s)
{
    assert(s != NULL && s->references > 0);
    ++s->references;
}

void enetSessionRelease(enet_session_t *s)
{
    assert(s != NULL && s->references > 0);
    if (--s->references != 0)
    {
        return;
    }
    assert(s->dead);
    wtimerDeleteAndClear(&s->timer);
    while (! enet_work_queue_t_is_empty(&s->work))
    {
        enet_work_t event = enet_work_queue_t_pull_front(&s->work);
        bufferbudgetReservationRelease(&event.reservation);
        bufferpoolReuseBuffer(s->config.pool, event.buffer);
    }
    enet_work_queue_t_drop(&s->work);
    sessionDiscardStaged(s, &s->output);
    enet_staged_queue_t_drop(&s->output);
    sessionDiscardStaged(s, &s->inbound);
    enet_staged_queue_t_drop(&s->inbound);
    bufferbudgetAssertEmpty(&s->budget);
    if (s->driver != NULL)
    {
        enetDriverDestroy(s->driver);
    }
    if (s->callbacks.destroy_user != NULL)
    {
        s->callbacks.destroy_user(s->user);
    }
    memoryFree(s);
}

void enetSessionAbort(enet_session_t *s, enet_session_result_t result)
{
    enetSessionRetain(s);
    if (! s->dead)
    {
        s->dead = true;
        wtimerDeleteAndClear(&s->timer);
        s->callbacks.terminal(s->user, result);
    }
    enetSessionRelease(s);
}

void enetSessionCarrierFinish(enet_session_t *s)
{
    assert(! s->dead && ! s->carrier_finishing);
    s->carrier_finishing = true;
    wtimerDeleteAndClear(&s->timer);
    sessionDiscardStaged(s, &s->output);
    // Nothing else can join the FIFO. End it at the last datagram so
    // a trailing local write cannot hold the carrier after the final handoff.
    while (! enet_work_queue_t_is_empty(&s->work) && ! enet_work_queue_t_back(&s->work)->wire)
    {
        enet_work_t event = enet_work_queue_t_pull_back(&s->work);
        s->pending_bytes -= sbufGetLength(event.buffer);
        bufferbudgetReservationRelease(&event.reservation);
        bufferpoolReuseBuffer(s->config.pool, event.buffer);
    }
    // The remaining datagrams arrived by this time. Waiting for the
    // application must not age their native retransmission timers.
    s->current_now = sessionNow(s);
}

sbuf_t *enetSessionTakeReceived(enet_session_t *s)
{
    assert(s->carrier_finishing && ! s->dead);
    // A previous flight can fill the native receive allowance. Hand it
    // off before decoding another datagram. Skip obsolete local writes.
    if (enet_staged_queue_t_is_empty(&s->inbound) && ! enet_work_queue_t_is_empty(&s->work))
    {
        enet_work_t event = enet_work_queue_t_pull_front(&s->work);
        if (event.wire)
            sessionInputDatagram(s, event.buffer, s->current_now);
        else
            s->pending_bytes -= sbufGetLength(event.buffer);
        bufferbudgetReservationRelease(&event.reservation);
        bufferpoolReuseBuffer(s->config.pool, event.buffer);
        if (s->closed_pending && s->close_reason == kEnetDriverCloseProtocol)
        {
            enetSessionAbort(s, kEnetSessionProtocolFailure);
            return NULL;
        }
    }
    return enet_staged_queue_t_is_empty(&s->inbound) ? NULL : sessionTakeInbound(s);
}

static void sessionFlushOutput(enet_session_t *s, bool terminal)
{
    while (! s->dead && ! s->quiesced && ! enet_staged_queue_t_is_empty(&s->output))
    {
        if (s->callbacks.check_output != NULL &&
            s->callbacks.check_output(s->user, true, s->sent, terminal) != kSessionOutputReady)
            return;
        ++s->sent;
        s->callbacks.emit(s->user, enet_staged_queue_t_pull_front(&s->output));
    }
}

/* Send one native DISCONNECT so the peer can stop before its timeout. An owner's abort emits nothing. */
static void sessionFail(enet_session_t *s, enet_session_result_t result)
{
    assert(s->driving && ! s->dead);
    s->closing    = true;
    s->close_sent = true;
    enetDriverAbort(s->driver, sessionNow(s));
    sessionFlushOutput(s, true);
    if (! s->dead)
    {
        enetSessionAbort(s, result);
    }
}

static bool sessionExpire(enet_session_t *s, uint64_t now)
{
    if (s->closing && now >= s->close_deadline)
    {
        LOGW("Enet%s: close delivery unconfirmed at the fixed deadline "
             "(close-drain-timeout-ms=%u, unacknowledged_bytes=%zu)",
             sessionRole(s),
             s->config.settings.close_drain_timeout_ms,
             enetDriverQueuedBytes(s->driver));
        sessionFail(s, kEnetSessionDrainTimeout);
        return true;
    }
    if (! s->config.client && ! s->connected && now >= s->connect_deadline)
    {
        LOGD("EnetServer: closing carrier: no native connection (no-recv-timeout-ms=%u)",
             s->config.settings.no_recv_timeout_ms);
        sessionFail(s, kEnetSessionConnectTimeout);
        return true;
    }
    return false;
}

/* Gives accepted application bytes to ENet. Returns false when the driver refused them. */
static bool sessionWrite(enet_session_t *s, const sbuf_t *payload, uint64_t now)
{
    const enet_driver_state_t state = enetDriverState(s->driver);
    if (state != kEnetDriverStateConnecting && state != kEnetDriverStateConnected)
    {
        return true;
    }
    if (enetDriverWrite(s->driver, sbufGetRawPtr(payload), sbufGetLength(payload), now))
    {
        return true;
    }
    LOGW("Enet%s: closing session: the send limit refused a payload "
         "(unacknowledged_bytes=%zu, send-buffer-limit=%u, payload_bytes=%zu)",
         sessionRole(s),
         enetDriverQueuedBytes(s->driver),
         s->config.settings.send_buffer_limit,
         (size_t) sbufGetLength(payload));
    return false;
}

static void sessionUpdatePressure(enet_session_t *s)
{
    const bool paused =
        enetSendShouldPause(enetSessionQueuedBytes(s), s->config.settings.send_buffer_limit, s->pressure);
    if (paused == s->pressure || s->closing || s->closed_pending)
    {
        return;
    }
    s->pressure = paused;
    if (s->callbacks.pressure != NULL)
    {
        s->callbacks.pressure(s->user, paused);
    }
}

/* Publish a new hold before a carrier callback can resume the producer. Release only after processing
 * all output, since a callback may itself add writes or end the session. */
static void sessionFlush(enet_session_t *s)
{
    if (! s->pressure)
    {
        sessionUpdatePressure(s);
        if (s->dead || s->quiesced)
        {
            return;
        }
    }
    if (s->connected_pending)
    {
        s->connected_pending = false;
        if (s->callbacks.connected != NULL)
        {
            s->callbacks.connected(s->user);
        }
    }
    sessionFlushOutput(s, s->closed_pending);
    if (s->closed_pending && s->close_reason == kEnetDriverCloseRemote && s->config.output && ! s->closing &&
        ! s->dead && ! s->quiesced && ! enet_staged_queue_t_is_empty(&s->inbound))
    {
        /* ENet can acknowledge and disconnect before a live reader takes
         * its last bytes. Use the carrier's ordered Finish and drain deadline. */
        enetSessionQuiesce(s);
        tunnelCloseAfterInput(s->config.output->owner, s->config.output->carrier, ! s->config.client);
        return;
    }
    sessionFlushInbound(s);
    if (s->dead || s->quiesced)
    {
        return;
    }
    if (s->closed_pending)
    {
        s->closed_pending = false;
        enetSessionAbort(s,
                         s->close_reason == kEnetDriverCloseLocal    ? kEnetSessionClosed
                         : s->close_reason == kEnetDriverCloseRemote ? kEnetSessionPeerClosed
                                                                     : kEnetSessionProtocolFailure);
        return;
    }
    if (s->pressure && enet_staged_queue_t_is_empty(&s->output))
    {
        sessionUpdatePressure(s);
    }
}

static void sessionArmTimer(enet_session_t *s, uint64_t now)
{
    if (s->timer == NULL)
    {
        return;
    }
    uint64_t deadline = sessionDeadline(now, enetDriverNextServiceDelayMs(s->driver, now));
    if (s->closing)
    {
        deadline = min(deadline, s->close_deadline);
    }
    if (! s->config.client && ! s->connected)
    {
        deadline = min(deadline, s->connect_deadline);
    }
    /* A burst often asks for the same absolute deadline on every datagram. */
    if (deadline == s->timer_deadline)
    {
        return;
    }
    const uint32_t delay = deadline > now ? (uint32_t) (deadline - now) : 1U;
    if (wtimerReset(s->timer, delay))
    {
        s->timer_deadline = deadline;
    }
}

/* The serialized driver. One call at a time takes one piece of work, lets ENet run, and hands the results out.
 * Work that callbacks add meanwhile is taken by the same loop, in order. */
void enetSessionContinue(void *session)
{
    enet_session_t *s = session;
    if (s->driving || s->dead || s->quiesced || s->carrier_finishing || ! s->started ||
        (s->callbacks.admit && ! s->callbacks.admit(s->user)))
    {
        return;
    }
    enetSessionRetain(s);
    s->driving = true;
    s->sent    = 0;
    if ((! enet_staged_queue_t_is_empty(&s->output) || ! enet_staged_queue_t_is_empty(&s->inbound)) &&
        ! sessionExpire(s, sessionNow(s)))
        sessionFlush(s);
    while (! s->dead && ! s->quiesced)
    {
        const uint64_t now = sessionNow(s);
        if (sessionExpire(s, now))
        {
            break;
        }
        /* A blocked stream still needs the peer's ACKs and controls.
         * The driver counts the staged suffix against receive admission. */
        if (! enet_work_queue_t_is_empty(&s->work))
        {
            enet_work_t event = enet_work_queue_t_pull_front(&s->work);
            bool        taken = true;
            if (event.wire)
            {
                sessionInputDatagram(s, event.buffer, now);
            }
            else
            {
                s->pending_bytes -= sbufGetLength(event.buffer);
                taken = sessionWrite(s, event.buffer, now);
            }
            bufferpoolReuseBuffer(s->config.pool, event.buffer);
            bufferbudgetReservationRelease(&event.reservation);
            if (! taken)
            {
                sessionFail(s, kEnetSessionCapacityFailure);
                break;
            }
        }
        else if (s->service_due)
        {
            s->service_due = false;
            enetDriverService(s->driver, now);
        }
        else if (s->closing && ! s->close_sent && enet_work_queue_t_is_empty(&s->work))
        {
            /* Every accepted payload has reached ENet, so the close follows them. */
            s->close_sent = true;
            enetDriverClose(s->driver, now);
        }
        else
        {
            break;
        }
        sessionFlush(s);
    }
    s->driving = false;
    if (! s->dead && ! s->quiesced)
    {
        sessionArmTimer(s, sessionNow(s));
    }
    enetSessionRelease(s);
}

static void sessionSubmit(enet_session_t *s, sbuf_t *buffer, bool wire)
{
    const size_t length = sbufGetLength(buffer);
    /* Ignored input does no protocol work and must leave the armed service deadline alone. */
    if (s->dead || s->quiesced || s->carrier_finishing || (! wire && s->closing) || length == 0 ||
        (wire && length > kEnetDriverHostMtuMax))
    {
        bufferpoolReuseBuffer(s->config.pool, buffer);
        return;
    }

    const bool  must_wait = ! s->started || s->driving || ! enet_work_queue_t_is_empty(&s->work);
    enet_work_t event     = {.buffer = buffer, .wire = wire};
    if (must_wait && ! bufferbudgetTryReserve(&s->budget, buffer, &event.reservation))
    {
        const buffer_budget_cost_t used   = bufferbudgetGetUsage(&s->budget);
        const buffer_budget_cost_t limits = bufferbudgetGetLimits(&s->budget);
        LOGW("Enet%s: closing session: %s input retention admission refused "
             "(retained_bytes=%zu, incoming_bytes=%zu, byte_limit=%zu)",
             sessionRole(s),
             wire ? "carrier" : "nested application",
             used.bytes,
             length,
             limits.bytes);
        bufferpoolReuseBuffer(s->config.pool, buffer);
        enetSessionAbort(s, kEnetSessionCapacityFailure);
        return;
    }

    enet_work_queue_t_push_back(&s->work, event);
    if (! wire)
    {
        s->pending_bytes += length;
    }
    if (! must_wait)
    {
        enetSessionContinue(s);
    }
    else if (! wire && ! s->pressure)
    {
        /* Pause a synchronous producer before it can enqueue another write. */
        enetSessionRetain(s);
        sessionUpdatePressure(s);
        enetSessionRelease(s);
    }
}

void enetSessionSend(enet_session_t *s, sbuf_t *payload)
{
    sessionSubmit(s, payload, false);
}

void enetSessionInput(enet_session_t *s, sbuf_t *packet)
{
    sessionSubmit(s, packet, true);
}

void enetSessionAppFinish(enet_session_t *s)
{
    enetSessionAppFinishAt(s, sessionNow(s));
}

void enetSessionAppFinishAt(enet_session_t *s, uint64_t submitted_ms)
{
    if (s->quiesced)
    {
        enetSessionAbort(s, kEnetSessionAborted);
    }
    else if (! s->dead && ! s->closing)
    {
        /* The first closing event fixes the deadline; later progress never moves it. */
        s->closing        = true;
        s->close_deadline = sessionDeadline(submitted_ms, s->config.settings.close_drain_timeout_ms);
        enetSessionContinue(s);
    }
}

void enetSessionStart(enet_session_t *s)
{
    if (! s->dead && ! s->quiesced && ! s->started)
    {
        s->started     = true;
        s->service_due = true; /* a client sends its connect request now */
        enetSessionContinue(s);
    }
}

void enetSessionTick(enet_session_t *s, uint64_t now)
{
    s->current_now = now;
    if (! s->dead && ! s->quiesced && s->started)
    {
        s->service_due = true;
        enetSessionContinue(s);
    }
}

void enetSessionQuiesce(enet_session_t *s)
{
    s->quiesced = true;
    wtimerDeleteAndClear(&s->timer);
}

static void runSessionTimer(void *userdata)
{
    enet_session_t *s = userdata;
    /* A maintenance timer can fire early. The same deadline must be eligible for rearming. */
    s->timer_deadline = 0;
    enetSessionTick(s, sessionNow(s));
}

static void sessionTimerCallback(wtimer_t *timer)
{
    enet_session_t *s = weventGetUserdata(timer);
    assert(s && s->timer == timer);
    sessionRunWake(s->config.output, runSessionTimer, s);
}

enet_session_t *enetSessionCreate(const enet_session_config_t *config, const enet_session_callbacks_t *callbacks,
                                  void *user)
{
    assert(config != NULL && callbacks != NULL && config->pool != NULL);
    assert(callbacks->emit != NULL && callbacks->terminal != NULL);
    enet_session_t *s = memoryAllocate(sizeof(*s));
    *s                = (enet_session_t) {.config = *config, .callbacks = *callbacks, .user = user, .references = 1};
    bufferbudgetInit(&s->budget,
                     (buffer_budget_cost_t) {.bytes = kEnetSessionNestedBytes, .charge = kEnetSessionNestedCharge});
    const uint64_t now  = sessionNow(s);
    s->connect_deadline = sessionDeadline(now, config->settings.no_recv_timeout_ms);

    const enet_driver_config_t driver_config = {
        .role                 = config->client ? kEnetDriverRoleClient : kEnetDriverRoleServer,
        .host_mtu             = config->settings.host_mtu,
        .ping_interval_ms     = config->settings.ping_interval_ms,
        .no_recv_timeout_ms   = config->settings.no_recv_timeout_ms,
        .send_buffer_limit    = config->settings.send_buffer_limit,
        .receive_buffer_limit = config->settings.receive_buffer_limit,
        .incoming_bandwidth   = config->settings.incoming_bandwidth,
        .outgoing_bandwidth   = config->settings.outgoing_bandwidth,
        .random_seed          = fastRand32(),
    };
    const enet_driver_sinks_t sinks = {
        .datagram  = sessionDatagramSink,
        .stream    = sessionStreamSink,
        .connected = sessionConnectedSink,
        .closed    = sessionClosedSink,
    };
    s->driver = enetDriverCreate(&driver_config, &sinks, s, now);
    if (config->loop != NULL)
    {
        s->timer = wtimerAdd(config->loop, sessionTimerCallback, kEnetDriverActiveTickMs, INFINITE);
    }
    if (s->driver == NULL || (config->loop != NULL && s->timer == NULL))
    {
        s->callbacks.destroy_user = NULL;
        s->dead                   = true;
        enetSessionRelease(s);
        return NULL;
    }
    if (s->timer != NULL)
    {
        weventSetUserData(s->timer, s);
    }
    return s;
}

bool enetSessionIsAlive(const enet_session_t *s)
{
    return ! s->dead;
}

bool enetSessionIsConnected(const enet_session_t *s)
{
    return s->connected && ! s->dead;
}

bool enetSessionHasUndeliveredStream(const enet_session_t *s)
{
    return ! enet_staged_queue_t_is_empty(&s->inbound) ||
           (s->carrier_finishing && ! enet_work_queue_t_is_empty(&s->work));
}

bool enetSessionIsPressured(const enet_session_t *s)
{
    return s->pressure;
}

size_t enetSessionQueuedBytes(const enet_session_t *s)
{
    return s->pending_bytes + enetDriverQueuedBytes(s->driver);
}

uint64_t enetSessionDroppedDatagrams(const enet_session_t *s)
{
    return enetDriverDroppedDatagrams(s->driver);
}

uint64_t enetSessionCloseDeadline(const enet_session_t *s)
{
    return s->close_deadline;
}
