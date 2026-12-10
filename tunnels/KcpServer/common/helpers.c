#include "structure.h"

#include "loggers/network_logger.h"

static atomic_log_rate_limiter_t kcpserver_session_limit_log;
static atomic_ullong             kcpserver_session_limit_refusals;

static void setCarrierReadHold(kcpserver_session_t *session, bool held)
{
    if (session->carrier_read_held == held)
    {
        return;
    }
    session->carrier_read_held = held;
    if (held)
    {
        ++session->carrier->carrier_read_holds;
    }
    else
    {
        assert(session->carrier->carrier_read_holds > 0);
        --session->carrier->carrier_read_holds;
    }
}

static void relayToCarrier(kcpserver_carrier_t *carrier, TunnelFlowRoutineEst callback)
{
    if (! carrier->active || ! lineIsAlive(carrier->line))
    {
        return;
    }
    line_t *line = carrier->line;
    lineRef(line);
    callback(carrier->tunnel, line);
    lineUnref(line);
}

static bool carrierCanDrain(const kcpserver_carrier_t *carrier)
{
    const kcpserver_tstate_t *ts = tunnelGetState(carrier->tunnel);
    return carrier->active && lineIsAlive(carrier->line) && ! atomicLoadRelaxed(&ts->stopping) &&
           ! ts->workers[carrier->wid].quiescing && wloopNormalDispatchAllowed(getWorkerLoop(carrier->wid));
}

static void retireService(kcpserver_session_t *session, bool notify_service)
{
    line_t *service = session->service;
    if (service == NULL)
    {
        return;
    }
    tunnel_t *t      = session->carrier->tunnel;
    session->service = NULL;
    lineRef(service);
    kcpserverLinestateDestroy(lineGetState(service, t));
    if (notify_service && session->init_entered)
    {
        tunnelNextUpStreamFinish(t, service);
    }
    if (lineIsAlive(service))
    {
        lineDestroy(service);
    }
    lineUnref(service);
}

static void releaseServiceReadHold(kcpserver_session_t *session, bool resume)
{
    assert(session->service == NULL);
    if (! session->carrier_read_held)
    {
        return;
    }
    kcpserver_carrier_t *carrier = session->carrier;
    setCarrierReadHold(session, false);
    if (resume && carrier->carrier_read_holds == 0 && carrierCanDrain(carrier))
    {
        relayToCarrier(carrier, tunnelPrevDownStreamResume);
    }
}

static void resumeCarrierForDrain(void *user)
{
    kcpserver_session_t *session = user;
    releaseServiceReadHold(session, true);
    if (kcpSessionIsAlive(session->engine) && ! carrierCanDrain(session->carrier))
    {
        kcpSessionAbort(session->engine, kKcpAborted);
    }
}

void kcpserverFinishService(kcpserver_session_t *session)
{
    kcp_session_t *engine = session->engine;
    kcpSessionRetain(engine);
    /* Destroy the owned service before any carrier callback resumes protocol work. */
    retireService(session, false);
    if (carrierCanDrain(session->carrier))
    {
        kcpSessionAppFinish(engine, resumeCarrierForDrain);
    }
    else
    {
        kcpSessionAbort(engine, kKcpAborted);
    }
    kcpSessionRelease(engine);
}

void kcpserverCarrierClose(kcpserver_carrier_t *carrier, bool notify_owner)
{
    assert(carrier->active);
    kcpserverCarrierRetain(carrier);
    carrier->active            = false;
    carrier->pending           = false;
    tunnel_t           *t      = carrier->tunnel;
    line_t             *line   = carrier->line;
    kcpserver_tstate_t *ts     = tunnelGetState(t);
    kcpserver_worker_t *worker = &ts->workers[carrier->wid];
    if (carrier->prev != NULL)
    {
        carrier->prev->next = carrier->next;
    }
    else
    {
        assert(worker->carriers == carrier);
        worker->carriers = carrier->next;
    }
    if (carrier->next != NULL)
    {
        carrier->next->prev = carrier->prev;
    }
    carrier->prev = carrier->next = NULL;
    if (carrier->pending_timer != NULL)
    {
        weventSetUserData(carrier->pending_timer, NULL);
        wtimerDelete(carrier->pending_timer);
        carrier->pending_timer = NULL;
    }
    bufferqueueDestroy(&carrier->input);
    bufferbudgetAssertEmpty(&carrier->input_budget);
    kcpserverLinestateDestroy(lineGetState(line, t));
    /* Abort every engine and detach every service before calling either neighbor.
     * A service peer can still Finish a sibling while the notifications run. */
    line_t *services[kKcpMaximumSessions];
    size_t  count = 0;
    while (carrier->sessions != NULL)
    {
        kcpserver_session_t *session = carrier->sessions;
        if (session->service != NULL && session->init_entered)
        {
            line_t *service  = session->service;
            session->service = NULL;
            lineRef(service);
            kcpserver_lstate_t *ls = lineGetState(service, t);
            *ls                    = (kcpserver_lstate_t) {.kind = kKcpServerRetiringService};
            assert(count < ARRAY_SIZE(services));
            services[count++] = service;
        }
        kcpSessionAbort(session->engine, kKcpAborted);
    }
    /* The carrier's UDP owner closes its read admission before service Finish. */
    if (notify_owner && lineIsAlive(line))
    {
        tunnelPrevDownStreamFinish(t, line);
    }
    for (size_t i = 0; i < count; ++i)
    {
        line_t *service = services[i];
        if (lineIsAlive(service))
        {
            kcpserver_lstate_t *ls = lineGetState(service, t);
            assert(ls->kind == kKcpServerRetiringService);
            kcpserverLinestateDestroy(ls);
            tunnelNextUpStreamFinish(t, service);
            lineDestroy(service);
        }
        lineUnref(service);
    }
    kcpserverCarrierRelease(carrier); // Published carrier/root ownership.
    kcpserverCarrierRelease(carrier); // Call-local guard.
}

static void sessionDestroyed(void *user)
{
    kcpserver_session_t *session = user;
    assert(session->service == NULL && ! session->carrier_read_held);
    kcpserverCarrierRelease(session->carrier);
    memoryFree(session);
}

static void sessionTerminal(void *user, kcp_result_t result)
{
    kcpserver_session_t *session = user;
    kcpserver_carrier_t *carrier = session->carrier;
    if (session->prev != NULL)
    {
        session->prev->next = session->next;
    }
    else
    {
        assert(carrier->sessions == session);
        carrier->sessions = session->next;
    }
    if (session->next != NULL)
    {
        session->next->prev = session->prev;
    }
    session->prev = session->next = NULL;
    assert(carrier->session_count > 0);
    --carrier->session_count;
    retireService(session, true);
    releaseServiceReadHold(session, carrier->sessions != NULL || carrier->pending);
    if (result != kKcpConfirmed && result != kKcpPeerDrained && result != kKcpAborted)
    {
        LOGD("KcpServer: session aborted (result %d)", (int) result);
    }
    if (carrier->active && carrier->sessions == NULL && ! carrier->pending)
    {
        kcpserverCarrierClose(carrier, true);
    }
    kcpSessionRelease(session->engine); // Carrier session-map ownership.
}

static void sessionEmit(void *user, sbuf_t *packet)
{
    kcpserver_session_t *session = user;
    kcpserver_carrier_t *carrier = session->carrier;
    if (! carrier->active)
    {
        bufferpoolReuseBuffer(carrier->pool, packet);
        return;
    }
    line_t *line = carrier->line;
    lineRef(line);
    tunnelPrevDownStreamPayload(carrier->tunnel, line, packet);
    lineUnref(line);
}

static void sessionPayload(void *user, sbuf_t *payload)
{
    kcpserver_session_t *session = user;
    line_t              *service = session->service;
    if (service == NULL || ! session->carrier->active)
    {
        bufferpoolReuseBuffer(session->carrier->pool, payload);
        return;
    }
    assert(session->init_entered);
    lineRef(service);
    tunnelNextUpStreamPayload(session->carrier->tunnel, service, payload);
    lineUnref(service);
}

static void sessionPeerClose(void *user)
{
    kcpserver_session_t *session = user;
    retireService(session, true);
    resumeCarrierForDrain(session);
}

static void sessionPressure(void *user, bool paused)
{
    kcpserver_session_t *session = user;
    line_t              *service = session->service;
    if (service == NULL || ! session->init_entered || ! session->carrier->active || session->carrier->transport_paused)
    {
        return;
    }
    lineRef(service);
    if (paused)
    {
        tunnelNextUpStreamPause(session->carrier->tunnel, service);
    }
    else
    {
        tunnelNextUpStreamResume(session->carrier->tunnel, service);
    }
    lineUnref(service);
}

void kcpserverCarrierControl(kcpserver_carrier_t *carrier, uint8_t kind, const uint8_t client[kKcpNonceSize],
                             const uint8_t server[kKcpNonceSize], const kcp_settings_t *settings)
{
    assert(carrier->active);
    sbuf_t *packet = kcpControlCreate(lineGetBufferPool(carrier->line), kind, client, server, settings);
    if (packet == NULL)
    {
        kcpserverCarrierClose(carrier, true);
        return;
    }
    line_t *line = carrier->line;
    lineRef(line);
    tunnelPrevDownStreamPayload(carrier->tunnel, line, packet);
    lineUnref(line);
}

static kcpserver_session_t *findSession(kcpserver_carrier_t *carrier, const kcp_wire_t *wire, bool exact_pair)
{
    for (kcpserver_session_t *session = carrier->sessions; session != NULL; session = session->next)
    {
        if (memcmp(kcpSessionClientNonce(session->engine), wire->client_nonce, kKcpNonceSize) == 0 &&
            (! exact_pair || memcmp(kcpSessionServerNonce(session->engine), wire->server_nonce, kKcpNonceSize) == 0))
        {
            return session;
        }
    }
    return NULL;
}

static void copyServiceContext(line_t *service, line_t *carrier)
{
    lineCopyContext(service, carrier);
    if (lineIsFallback(carrier))
    {
        lineMarkFallback(service);
        if (lineHasCloseLingerReason(carrier, kLineCloseLingerPeerWriteShutdown))
        {
            lineRequestCloseLinger(service, kLineCloseLingerPeerWriteShutdown);
        }
    }
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(service), IP_PROTO_TCP);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(service), IP_PROTO_TCP);
    if (linePrefersOrdinaryReadUpstream(carrier))
    {
        linePreferOrdinaryReadUpstream(service);
    }
    if (linePrefersOrdinaryReadDownstream(carrier))
    {
        linePreferOrdinaryReadDownstream(service);
    }
}

static void deliverCarrierEst(kcpserver_session_t *session)
{
    line_t *service = session->service;
    if (service == NULL || ! session->init_entered || ! lineIsAlive(service) || session->carrier_est_delivered)
    {
        return;
    }
    session->carrier_est_delivered = true;
    lineRef(service);
    tunnelNextUpStreamEst(session->carrier->tunnel, service);
    lineUnref(service);
}

static void promoteSession(kcpserver_carrier_t *carrier)
{
    kcpserver_tstate_t *ts = tunnelGetState(carrier->tunnel);
    assert(carrier->active && carrier->pending && carrier->session_count < kKcpMaximumSessions);
    kcpserver_session_t *session = memoryAllocateZero(sizeof(*session));
    session->carrier             = carrier;
    session->offered_settings    = carrier->offered_settings;
    kcpserverCarrierRetain(carrier);
    kcp_config_t config = {
        .send_mtu                  = ts->send_mtu,
        .fec_enabled               = ts->fec_enabled,
        .fec_data_shards           = ts->fec_data_shards,
        .fec_parity_shards         = ts->fec_parity_shards,
        .kcp_nodelay               = ts->kcp_nodelay,
        .kcp_no_congestion_control = ts->kcp_no_congestion_control,
        .kcp_interval_ms           = ts->kcp_interval_ms,
        .kcp_resend                = ts->kcp_resend,
        .kcp_ack_batch             = ts->kcp_ack_batch,
        .kcp_send_window           = ts->kcp_send_window,
        .kcp_recv_window           = ts->kcp_recv_window,
        .kcp_initial_cwnd          = ts->kcp_initial_cwnd,
        .kcp_rx_minrto_ms          = ts->kcp_rx_minrto_ms,
        .kcp_send_buffer_limit     = ts->kcp_send_buffer_limit,
        .ping_interval_ms          = ts->ping_interval_ms,
        .no_recv_timeout_ms        = ts->no_recv_timeout_ms,
        .close_drain_timeout_ms    = ts->close_drain_timeout_ms,
        .pool                      = lineGetBufferPool(carrier->line),
        .loop                      = getWorkerLoop(lineGetWID(carrier->line)),
    };
    const kcp_callbacks_t callbacks = {
        .emit         = sessionEmit,
        .payload      = sessionPayload,
        .peer_close   = sessionPeerClose,
        .pressure     = sessionPressure,
        .terminal     = sessionTerminal,
        .destroy_user = sessionDestroyed,
    };
    session->engine = kcpSessionCreate(
        &config, &callbacks, session, false, carrier->client_nonce, carrier->server_nonce, &carrier->pending_settings);
    if (session->engine == NULL)
    {
        kcpserverCarrierRelease(carrier);
        memoryFree(session);
        return;
    }
    line_t *service  = lineCreate(tunnelchainGetLinePools(tunnelGetChain(carrier->tunnel)), lineGetWID(carrier->line));
    session->service = service;
    copyServiceContext(service, carrier->line);
    kcpserver_lstate_t *service_ls = lineGetState(service, carrier->tunnel);
    *service_ls   = (kcpserver_lstate_t) {.kind = kKcpServerService, .carrier = carrier, .session = session};
    session->next = carrier->sessions;
    if (session->next != NULL)
    {
        session->next->prev = session;
    }
    carrier->sessions = session;
    ++carrier->session_count;
    carrier->pending = false;
    weventSetUserData(carrier->pending_timer, NULL);
    wtimerDelete(carrier->pending_timer);
    carrier->pending_timer = NULL;
    /* READY can immediately return KCP data or close the carrier. The service exists, but its next side is unopened. */
    kcp_session_t *engine = session->engine;
    kcpSessionRetain(engine);
    kcpserverCarrierControl(
        carrier, kKcpReady, kcpSessionClientNonce(engine), kcpSessionServerNonce(engine), kcpSessionSettings(engine));
    if (kcpSessionIsAlive(engine) && session->service != NULL)
    {
        session->init_entered = true;
        lineRef(service);
        tunnelNextUpStreamInit(carrier->tunnel, service);
        bool service_alive = lineIsAlive(service);
        lineUnref(service);
        if (kcpSessionIsAlive(engine))
        {
            if (service_alive && carrier->transport_paused && ! session->carrier_pause_delivered)
            {
                session->carrier_pause_delivered = true;
                lineRef(service);
                tunnelNextUpStreamPause(carrier->tunnel, service);
                lineUnref(service);
            }
            if (carrier->transport_established)
            {
                deliverCarrierEst(session);
            }
            if (kcpSessionIsAlive(engine))
            {
                kcpSessionSetReady(engine);
                kcpSessionStart(engine);
            }
        }
    }
    kcpSessionRelease(engine);
}

static void processControl(kcpserver_carrier_t *carrier, const kcp_wire_t *wire, const kcp_settings_t *settings,
                           uint64_t now)
{
    kcpserver_tstate_t *ts = tunnelGetState(carrier->tunnel);
    if (atomicLoadRelaxed(&ts->stopping) || ts->workers[lineGetWID(carrier->line)].quiescing)
    {
        return;
    }
    if (wire->kind == kKcpHello)
    {
        if (! kcpNonceIsZero(wire->server_nonce) || kcpNonceIsZero(wire->client_nonce) ||
            settings->data_shards != (ts->fec_enabled ? ts->fec_data_shards : 0) ||
            settings->parity_shards != (ts->fec_enabled ? ts->fec_parity_shards : 0))
        {
            return;
        }
        kcpserver_session_t *known = findSession(carrier, wire, false);
        if (known != NULL)
        {
            if (kcpSettingsEqual(&known->offered_settings, settings))
            {
                kcpserverCarrierControl(carrier,
                                        kKcpChallenge,
                                        kcpSessionClientNonce(known->engine),
                                        kcpSessionServerNonce(known->engine),
                                        kcpSessionSettings(known->engine));
            }
            return;
        }
        if (carrier->pending)
        {
            if (memcmp(carrier->client_nonce, wire->client_nonce, kKcpNonceSize) != 0 ||
                ! kcpSettingsEqual(&carrier->offered_settings, settings))
            {
                return;
            }
        }
        else
        {
            if (carrier->session_count >= kKcpMaximumSessions)
            {
                const uint64_t refusals = atomicIncU64Relaxed(&kcpserver_session_limit_refusals) + 1;
                /* Repeated unauthenticated HELLO packets can hit a full carrier at packet rate. */
                if (atomicLogRateLimiterShouldLog(&kcpserver_session_limit_log, 5000))
                    LOGW("KcpServer: refusing HELLO: carrier session limit reached "
                         "(last_carrier_sessions=%zu, session_limit=%u, process_refusals_total=%" PRIu64 ")",
                         carrier->session_count,
                         (unsigned) kKcpMaximumSessions,
                         refusals);
                return;
            }
            memcpy(carrier->client_nonce, wire->client_nonce, kKcpNonceSize);
            kcpNonceGenerate(carrier->server_nonce);
            carrier->offered_settings          = *settings;
            carrier->pending_settings          = *settings;
            carrier->pending_settings.close_ms = min(settings->close_ms, ts->close_drain_timeout_ms);
            carrier->pending                   = true;
            if (! kcpserverArmPending(carrier, kcpDeadline(now, ts->no_recv_timeout_ms)))
            {
                kcpserverCarrierClose(carrier, true);
                return;
            }
        }
        kcpserverCarrierControl(
            carrier, kKcpChallenge, carrier->client_nonce, carrier->server_nonce, &carrier->pending_settings);
    }
    else if (wire->kind == kKcpConfirm)
    {
        kcpserver_session_t *known = findSession(carrier, wire, true);
        if (known != NULL)
        {
            if (kcpSettingsEqual(kcpSessionSettings(known->engine), settings))
            {
                kcpserverCarrierControl(carrier, kKcpReady, wire->client_nonce, wire->server_nonce, settings);
            }
            return;
        }
        if (carrier->pending && now < carrier->pending_deadline &&
            memcmp(carrier->client_nonce, wire->client_nonce, kKcpNonceSize) == 0 &&
            memcmp(carrier->server_nonce, wire->server_nonce, kKcpNonceSize) == 0 &&
            kcpSettingsEqual(&carrier->pending_settings, settings))
        {
            promoteSession(carrier);
        }
    }
}

void kcpserverCarrierInput(kcpserver_carrier_t *carrier, sbuf_t *buf)
{
    assert(carrier->active);
    if (! bufferqueueTryPushBack(&carrier->input, &buf))
    {
        const buffer_budget_cost_t used   = bufferbudgetGetUsage(&carrier->input_budget);
        const buffer_budget_cost_t limits = bufferbudgetGetLimits(&carrier->input_budget);
        size_t                     charge;
        if (sbufTryGetQueueCharge(buf, &charge))
            LOGW("KcpServer: closing carrier: input retention admission refused "
                 "(worker=%u, retained_bytes=%zu, incoming_bytes=%zu, byte_limit=%zu, "
                 "retained_charge_bytes=%zu, incoming_charge_bytes=%zu, charge_limit_bytes=%zu)",
                 (unsigned) carrier->wid,
                 used.bytes,
                 sbufGetLength(buf),
                 limits.bytes,
                 used.charge,
                 charge,
                 limits.charge);
        else
            LOGW("KcpServer: closing carrier: input allocation charge is unrepresentable (incoming_bytes=%zu)",
                 sbufGetLength(buf));
        lineReuseBuffer(carrier->line, buf);
        kcpserverCarrierClose(carrier, true);
        return;
    }
    if (carrier->driving)
    {
        return;
    }
    kcpserverCarrierRetain(carrier);
    carrier->driving = true;
    while (carrier->active && (buf = bufferqueuePopFront(&carrier->input)) != NULL)
    {
        uint64_t now = wloopNowMonotonicMS(getWorkerLoop(lineGetWID(carrier->line)));
        if (carrier->pending && now >= carrier->pending_deadline)
        {
            carrier->pending = false;
        }
        kcp_wire_t wire;
        if (! kcpWireDecode(sbufGetRawPtr(buf), sbufGetLength(buf), &wire))
        {
            lineReuseBuffer(carrier->line, buf);
            continue;
        }
        if (wire.kind == kKcpWirePacket || wire.kind == kKcpWireFec)
        {
            kcpserver_session_t *session = findSession(carrier, &wire, true);
            if (session != NULL)
            {
                kcpSessionInput(session->engine, buf);
            }
            else
            {
                lineReuseBuffer(carrier->line, buf);
            }
        }
        else
        {
            kcp_settings_t settings;
            bool           valid = (wire.kind == kKcpHello || wire.kind == kKcpConfirm) &&
                         kcpSettingsDecode(wire.body, wire.body_len, &settings);
            lineReuseBuffer(carrier->line, buf);
            if (valid)
            {
                processControl(carrier, &wire, &settings, now);
            }
        }
    }
    carrier->driving = false;
    kcpserverCarrierRelease(carrier);
}

void kcpserverTunnelDownStreamEst(tunnel_t *t, line_t *l)
{
    kcpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->kind == kKcpServerRetiringService)
        return;
    assert(ls->kind == kKcpServerService && ls->session != NULL);
    if (! ls->session->service_est_delivered)
    {
        ls->session->service_est_delivered = true;
        relayToCarrier(ls->carrier, tunnelPrevDownStreamEst);
    }
}

void kcpserverTunnelDownStreamPause(tunnel_t *t, line_t *l)
{
    kcpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->kind == kKcpServerRetiringService)
        return;
    assert(ls->kind == kKcpServerService && ls->session != NULL);
    setCarrierReadHold(ls->session, true);
    relayToCarrier(ls->carrier, tunnelPrevDownStreamPause);
}

void kcpserverTunnelDownStreamResume(tunnel_t *t, line_t *l)
{
    kcpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->kind == kKcpServerRetiringService)
        return;
    assert(ls->kind == kKcpServerService && ls->session != NULL);
    setCarrierReadHold(ls->session, false);
    if (ls->carrier->carrier_read_holds == 0)
    {
        relayToCarrier(ls->carrier, tunnelPrevDownStreamResume);
    }
}

void kcpserverRelayToServices(kcpserver_carrier_t *carrier, bool pressure)
{
    kcp_session_t *engines[kKcpMaximumSessions];
    size_t         count = 0;
    for (kcpserver_session_t *session = carrier->sessions; session != NULL; session = session->next)
    {
        engines[count++] = session->engine;
        kcpSessionRetain(session->engine);
    }
    for (size_t i = 0; i < count; ++i)
    {
        /* Resolve through the authoritative list after each callback; an earlier one may close all children. */
        for (kcpserver_session_t *session = carrier->sessions; session != NULL; session = session->next)
        {
            if (session->engine == engines[i] && session->service != NULL && session->init_entered)
            {
                if (! pressure)
                {
                    deliverCarrierEst(session);
                }
                else if (! kcpSessionIsPressured(session->engine) && lineIsAlive(session->service))
                {
                    line_t *service = session->service;
                    /* A preceding callback may have changed the shared carrier hold. */
                    session->carrier_pause_delivered = carrier->transport_paused;
                    lineRef(service);
                    if (carrier->transport_paused)
                    {
                        tunnelNextUpStreamPause(carrier->tunnel, service);
                    }
                    else
                    {
                        tunnelNextUpStreamResume(carrier->tunnel, service);
                    }
                    lineUnref(service);
                }
                break;
            }
        }
        kcpSessionRelease(engines[i]);
    }
}

void kcpserverTunnelUpStreamEst(tunnel_t *t, line_t *l)
{
    kcpserver_lstate_t *ls = lineGetState(l, t);
    assert(ls->kind == kKcpServerCarrier && ls->carrier != NULL);
    kcpserver_carrier_t *carrier = ls->carrier;
    kcpserverCarrierRetain(carrier);
    carrier->transport_established = true;
    kcpserverRelayToServices(carrier, false);
    kcpserverCarrierRelease(carrier);
}
