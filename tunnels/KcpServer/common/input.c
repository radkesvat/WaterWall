#include "structure.h"

#include "loggers/network_logger.h"

static atomic_log_rate_limiter_t kcpserver_session_limit_log;
static atomic_ullong             kcpserver_session_limit_refusals;

bool kcpserverCarrierControl(kcpserver_carrier_t *carrier, uint8_t kind, const uint8_t client[kKcpNonceSize],
                             const uint8_t server[kKcpNonceSize], const kcp_settings_t *settings)
{
    assert(carrier->active);
    sbuf_t *packet = kcpControlCreate(carrier->pool, kind, client, server, settings);
    if (packet == NULL)
    {
        kcpserverCarrierClose(carrier, true);
        return false;
    }
    tunnelPrevDownStreamPayload(carrier->tunnel, carrier->line, packet);
    return true;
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

static bool beginChallenge(kcpserver_carrier_t *carrier, const kcp_wire_t *wire, const kcp_settings_t *settings,
                           const kcp_options_t *options, uint64_t now)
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
        return false;
    }
    memcpy(carrier->client_nonce, wire->client_nonce, kKcpNonceSize);
    kcpNonceGenerate(carrier->server_nonce);
    carrier->offered_settings          = *settings;
    carrier->pending_settings          = *settings;
    carrier->pending_settings.close_ms = min(settings->close_ms, options->close_drain_timeout_ms);
    carrier->pending                   = true;
    if (! kcpserverArmPending(carrier, kcpDeadline(now, options->no_recv_timeout_ms)))
    {
        kcpserverCarrierClose(carrier, true);
        return false;
    }
    return true;
}

static void handleHello(kcpserver_carrier_t *carrier, const kcp_wire_t *wire, const kcp_settings_t *settings,
                        const kcp_options_t *options, uint64_t now)
{
    if (! kcpNonceIsZero(wire->server_nonce) || kcpNonceIsZero(wire->client_nonce) ||
        settings->data_shards != options->fec_data_shards || settings->parity_shards != options->fec_parity_shards)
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

    /* A repeated HELLO can reuse the challenge, but must not reset its deadline. */
    if (carrier->pending)
    {
        if (memcmp(carrier->client_nonce, wire->client_nonce, kKcpNonceSize) != 0 ||
            ! kcpSettingsEqual(&carrier->offered_settings, settings))
            return;
    }
    else if (! beginChallenge(carrier, wire, settings, options, now))
        return;

    kcpserverCarrierControl(
        carrier, kKcpChallenge, carrier->client_nonce, carrier->server_nonce, &carrier->pending_settings);
}

static void handleConfirm(kcpserver_carrier_t *carrier, const kcp_wire_t *wire, const kcp_settings_t *settings,
                          uint64_t now)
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
        kcpserverPromoteSession(carrier);
    }
}

static void processControl(kcpserver_carrier_t *carrier, const kcp_wire_t *wire, const kcp_settings_t *settings,
                           uint64_t now)
{
    kcpserver_tstate_t *ts = tunnelGetState(carrier->tunnel);
    if (atomicLoadRelaxed(&ts->stopping) || ts->workers[carrier->wid].quiescing)
    {
        return;
    }
    if (wire->kind == kKcpHello)
        handleHello(carrier, wire, settings, &ts->options, now);
    else if (wire->kind == kKcpConfirm)
        handleConfirm(carrier, wire, settings, now);
}

void kcpserverCarrierInput(kcpserver_carrier_t *carrier, sbuf_t *buf)
{
    if (! carrier->active)
    {
        bufferpoolReuseBuffer(carrier->pool, buf);
        return;
    }
    /* The carrier slot serializes datagrams. Preserve the admission
     * limits for this delivery before handing it to the session. */
    buffer_budget_cost_t cost;
    const bool           valid_cost = bufferbudgetTryGetCost(buf, &cost);
    if (! valid_cost || cost.bytes > kKcpInputByteLimit || cost.charge > kKcpInputChargeLimit)
    {
        if (valid_cost)
            LOGW("KcpServer: closing carrier: input admission refused "
                 "(worker=%u, incoming_bytes=%zu, byte_limit=%u, incoming_charge_bytes=%zu, charge_limit_bytes=%u)",
                 (unsigned) carrier->wid,
                 cost.bytes,
                 (unsigned) kKcpInputByteLimit,
                 cost.charge,
                 (unsigned) kKcpInputChargeLimit);
        else
            LOGW("KcpServer: closing carrier: input allocation charge is unrepresentable (incoming_bytes=%zu)",
                 sbufGetLength(buf));
        lineReuseBuffer(carrier->line, buf);
        kcpserverCarrierClose(carrier, true);
        return;
    }
    uint64_t now = wloopNowMonotonicMS(getWorkerLoop(carrier->wid));
    if (carrier->pending && now >= carrier->pending_deadline)
        carrier->pending = false;

    kcp_wire_t wire;
    if (! kcpWireDecode(sbufGetRawPtr(buf), sbufGetLength(buf), &wire))
    {
        lineReuseBuffer(carrier->line, buf);
        return;
    }
    if (wire.kind == kKcpWirePacket || wire.kind == kKcpWireFec)
    {
        kcpserver_session_t *session = findSession(carrier, &wire, true);
        if (session != NULL)
            kcpSessionInput(session->engine, buf);
        else
            lineReuseBuffer(carrier->line, buf);
        return;
    }
    kcp_settings_t settings;
    bool           valid =
        (wire.kind == kKcpHello || wire.kind == kKcpConfirm) && kcpSettingsDecode(wire.body, wire.body_len, &settings);
    lineReuseBuffer(carrier->line, buf);
    if (valid)
        processControl(carrier, &wire, &settings, now);
}
