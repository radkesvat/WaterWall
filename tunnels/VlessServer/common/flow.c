#include "internal.h"
#include "loggers/network_logger.h"

void vlessserverTryBypassTcp(tunnel_t *t, line_t *l)
{
    vlessserver_lstate_t *ls = lineGetState(l, t);
    if (ls->phase != kVlessServerPhaseTcp || ! ls->response_sent || ls->input_dispatching || ls->response_dispatching ||
        bufferqueueGetEntryCount(&ls->pending_up) != 0 || bufferqueueGetEntryCount(&ls->pending_down) != 0)
        return;

    assert(ls->line_kind == kVlessServerLineKindClient);
    assert(bufferreaderLength(&ls->reader) == 0 && bufferreaderHeaderLength(&ls->reader) == 0 &&
           bufferreaderEntryCount(&ls->reader) == 0);
    vlessserverLinestateDestroy(ls);
    tunnelBypassLine(t, l);
}

/* Each Init snapshots receiver pressure. A signal relayed during Init supersedes the snapshot. */
bool vlessserverReplayReceiverPause(tunnel_t *t, line_t *branch, vlessserver_lstate_t *client)
{
    if (! client->pending_receiver_pause)
        return true;

    client->pending_receiver_pause = false;
    if (client->phase == kVlessServerPhaseFallback)
    {
        vlessserver_tstate_t *ts = tunnelGetState(t);
        return lineCallWithRef(branch, tunnelUpStreamPause, ts->fallback_tunnel);
    }
    return lineCallWithRef(branch, tunnelNextUpStreamPause, t);
}

/* Consume the complete first reply on every path. Its header and body share one ordinary buffer. */
static sbuf_t *vlessserverPrependFirstResponse(line_t *l, sbuf_t *body)
{
    sbuf_t *out = body;
    if (! sbufIsSplice(body) && sbufGetHeadroom(body) >= kVlessResponseLen)
    {
        sbufShiftLeft(out, kVlessResponseLen);
    }
    else
    {
        buffer_pool_t *pool     = lineGetBufferPool(l);
        const size_t   body_len = sbufGetLength(body);
        const uint64_t total    = (uint64_t) kVlessResponseLen + body_len;
        out                     = bufferpoolTryGetBestFit(pool, total, bufferpoolGetLargeBufferPadding(pool));
        if (UNLIKELY(out == NULL))
        {
            lineReuseBuffer(l, body);
            return NULL;
        }
        sbufReadRangeToMemory(body, sbufGetMutablePtr(out) + kVlessResponseLen, body_len);
        sbufSetLength(out, total);
        lineReuseBuffer(l, body);
    }
    uint8_t *header = sbufGetMutablePtr(out);
    header[0]       = kVlessVersion;
    header[1]       = 0;
    return out;
}

bool vlessserverDrainResponse(tunnel_t *t, line_t *l, bool admitted)
{
    vlessserver_lstate_t *ls = lineGetState(l, t);
    if (ls->response_dispatching)
    {
        return true;
    }
    lineRef(l);
    ls->response_dispatching = true;
    const bool tcp           = ls->phase == kVlessServerPhaseTcp;
    while (tcp || admitted || ! ls->response_paused)
    {
        sbuf_t *out = bufferqueuePopFront(&ls->pending_down);
        if (out == NULL)
        {
            break;
        }
        /* Admission covers this reply only. Nested UDP replies must observe any new Pause. */
        admitted = false;
        if (! ls->response_sent)
        {
            if (UNLIKELY(sbufGetLength(out) == 0))
            {
                lineReuseBuffer(l, out);
                continue;
            }
            out = vlessserverPrependFirstResponse(l, out);
            if (UNLIKELY(out == NULL))
            {
                vlessserverCloseLineBidirectional(t, l);
                lineUnref(l);
                return false;
            }
            ls->response_sent = true;
        }
        tunnelPrevDownStreamPayload(t, l, out);
        if (UNLIKELY(! lineIsAlive(l)))
        {
            lineUnref(l);
            return false;
        }
        ls = lineGetState(l, t);
        if (UNLIKELY(ls->tunnel != t || ls->phase == kVlessServerPhaseClosing))
        {
            lineUnref(l);
            return false;
        }
    }
    ls->response_dispatching = false;
    lineUnref(l);
    return true;
}

bool vlessserverForwardResponse(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    vlessserver_lstate_t *ls        = lineGetState(l, t);
    bool                  has_older = bufferqueueGetEntryCount(&ls->pending_down) != 0;
    if (ls->response_sent && ! ls->response_dispatching && ! has_older)
    {
        return lineCallWithRefWithBuf(l, tunnelPrevDownStreamPayload, t, buf);
    }
    if (UNLIKELY(! bufferqueueTryPushBack(&ls->pending_down, &buf)))
    {
        const buffer_budget_cost_t usage           = bufferbudgetGetUsage(&ls->response_budget);
        const buffer_budget_cost_t limits          = bufferbudgetGetLimits(&ls->response_budget);
        const size_t               incoming_bytes  = sbufGetLength(buf);
        const size_t               incoming_charge = sbufGetQueueCharge(buf);
        LOGW("VlessServer: closing connection: response ordering queue refused: %s "
             "(retained_bytes=%zu, incoming_bytes=%zu, limit_bytes=%zu, retained_charge_bytes=%zu, "
             "incoming_charge_bytes=%zu, limit_charge_bytes=%zu)",
             incoming_bytes > limits.bytes - usage.bytes      ? "byte budget exceeded"
             : incoming_charge > limits.charge - usage.charge ? "storage charge budget exceeded"
                                                              : "queue admission failed",
             usage.bytes,
             incoming_bytes,
             limits.bytes,
             usage.charge,
             incoming_charge,
             limits.charge);
        lineReuseBuffer(l, buf);
        vlessserverCloseLineBidirectional(t, l);
        return false;
    }
    /* TCP ordering storage drains through advisory Pause. The UDP association
     * still controls its independent response producer; admitted replies complete. */
    return vlessserverDrainResponse(t, l, ! has_older);
}

void vlessserverReconcileUdpSourcePermission(tunnel_t *t, line_t *client_l)
{
    vlessserver_lstate_t *client = lineGetState(client_l, t);
    if (client->phase == kVlessServerPhaseClosing || client->tunnel != t ||
        client->udp_backend_paused == client->udp_source_pause_sent)
        return;
    /* Publish before reentry. Resume may replace the backend and acquire a new
     * hold, or destroy this client; nothing writes state after the callback. */
    client->udp_source_pause_sent = client->udp_backend_paused;
    if (client->udp_source_pause_sent)
        discard lineCallWithRef(client_l, tunnelPrevDownStreamPause, t);
    else if (! wloopIsQuiescing(getWorkerLoop(lineGetWID(client_l))))
        discard lineCallWithRef(client_l, tunnelPrevDownStreamResume, t);
}

void vlessserverOnSelectedEstablished(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls)
{
    line_t *client = l;
    if (ls->line_kind == kVlessServerLineKindUdpRemote)
    {
        client = ls->client_line;
        if (UNLIKELY(client == NULL || ! lineIsAlive(client)))
        {
            vlessserverCloseLineBidirectional(t, l);
            return;
        }
    }
    lineRef(l);
    lineRef(client);
    vlessserver_lstate_t *client_ls = lineGetState(client, t);
    if (client == l || ! client_ls->transport_est_sent)
    {
        bool was_dispatching            = client_ls->response_dispatching;
        client_ls->transport_est_sent   = true;
        client_ls->response_dispatching = true;
        tunnelPrevDownStreamEst(t, client);
        /* An owned UDP backend may finish while the client association survives.
         * Its death must not strand the client's response-ordering guard. */
        if (lineIsAlive(client))
        {
            client_ls = lineGetState(client, t);
            if (client_ls->tunnel == t && client_ls->phase != kVlessServerPhaseClosing)
            {
                client_ls->response_dispatching = was_dispatching;
                if (vlessserverDrainResponse(t, client, false))
                    vlessserverTryBypassTcp(t, client);
            }
        }
    }
    lineUnref(client);
    lineUnref(l);
}
