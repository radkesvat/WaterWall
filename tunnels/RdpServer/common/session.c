#include "structure.h"

#include "loggers/network_logger.h"

/*
 * Same-line design: the protected `next` chain is initialized on the frontend
 * line itself, exactly once, only after a valid, authorized private proof.
 * Reentrancy rule: while an outer pump is running, nested input is only fed to
 * the TLS read BIO; the outer pump always keeps reading until TLS is idle, so
 * plaintext order is preserved across nested callbacks.
 */

static bool flushOutput(tunnel_t *t, line_t *l);
static bool feedFrames(tunnel_t *t, line_t *l, const uint8_t *data, size_t length);

bool rdpserverStillMine(tunnel_t *t, line_t *l)
{
    if (! lineIsAlive(l))
        return false;
    const rdpserver_lstate_t *ls = lineGetState(l, t);
    return ls->tunnel == t && ! ls->released;
}

static void stageDeadlineCallback(wtimer_t *timer)
{
    rdpserver_lstate_t *ls = weventGetUserdata(timer);
    assert(ls != NULL);
    int kind = -1;
    for (int i = 0; i < kRdpTimerCount; ++i)
    {
        if (ls->timers[i] == timer)
            kind = i;
    }
    assert(kind >= 0);
    ls->timers[kind]       = NULL;
    tunnel_t           *t  = ls->tunnel;
    line_t             *l  = ls->line;
    rdpserver_tstate_t *ts = tunnelGetState(t);
    if (kind == kRdpTimerClassify && ls->phase == kRdpServerClassifying && ts->has_fallback && ls->backend_verified)
    {
        /* A healthy fallback commits the bridge with the intact pending prefix. */
        LOGD("RdpServer: classification deadline expired; committing the bridge");
        rdpserverCommitBridge(t, l);
        return;
    }
    LOGW("RdpServer: closing connection: setup deadline %d expired (phase=%d)", kind, (int) ls->phase);
    rdpserverCloseFatal(t, l);
}

static void overallDeadlineCallback(wtimer_t *timer)
{
    rdpserver_lstate_t *ls = weventGetUserdata(timer);
    assert(ls != NULL && ls->overall_timer == timer);
    ls->overall_timer = NULL;
    LOGW("RdpServer: closing connection: overall opening deadline expired");
    rdpserverCloseFatal(ls->tunnel, ls->line);
}

static bool armTimer(wtimer_t **slot, line_t *l, rdpserver_lstate_t *ls, wtimer_cb cb, uint32_t ms)
{
    wtimerDeleteAndClear(slot);
    if (ms == 0)
        return true;
    wtimer_t *timer = wtimerAddDeadline(getWorkerLoop(lineGetWID(l)), cb, ms);
    if (timer == NULL)
        return false;
    *slot = timer;
    weventSetUserData(timer, ls);
    return true;
}

/* Aggregate retained charge of one session: records, classification buffer,
 * held bytes, saved CR/CC, partially assembled prelude units. */
static size_t retainedCharge(const rdpserver_lstate_t *ls)
{
    size_t n = ls->front_records.charge + ls->back_records.charge + ls->held_front_length + ls->held_back_length +
               ls->cr_length + ls->cc_length;
    n += rdptlsRetained(&ls->tls) + rdptlsRetained(&ls->btls); /* BIO residue and queued output */
    if (ls->classify != NULL)
        n += kRdpServerClassifyCap;
    if (ls->reader.unit != NULL)
        n += ls->reader.unit_length;
    if (ls->breader.unit != NULL)
        n += ls->breader.unit_length;
    return n;
}

void rdpserverBudgetSettle(tunnel_t *t, line_t *l)
{
    rdpserver_tstate_t *ts = tunnelGetState(t);
    rdpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->gate_slot_held && ls->gate_charge > 0)
    {
        const size_t now = retainedCharge(ls);
        if (now < ls->gate_charge)
        {
            rdpOpeningGateRelease(&ts->opening_gate, ls->gate_charge - now);
            ls->gate_charge = now;
        }
    }
}

/* Reserves BEFORE the storage grows or a TLS BIO accepts input. false: close the session. */
bool rdpserverBudgetCheck(tunnel_t *t, line_t *l, size_t extra)
{
    rdpserver_tstate_t *ts = tunnelGetState(t);
    rdpserver_lstate_t *ls = lineGetState(l, t);
    const bool established = ls->phase == kRdpServerPrivate || ls->phase == kRdpServerBridge;
    const size_t cap       = established ? ts->limits.session_established_charge : ts->limits.session_preauth_charge;
    const size_t need      = retainedCharge(ls) + extra;
    if (need > cap)
        return false;
    if (ls->gate_slot_held)
    {
        if (need > ls->gate_charge)
        {
            if (! rdpOpeningGateReserve(&ts->opening_gate, need - ls->gate_charge))
                return false;
            ls->gate_charge = need;
        }
        else
        {
            rdpserverBudgetSettle(t, l);
        }
    }
    return true;
}

bool rdpserverArmStage(tunnel_t *t, line_t *l, rdpserver_timer_kind_t kind, uint32_t ms)
{
    rdpserver_lstate_t *ls = lineGetState(l, t);
    return armTimer(&ls->timers[kind], l, ls, stageDeadlineCallback, ms);
}

void rdpserverCancelStage(tunnel_t *t, line_t *l, rdpserver_timer_kind_t kind)
{
    rdpserver_lstate_t *ls = lineGetState(l, t);
    wtimerDeleteAndClear(&ls->timers[kind]);
}

/* Cancels every setup deadline and the listener's opening slot (route committed). */
void rdpserverCancelSetup(tunnel_t *t, line_t *l)
{
    rdpserver_tstate_t *ts = tunnelGetState(t);
    rdpserver_lstate_t *ls = lineGetState(l, t);
    for (int i = 0; i < kRdpTimerCount; ++i)
        wtimerDeleteAndClear(&ls->timers[i]);
    wtimerDeleteAndClear(&ls->overall_timer);
    if (ls->gate_slot_held)
    {
        rdpOpeningGateRelease(&ts->opening_gate, ls->gate_charge);
        ls->gate_charge = 0;
        rdpOpeningGateLeave(&ts->opening_gate);
        ls->gate_slot_held = false;
        if (ls->process_slot_held)
        {
            rdpProcessAdmissionLeave();
            ls->process_slot_held = false;
        }
    }
}

bool rdpserverLinestateStart(tunnel_t *t, line_t *l, rdpserver_lstate_t *ls)
{
    rdpserver_tstate_t *ts = tunnelGetState(t);
    memoryZero(ls, sizeof(*ls));
    ls->tunnel = t;
    ls->line   = l;
    ls->phase  = kRdpServerOpening;
    rdpPreludeReaderInit(&ls->reader, ts->limits.max_opening_bytes);

    if (! rdpOpeningGateTryEnter(&ts->opening_gate))
    {
        LOGW("RdpServer: opening-session budget exhausted, refusing connection");
        lineZeroState(ls, sizeof(*ls));
        return false;
    }
    ls->gate_slot_held = true;
    if (! rdpProcessAdmissionTryEnter(ts->limits.process_opening_sessions))
    {
        LOGW("RdpServer: process-wide admission budget exhausted, refusing connection");
        rdpOpeningGateLeave(&ts->opening_gate);
        ls->gate_slot_held = false;
        lineZeroState(ls, sizeof(*ls));
        return false;
    }
    ls->process_slot_held = true;

    if (! armTimer(&ls->overall_timer, l, ls, overallDeadlineCallback, ts->limits.overall_deadline_ms) ||
        ! armTimer(&ls->timers[kRdpTimerOpening], l, ls, stageDeadlineCallback, ts->limits.opening_deadline_ms))
    {
        LOGE("RdpServer: failed to arm session deadlines");
        rdpserverLinestateDestroy(ls);
        return false;
    }
    return true;
}

/* ---- owned private-service child, HttpProxyServer lifecycle pattern ---- */

bool rdpserverChildStillMine(tunnel_t *t, line_t *child)
{
    if (! lineIsAlive(child))
        return false;
    const rdpserver_lstate_t *cls = lineGetState(child, t);
    return cls->tunnel == t && cls->is_child && cls->front != NULL;
}

/* Makes an owned line logically dead: unlink from the inventory, release the
 * (child) gate and the frontend reference, clear its state. Returns the line
 * (still alive, owed a destroy) or NULL. No callbacks run here. */
static line_t *detachOwned(tunnel_t *t, line_t **slot, bool has_gate)
{
    line_t *owned = *slot;
    if (owned == NULL)
        return NULL;
    rdpserver_tstate_t *ts  = tunnelGetState(t);
    rdpserver_lstate_t *ols = lineGetState(owned, t);
    rdpserver_worker_t *w   = &ts->workers[lineGetWID(owned)];
    *slot                   = NULL;
    if (ols->inv_prev != NULL)
        ols->inv_prev->inv_next = ols->inv_next;
    else
        w->children = ols->inv_next;
    if (ols->inv_next != NULL)
        ols->inv_next->inv_prev = ols->inv_prev;
    line_t *front = ols->front;
    if (has_gate)
        nextinitgateDestroy(&ols->gate, lineGetBufferPool(owned));
    lineZeroState(ols, sizeof(*ols));
    if (front != NULL)
        lineUnref(front);
    return owned;
}

static line_t *detachChild(tunnel_t *t, rdpserver_lstate_t *fls)
{
    return detachOwned(t, &fls->child, true);
}

line_t *rdpserverDetachBackend(tunnel_t *t, rdpserver_lstate_t *fls)
{
    return detachOwned(t, &fls->backend, false);
}

/* Owner path: the child is already dead to us. entry != NULL sends it Finish. */
static void finishDetachedChild(tunnel_t *t, line_t *child, tunnel_t *entry)
{
    discard t;
    lineRef(child);
    if (entry != NULL)
        tunnelUpStreamFin(entry, child);
    if (lineIsAlive(child))
        lineDestroy(child);
    lineUnref(child);
}

void rdpserverFinishDetachedBackend(tunnel_t *t, line_t *backend, bool send_finish)
{
    rdpserver_tstate_t *ts = tunnelGetState(t);
    finishDetachedChild(t, backend, send_finish ? ts->fallback_entry : NULL);
}

void rdpserverLinestateDestroy(rdpserver_lstate_t *ls)
{
    if (ls->tunnel == NULL)
        return;
    line_t *retired = ls->retired_backend;
    ls->retired_backend = NULL;
    tunnel_t           *t  = ls->tunnel;
    rdpserver_tstate_t *ts = tunnelGetState(t);
    ls->released           = true;
    for (int i = 0; i < kRdpTimerCount; ++i)
        wtimerDeleteAndClear(&ls->timers[i]);
    wtimerDeleteAndClear(&ls->overall_timer);
    if (ls->gate_slot_held)
    {
        rdpOpeningGateRelease(&ts->opening_gate, ls->gate_charge);
        ls->gate_charge = 0;
        rdpOpeningGateLeave(&ts->opening_gate);
        ls->gate_slot_held = false;
        if (ls->process_slot_held)
        {
            rdpProcessAdmissionLeave();
            ls->process_slot_held = false;
        }
    }
    rdpPreludeReaderDestroy(&ls->reader);
    memoryFree(ls->cr);
    memoryFree(ls->cc);
    memoryFree(ls->classify);
    rdptlsDestroy(&ls->tls);
    wCryptoZero(ls->exporter, sizeof(ls->exporter));
    rdpserverFallbackDestroyState(ls);
    line_t *child   = detachChild(t, ls);
    line_t *backend = rdpserverDetachBackend(t, ls);
    lineZeroState(ls, sizeof(*ls));
    if (backend != NULL)
        rdpserverFinishDetachedBackend(t, backend, true);
    if (child != NULL)
        finishDetachedChild(t, child, t->next);
    if (retired != NULL)
        lineUnref(retired);
}

void rdpserverCloseFatal(tunnel_t *t, line_t *l)
{
    assert(lineIsAlive(l));
    rdpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->tunnel != t || ls->is_child)
        return;
    lineRef(l);
    /* The frontend is finished first; the child is made dead before any
     * outward callback and then closed through the owner path. */
    rdpserverLinestateDestroy(ls);
    if (lineIsAlive(l))
        tunnelPrevDownStreamFinish(t, l);
    lineUnref(l);
}

/* Child Finish from next: the child is dead before any frontend continuation
 * and is never sent Finish back. */
/* Clean local close of the frontend: close_notify when TLS is the live route,
 * then retire the state and finish the frontend exactly once. */
void rdpserverGracefulFrontClose(tunnel_t *t, line_t *front)
{
    if (! rdpserverStillMine(t, front))
        return;
    lineRef(front);
    rdpserver_lstate_t *fls = lineGetState(front, t);
    if ((fls->phase == kRdpServerPrivate || fls->phase == kRdpServerBridge) && fls->tls.ssl != NULL)
    {
        rdptlsShutdown(&fls->tls);
        discard flushOutput(t, front);
    }
    if (rdpserverStillMine(t, front))
    {
        rdpserverLinestateDestroy(lineGetState(front, t));
        if (lineIsAlive(front))
            tunnelPrevDownStreamFinish(t, front);
    }
    lineUnref(front);
}

void rdpserverChildFinish(tunnel_t *t, line_t *child)
{
    rdpserver_lstate_t *cls = lineGetState(child, t);
    if (cls->tunnel != t || ! cls->is_child || cls->front == NULL)
        return;
    line_t *front = cls->front;
    lineRef(front);
    rdpserver_lstate_t *fls  = lineGetState(front, t);
    line_t             *dead = detachChild(t, fls);
    finishDetachedChild(t, dead, NULL);
    rdpserverGracefulFrontClose(t, front);
    lineUnref(front);
}

void rdpserverChildPayload(tunnel_t *t, line_t *child, sbuf_t *buf)
{
    rdpserver_lstate_t *cls = lineGetState(child, t);
    if (cls->tunnel != t || ! cls->is_child || cls->front == NULL)
    {
        lineReuseBuffer(child, buf);
        return;
    }
    line_t *front = cls->front;
    lineRef(front);
    rdpserver_lstate_t *fls = lineGetState(front, t);
    if (fls->tunnel != t || fls->released || fls->phase != kRdpServerPrivate)
    {
        lineReuseBuffer(child, buf);
        lineUnref(front);
        return;
    }
    const bool ok = rdpserverSendPrivateData(t, front, buf);
    if (lineIsAlive(child))
        lineReuseBuffer(child, buf);
    if (! ok && rdpserverStillMine(t, front))
        rdpserverCloseFatal(t, front);
    lineUnref(front);
}

/* Pause/Resume from the frontend's previous node. */
void rdpserverFrontPause(tunnel_t *t, line_t *l, bool paused)
{
    rdpserver_lstate_t *fls = lineGetState(l, t);
    if (fls->tunnel != t || fls->is_child)
        return;
    fls->prev_paused = paused;
    if (fls->backend != NULL)
    {
        rdpserverFallbackFrontPause(t, l, paused);
        return;
    }
    line_t *child    = fls->child;
    if (child == NULL || ! rdpserverChildStillMine(t, child))
        return;
    rdpserver_lstate_t *cls = lineGetState(child, t);
    if (nextinitgateSignal(&cls->gate, paused))
    {
        if (paused)
            tunnelNextUpStreamPause(t, child);
        else
            tunnelNextUpStreamResume(t, child);
    }
}

void rdpserverWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    rdpserver_tstate_t *ts = tunnelGetState(t);
    ts->workers[wid].quiescing = true;
}

void rdpserverWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    rdpserverWorkerQuiesce(t, wid, context);
    rdpserver_tstate_t *ts = tunnelGetState(t);
    while (ts->workers[wid].children != NULL)
    {
        rdpserver_lstate_t *cls   = ts->workers[wid].children;
        line_t             *front = cls->front;
        rdpserver_lstate_t *fls   = lineGetState(front, t);
        /* The borrowed frontend's owner closes it; it now has no owned line. */
        if (cls->is_backend)
            rdpserverFinishDetachedBackend(t, rdpserverDetachBackend(t, fls), true);
        else
            finishDetachedChild(t, detachChild(t, fls), t->next);
    }
}

/* Drains queued TLS ciphertext toward the previous node. false: the line state
 * is gone (closed by a callback) and the caller must stop. */
bool rdpserverFlushFront(tunnel_t *t, line_t *l);
static bool flushOutput(tunnel_t *t, line_t *l)
{
    for (;;)
    {
        rdpserver_lstate_t *ls = lineGetState(l, t);
        if (ls->tunnel != t || ls->released)
            return false;
        sbuf_t *out = rdptlsTakeOutput(&ls->tls);
        if (out == NULL)
            return true;
        if (! lineCallWithRefWithBuf(l, tunnelPrevDownStreamPayload, t, out))
            return false;
    }
}

static bool sendRaw(tunnel_t *t, line_t *l, const uint8_t *data, size_t length);
bool rdpserverSendRawFront(tunnel_t *t, line_t *l, const uint8_t *data, size_t length)
{
    return sendRaw(t, l, data, length);
}
bool rdpserverFlushFront(tunnel_t *t, line_t *l)
{
    return flushOutput(t, l);
}

static bool sendRaw(tunnel_t *t, line_t *l, const uint8_t *data, size_t length)
{
    buffer_pool_t *pool = lineGetBufferPool(l);
    sbuf_t        *buf  = bufferpoolGetBestFit(pool, length, bufferpoolGetLargeBufferPadding(pool));
    sbufSetLength(buf, length);
    memoryCopy(sbufGetMutablePtr(buf), data, length);
    if (! lineCallWithRefWithBuf(l, tunnelPrevDownStreamPayload, t, buf))
        return false;
    return rdpserverStillMine(t, l);
}

static void deliverBody(tunnel_t *t, line_t *l, const uint8_t *body, size_t length)
{
    rdpserver_lstate_t *ls    = lineGetState(l, t);
    line_t             *child = ls->child;
    if (child == NULL || ! rdpserverChildStillMine(t, child))
    {
        LOGW("RdpServer: private DATA with no live service child");
        rdpserverCloseFatal(t, l);
        return;
    }
    rdpserver_lstate_t *cls  = lineGetState(child, t);
    buffer_pool_t      *pool = lineGetBufferPool(child);
    sbuf_t             *buf  = bufferpoolGetBestFit(pool, length, bufferpoolGetLargeBufferPadding(pool));
    sbufSetLength(buf, length);
    memoryCopy(sbufGetMutablePtr(buf), body, length);

    lineRef(child);
    switch (nextinitgateSubmit(&cls->gate, &buf))
    {
    case kNextInitGateForward:
        discard lineCallWithRefWithBuf(child, tunnelNextUpStreamPayload, t, buf);
        break;
    case kNextInitGateQueued:
        break;
    case kNextInitGateRejected:
    default:
        lineReuseBuffer(child, buf);
        LOGW("RdpServer: early application input exceeded its bound");
        if (rdpserverStillMine(t, l))
            rdpserverCloseFatal(t, l);
        break;
    }
    lineUnref(child);
}

/* Streams DATA bodies out of already decrypted bytes. false: stop (closed). */
static bool feedFrames(tunnel_t *t, line_t *l, const uint8_t *data, size_t length)
{
    while (length > 0)
    {
        rdpserver_lstate_t *ls = lineGetState(l, t);
        size_t              consumed = 0, body_length = 0;
        const uint8_t      *body = NULL;
        rdp_frame_status_t  st   = rdpFrameParserNext(&ls->frames, data, length, &consumed, &body, &body_length);
        if (st == kRdpFrameError)
        {
            LOGW("RdpServer: private frame violation");
            rdpserverCloseFatal(t, l);
            return false;
        }
        if (st == kRdpFrameBody)
        {
            deliverBody(t, l, body, body_length);
            if (! rdpserverStillMine(t, l))
                return false;
        }
        data += consumed;
        length -= consumed;
        if (st == kRdpFrameNeedMore)
            break;
    }
    return true;
}

/* 1: committed private; 0: not authorized (nothing visible happened yet); -1: line closed. */
static int authorize(tunnel_t *t, line_t *l, const rdp_envelope_view_t *view)
{
    rdpserver_tstate_t *ts = tunnelGetState(t);
    rdpserver_lstate_t *ls = lineGetState(l, t);

    rdp_client_auth_t ca;
    if (! rdpClientAuthDecode(view->token, view->token_length, &ca))
        return 0;

    /* Constant work in the number of keys: no early exit, always verify. */
    const rdpserver_key_t *match = NULL;
    for (size_t i = 0; i < ts->key_count; ++i)
    {
        if (ts->keys[i].key_id == ca.key_id)
            match = &ts->keys[i];
    }
    const uint8_t *psk = match != NULL ? match->psk : ts->dummy_psk;
    const bool     proof_ok =
        rdpClientAuthVerify(ls->classify, view->envelope_length, &ca, psk, ls->exporter, &ls->prelude_hash);
    if (! proof_ok || match == NULL || ! match->enabled)
        return 0;

    const uint32_t selected = rdpSelectFrameBody(ca.max_frame_body, ts->limits.max_frame_body);
    if (selected == 0)
        return 0;

    rdp_server_accept_params_t params = {.key_id = match->key_id, .selected_max_frame_body = selected};
    if (! rdpSha256(&params.client_hash, ls->classify, view->envelope_length))
        return 0;
    getRandomBytes(params.nonce, sizeof(params.nonce));
    uint8_t padding[kRdpMaxHandshakePadding];
    uint32_t pad_limit = ts->limits.max_handshake_padding;
    if (pad_limit > kRdpMaxHandshakePadding)
        pad_limit = kRdpMaxHandshakePadding;
    uint32_t pad_random = 0;
    getRandomBytes(&pad_random, sizeof(pad_random));
    params.padding_length = (uint16_t) (pad_random % (pad_limit + 1U));
    getRandomBytes(padding, params.padding_length);
    params.padding = padding;

    uint8_t accept[kRdpEnvelopeMax];
    size_t  accept_length = rdpServerAcceptBuild(accept, sizeof(accept), &params, psk, ls->exporter, &ls->prelude_hash);
    if (accept_length == 0)
        return 0;

    /* Authorized: commit. The accept is queued toward the client before the
     * protected branch receives Init. */
    /* Irreversible PRIVATE selection is latched first; setup deadlines end. */
    ls->phase = kRdpServerPrivate;
    rdpserverCancelSetup(t, l);
    rdpFrameParserInit(&ls->frames, selected);
    ls->frame_limit = selected;

    /* Trailing authenticated private bytes of the same read stay retained until
     * the accept is queued and the service gate is ready. */
    const size_t tail_len  = ls->classify_length - view->envelope_length;
    uint8_t     *tail_copy = NULL;
    if (tail_len > 0)
    {
        tail_copy = memoryAllocate(tail_len);
        memoryCopy(tail_copy, ls->classify + view->envelope_length, tail_len);
    }

    /* Fallback: retire the unused backend intentionally BEFORE any private reply;
     * its late callbacks are dead and cannot fail the frontend. */
    if (ts->has_fallback && ! rdpserverRetireBackend(t, l))
    {
        memoryFree(tail_copy);
        return -1;
    }
    ls = lineGetState(l, t);

    if (! rdptlsWrite(&ls->tls, accept, accept_length))
    {
        LOGW("RdpServer: failed to write ServerAccept");
        memoryFree(tail_copy);
        rdpserverCloseFatal(t, l);
        return -1;
    }
    if (! flushOutput(t, l))
    {
        memoryFree(tail_copy);
        return -1;
    }

    rdpserver_worker_t *w = &ts->workers[lineGetWID(l)];
    if (w->quiescing)
    {
        memoryFree(tail_copy);
        rdpserverCloseFatal(t, l);
        return -1;
    }

    /* Owned child: created only now, after the accept is queued. */
    line_t *child = lineCreateForTunnel(t, lineGetWID(l));
    ls            = lineGetState(l, t);
    rdpserver_lstate_t *cls = lineGetState(child, t);
    memoryZero(cls, sizeof(*cls));
    cls->tunnel   = t;
    cls->line     = child;
    cls->is_child = true;
    cls->front    = l;
    lineRef(l);
    nextinitgateInit(&cls->gate, ts->limits.established_bytes, ts->limits.established_charge);
    cls->inv_next = w->children;
    if (cls->inv_next != NULL)
        cls->inv_next->inv_prev = cls;
    w->children = cls;
    ls->child   = child;

    lineCopyIngressContext(child, l);
    /* Authorized identity only; never the PSK or the proof. */
    char fallback_name[32];
    if (match->principal[0] == '\0')
    {
        snprintf(fallback_name, sizeof(fallback_name), "rdp-key-%u", (unsigned int) match->key_id);
    }
    lineAddAuthenticatedCredentials(child, match->principal[0] != '\0' ? match->principal : fallback_name, NULL);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(child), IP_PROTO_TCP);
    if (ls->prev_paused)
        discard nextinitgateSignal(&cls->gate, true);

    lineRef(child);
    const next_init_gate_result_t result = nextinitgateOpen(&cls->gate, t, child, NULL, rdpserverChildStillMine);
    lineUnref(child);
    if (result == kNextInitGateGone || ! rdpserverStillMine(t, l))
    {
        memoryFree(tail_copy);
        return -1;
    }
    ls = lineGetState(l, t);
    memoryFree(ls->classify);
    ls->classify        = NULL;
    ls->classify_length = 0;
    if (tail_len > 0)
    {
        const bool alive = feedFrames(t, l, tail_copy, tail_len);
        memoryFree(tail_copy);
        if (! alive)
            return -1;
    }
    return 1;
}

static void pump(tunnel_t *t, line_t *l);

int rdpserverClassifyStep(tunnel_t *t, line_t *l)
{
    rdpserver_tstate_t *ts = tunnelGetState(t);
    rdpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->tunnel != t || ls->phase != kRdpServerClassifying)
        return 0;
    if (ts->has_fallback && ! ls->backend_verified)
        return 0;
    if (! ls->candidate_not_private && ! ls->candidate_complete)
        return 0;

    /* Route selection is serialized with the frontend pump: nested input only
     * feeds the BIO while a commit runs. */
    const bool was_pumping = ls->pumping;
    ls->pumping            = true;
    lineRef(l);
    int rc = 0;
    if (ls->candidate_not_private)
    {
        if (! ts->has_fallback)
        {
            rdpserverCloseFatal(t, l);
            rc = -1;
        }
        else
        {
            rdpserverCommitBridge(t, l);
            rc = rdpserverStillMine(t, l) ? 1 : -1;
        }
    }
    else
    {
        const int r = authorize(t, l, &ls->candidate_view);
        if (r == 1)
            rc = 1;
        else if (r < 0)
            rc = -1;
        else if (! ts->has_fallback)
        {
            rdpserverCloseFatal(t, l);
            rc = -1;
        }
        else
        {
            /* Unknown key / bad proof / unsupported version: ordinary route, no private reply. */
            rdpserverCommitBridge(t, l);
            rc = rdpserverStillMine(t, l) ? 1 : -1;
        }
    }
    if (rdpserverStillMine(t, l))
    {
        ls = lineGetState(l, t);
        ls->pumping = was_pumping;
        if (! was_pumping)
            pump(t, l);
    }
    lineUnref(l);
    return rc;
}

/* Reads everything TLS can deliver. Never recursive: nested input only feeds the BIO. */
static void pump(tunnel_t *t, line_t *l);
void rdpserverPump(tunnel_t *t, line_t *l)
{
    pump(t, l);
}

static void pump(tunnel_t *t, line_t *l)
{
    lineRef(l);
    rdpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->pumping)
    {
        ls->dirty = true;
        lineUnref(l);
        return;
    }
    ls->pumping = true;

    for (;;)
    {
        ls = lineGetState(l, t);
        if (ls->tunnel != t || ls->released)
            break;

        if (ls->phase == kRdpServerTlsHandshake)
        {
            const rdp_tls_handshake_t hs = rdptlsHandshake(&ls->tls);
            if (! flushOutput(t, l))
                break;
            ls = lineGetState(l, t);
            if (hs == kRdpTlsHandshakeFailed)
            {
                LOGW("RdpServer: TLS handshake failed: %s", rdptlsErrorText());
                ls->pumping = false;
                rdpserverCloseFatal(t, l);
                break;
            }
            if (hs == kRdpTlsHandshakeWantMore)
            {
                ls = lineGetState(l, t);
                if (ls->dirty)
                {
                    ls->dirty = false;
                    continue;
                }
                break;
            }
            if (rdptlsBinding(&ls->tls, ls->exporter) != kRdpTlsBindingOk ||
                ! rdpPreludeHash(&ls->prelude_hash, ls->cr, ls->cr_length, ls->cc, ls->cc_length))
            {
                LOGW("RdpServer: TLS channel binding unavailable (version/EMS/resumption policy)");
                ls->pumping = false;
                rdpserverCloseFatal(t, l);
                break;
            }
            memoryFree(ls->cr);
            ls->cr        = NULL;
            ls->cr_length = 0;
            ls->classify  = memoryAllocate(kRdpServerClassifyCap);
            ls->phase     = kRdpServerClassifying;
            ls->front_ready = true;
            wtimerDeleteAndClear(&ls->timers[kRdpTimerFrontHs]);
            /* The classification deadline starts only when the session can select a
             * route: standalone now, fallback once the backend leaf is verified too. */
            if (! ((rdpserver_tstate_t *) tunnelGetState(t))->has_fallback || ls->backend_verified)
            {
                if (! armTimer(&ls->timers[kRdpTimerClassify], l, ls, stageDeadlineCallback,
                               ((rdpserver_tstate_t *) tunnelGetState(t))->limits.classification_deadline_ms))
                {
                    ls->pumping = false;
                    rdpserverCloseFatal(t, l);
                    break;
                }
            }
            continue;
        }

        uint8_t       scratch[kRdpServerReadChunk];
        size_t        n  = 0;
        rdp_tls_read_t rr = rdptlsRead(&ls->tls, scratch, sizeof(scratch), &n);
        if (rr == kRdpTlsReadIdle)
        {
            if (! flushOutput(t, l))
                break;
            ls = lineGetState(l, t);
            if (ls->dirty)
            {
                ls->dirty = false;
                continue;
            }
            break;
        }
        if (rr != kRdpTlsReadData)
        {
            /* close_notify or failure: both end the line (a bridge also closes the backend leg). */
            if (ls->phase == kRdpServerBridge && ls->btls_up)
            {
                rdptlsShutdown(&ls->btls);
                discard rdpserverFlushBackend(t, l);
                if (! rdpserverStillMine(t, l))
                    break;
                ls = lineGetState(l, t);
            }
            ls->pumping = false;
            rdpserverCloseFatal(t, l);
            break;
        }

        if (ls->phase == kRdpServerPrivate)
        {
            if (! feedFrames(t, l, scratch, n))
                break;
            continue;
        }
        if (ls->phase == kRdpServerBridge)
        {
            rdpserverBridgeFrontData(t, l, scratch, n);
            continue;
        }

        /* Classifying: one SSL_read is one TLS record. */
        rdpserver_tstate_t *ts = tunnelGetState(t);
        if (ts->has_fallback && ! rdpserverRecordsAdd(&ls->front_records, scratch, n, &ts->limits))
        {
            LOGW("RdpServer: pre-commit retained records exceeded their bound");
            ls->pumping = false;
            rdpserverCloseFatal(t, l);
            break;
        }
        if (ts->has_fallback)
        {
            rdpserverUpdateLocalHold(t, l, true);
            if (! rdpserverStillMine(t, l))
                break;
            ls = lineGetState(l, t);
        }
        if (! ls->candidate_not_private)
        {
            if (ls->classify_length + n > kRdpServerClassifyCap)
            {
                if (! ts->has_fallback)
                {
                    ls->pumping = false;
                    rdpserverCloseFatal(t, l);
                    break;
                }
                ls->candidate_not_private = true;
                ls->candidate_complete    = false;
            }
            else
            {
                memoryCopy(ls->classify + ls->classify_length, scratch, n);
                ls->classify_length += n;
                switch (rdpEnvelopeRecognize(ls->classify, ls->classify_length, kRdpMsgClientAuth,
                                             &ls->candidate_view))
                {
                case kRdpEnvelopeNeedMore:
                    ls->candidate_complete = false;
                    break;
                case kRdpEnvelopeNotPrivate:
                    ls->candidate_not_private = true;
                    ls->candidate_complete    = false;
                    break;
                case kRdpEnvelopeCompleteCandidate:
                default:
                    ls->candidate_complete = true;
                    break;
                }
            }
        }
        const int step = rdpserverClassifyStep(t, l);
        if (step < 0)
            goto out;
    }
    if (lineIsAlive(l) && ((rdpserver_lstate_t *) lineGetState(l, t))->tunnel == t)
        ((rdpserver_lstate_t *) lineGetState(l, t))->pumping = false;
out:
    lineUnref(l);
}

static void feedTls(tunnel_t *t, line_t *l, sbuf_t *buf);

/* Feeds a copy of retained cleartext-coalesced ciphertext into the frontend TLS leg. */
void rdpserverFeedFrontBytes(tunnel_t *t, line_t *l, const uint8_t *data, size_t length)
{
    buffer_pool_t *pool = lineGetBufferPool(l);
    sbuf_t        *buf  = bufferpoolGetBestFit(pool, length, bufferpoolGetLargeBufferPadding(pool));
    sbufSetLength(buf, length);
    memoryCopy(sbufGetMutablePtr(buf), data, length);
    feedTls(t, l, buf);
}

/* Feeds ciphertext; consumes buf on every result. */
static void feedTls(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    rdpserver_lstate_t *ls = lineGetState(l, t);
    if (! rdptlsFeed(&ls->tls, buf))
    {
        LOGW("RdpServer: TLS input admission refused");
        rdpserverCloseFatal(t, l);
        return;
    }
    pump(t, l);
}

static void startTls(tunnel_t *t, line_t *l, sbuf_t *rest)
{
    rdpserver_tstate_t *ts = tunnelGetState(t);
    rdpserver_lstate_t *ls = lineGetState(l, t);

    if (ts->has_fallback)
    {
        rdpserverFallbackOnConnectionRequest(t, l, rest);
        return;
    }
    ls->cr = rdpPreludeReaderTake(&ls->reader, &ls->cr_length);
    ls->cc = memoryAllocate(kRdpConnectionConfirmSize);
    rdp_connection_request_t req;
    if (! rdpParseConnectionRequest(ls->cr, ls->cr_length, &req))
    {
        if (rest != NULL)
            lineReuseBuffer(l, rest);
        LOGW("RdpServer: malformed Connection Request");
        rdpserverCloseFatal(t, l);
        return;
    }
    const uint32_t selected = rdpSelectStandaloneProtocol(req.requested_protocols);
    if (selected == 0)
    {
        if (rest != NULL)
            lineReuseBuffer(l, rest);
        rdpBuildConnectionConfirmFailure(ls->cc, kRdpNegFailureHybridRequiredByServer);
        lineRef(l);
        discard sendRaw(t, l, ls->cc, kRdpConnectionConfirmSize);
        if (lineIsAlive(l) && ((rdpserver_lstate_t *) lineGetState(l, t))->tunnel == t)
            rdpserverCloseFatal(t, l);
        lineUnref(l);
        return;
    }
    ls->cc_length = rdpBuildConnectionConfirmSelect(ls->cc, selected);

    /* The TLS state must exist before the CC leaves: the peer may answer
     * synchronously with its ClientHello, re-entering this node. */
    if (! rdptlsInit(&ls->tls, ts->ssl_contexts[lineGetWID(l)], lineGetBufferPool(l), true))
    {
        if (rest != NULL)
            lineReuseBuffer(l, rest);
        rdpserverCloseFatal(t, l);
        return;
    }
    ls->phase = kRdpServerTlsHandshake;
    wtimerDeleteAndClear(&ls->timers[kRdpTimerOpening]);
    if (! armTimer(&ls->timers[kRdpTimerFrontHs], l, ls, stageDeadlineCallback, ts->limits.tls_handshake_deadline_ms))
    {
        if (rest != NULL)
            lineReuseBuffer(l, rest);
        rdpserverCloseFatal(t, l);
        return;
    }
    lineRef(l);
    if (! sendRaw(t, l, ls->cc, ls->cc_length))
    {
        if (rest != NULL && lineIsAlive(l))
            lineReuseBuffer(l, rest);
        lineUnref(l);
        return;
    }
    if (rest != NULL)
        feedTls(t, l, rest);
    else
        pump(t, l);
    lineUnref(l);
}

void rdpserverIngest(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    rdpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->tunnel != t || ls->released)
    {
        lineReuseBuffer(l, buf);
        return;
    }
    if (ls->is_child || ls->is_backend)
    {
        lineReuseBuffer(l, buf);
        return;
    }
    if (ls->phase != kRdpServerRawPass && ! rdpserverBudgetCheck(t, l, sbufGetLength(buf)))
    {
        LOGW("RdpServer: retained-storage budget exceeded; closing");
        lineReuseBuffer(l, buf);
        rdpserverCloseFatal(t, l);
        return;
    }
    if ((ls->phase == kRdpServerBackendNegotiation || ls->phase == kRdpServerRawPass) &&
        rdpserverFallbackFrontendIngest(t, l, buf))
        return;
    if (ls->phase != kRdpServerOpening)
    {
        feedTls(t, l, buf);
        return;
    }
    size_t                consumed = 0;
    rdp_prelude_status_t st = rdpPreludeReaderFeed(&ls->reader, sbufGetRawPtr(buf), sbufGetLength(buf), &consumed);
    if (st == kRdpPreludeError)
    {
        if (rdpserverFallbackDelegateMalformed(t, l, buf, consumed))
            return;
        LOGW("RdpServer: invalid TPKT/X.224 prelude");
        lineReuseBuffer(l, buf);
        rdpserverCloseFatal(t, l);
        return;
    }
    if (st == kRdpPreludeNeedMore)
    {
        lineReuseBuffer(l, buf);
        return;
    }
    if (consumed == sbufGetLength(buf))
    {
        lineReuseBuffer(l, buf);
        startTls(t, l, NULL);
        return;
    }
    sbufShiftRight(buf, consumed);
    startTls(t, l, buf);
}

bool rdpserverSendPrivateData(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    rdpserver_lstate_t *ls = lineGetState(l, t);
    const uint8_t      *src = sbufGetRawPtr(buf);
    size_t              left = sbufGetLength(buf);
    uint8_t             frame[kRdpFrameHeaderSize + kRdpMaxFrameBody];
    const size_t        chunk_max = ls->frame_limit < kRdpMaxFrameBody ? ls->frame_limit : kRdpMaxFrameBody;
    bool                ok        = true;

    /* Reserve before generating output: framed ciphertext is retained in the write BIO. */
    if (! rdpserverBudgetCheck(t, l, left + (left / chunk_max + 1) * (kRdpFrameHeaderSize + 64)))
    {
        LOGW("RdpServer: retained-storage budget exceeded while sending private data; closing");
        rdpserverCloseFatal(t, l);
        return false;
    }

    while (left > 0 && ok)
    {
        const size_t chunk = left < chunk_max ? left : chunk_max;
        rdpFrameWriteHeader(frame, kRdpFrameData, (uint32_t) chunk);
        memoryCopy(frame + kRdpFrameHeaderSize, src, chunk);
        ok = rdptlsWrite(&ls->tls, frame, kRdpFrameHeaderSize + chunk);
        src += chunk;
        left -= chunk;
        if (ok)
        {
            const rdpserver_tstate_t *ts = tunnelGetState(t);
            uint8_t pad[kRdpFrameHeaderSize + kRdpMaxPadBody];
            const size_t pad_len = rdpShapingMakePad(&ts->shaping, ls->frame_limit, &ls->pad_added, ls->prev_paused, pad);
            if (pad_len > 0)
                ok = rdptlsWrite(&ls->tls, pad, pad_len); /* FIFO: strictly after the DATA it follows */
        }
        if (ok)
        {
            lineRef(l);
            const bool alive = flushOutput(t, l);
            lineUnref(l);
            if (! alive)
            {
                /* buffer is still ours: caller recycles it, state is gone */
                return false;
            }
            ls = lineGetState(l, t);
        }
    }
    return ok;
}
