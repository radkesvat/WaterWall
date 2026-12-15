#include "structure.h"

#include "loggers/network_logger.h"

#include <openssl/x509.h>

/*
 * Fallback bridge. The backend is an owned child line
 * created on the frontend's worker at frontend Init, entered through the exact
 * resolved fallback branch entry. Windows decides the security mode. A mode
 * outside the intercepted set becomes a raw byte relay; an intercepted
 * mode starts two independent TLS legs, and only after the backend leaf equals
 * the frontend leaf and the frontend TLS completed is the first
 * application record classified. PRIVATE retires the backend; otherwise the
 * bridge replays the retained records and relays one record per write.
 */

static bool backendLive(tunnel_t *t, line_t *backend)
{
    if (backend == NULL || ! lineIsAlive(backend))
        return false;
    const rdpserver_lstate_t *bls = lineGetState(backend, t);
    return bls->tunnel == t && bls->is_backend && bls->front != NULL;
}

static void zeroPtr(uint8_t **p, size_t *len)
{
    memoryFree(*p);
    *p = NULL;
    if (len != NULL)
        *len = 0;
}

void rdpserverFallbackDestroyState(rdpserver_lstate_t *ls)
{
    rdpPreludeReaderDestroy(&ls->breader);
    zeroPtr(&ls->held_front, &ls->held_front_length);
    zeroPtr(&ls->held_back, &ls->held_back_length);
    rdptlsDestroy(&ls->btls);
    ls->btls_up = false;
    rdpserverRecordsFree(&ls->front_records);
    rdpserverRecordsFree(&ls->back_records);
}

bool rdpserverLeafMatches(rdpserver_tstate_t *ts, rdp_tls_t *btls)
{
    X509 *peer = SSL_get1_peer_certificate(btls->ssl);
    if (peer == NULL)
        return false;
    uint8_t *der    = NULL;
    const int length = i2d_X509(peer, &der);
    X509_free(peer);
    if (length <= 0 || der == NULL)
        return false;
    const bool equal = (size_t) length == ts->leaf_der_length && memoryCompare(der, ts->leaf_der, (size_t) length) == 0;
    OPENSSL_free(der);
    return equal;
}

/* ---- backend child line ---------------------------------------------------- */

bool rdpserverBackendCreate(tunnel_t *t, line_t *l)
{
    rdpserver_tstate_t *ts = tunnelGetState(t);
    rdpserver_worker_t *w  = &ts->workers[lineGetWID(l)];
    if (w->quiescing)
        return false;
    rdpserver_lstate_t *ls      = lineGetState(l, t);
    line_t             *backend = lineCreateForTunnel(t, lineGetWID(l));
    rdpserver_lstate_t *bls     = lineGetState(backend, t);
    memoryZero(bls, sizeof(*bls));
    bls->tunnel     = t;
    bls->line       = backend;
    bls->is_backend = true;
    bls->front      = l;
    lineRef(l);
    bls->inv_next = w->children;
    if (bls->inv_next != NULL)
        bls->inv_next->inv_prev = bls;
    w->children = bls;
    ls->backend = backend;

    /* Ingress metadata only: the fixed Windows destination belongs to the branch. */
    lineCopyIngressContext(backend, l);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(backend), IP_PROTO_TCP);

    lineRef(backend);
    tunnelUpStreamInit(ts->fallback_entry, backend);
    lineUnref(backend);
    return rdpserverStillMine(t, l);
}

static bool sendToBackend(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    rdpserver_tstate_t *ts = tunnelGetState(t);
    rdpserver_lstate_t *ls = lineGetState(l, t);
    line_t             *backend = ls->backend;
    if (! backendLive(t, backend))
    {
        lineReuseBuffer(l, buf);
        return false;
    }
    if (! lineCallWithRefWithBuf(backend, tunnelUpStreamPayload, ts->fallback_entry, buf))
        return false;
    return rdpserverStillMine(t, l);
}

static sbuf_t *copyBuffer(line_t *l, const uint8_t *data, size_t length)
{
    buffer_pool_t *pool = lineGetBufferPool(l);
    sbuf_t        *buf  = bufferpoolGetBestFit(pool, length, bufferpoolGetLargeBufferPadding(pool));
    sbufSetLength(buf, length);
    memoryCopy(sbufGetMutablePtr(buf), data, length);
    return buf;
}

bool rdpserverFlushBackend(tunnel_t *t, line_t *l)
{
    for (;;)
    {
        rdpserver_lstate_t *ls = lineGetState(l, t);
        if (ls->tunnel != t || ls->released || ! ls->btls_up)
            return false;
        sbuf_t *out = rdptlsTakeOutput(&ls->btls);
        if (out == NULL)
            return true;
        if (! sendToBackend(t, l, out))
            return false;
    }
}

/* One retained record = one SSL_write = one TLS record. Retry keeps the same
 * pointer/length after draining output. */
static bool writeRecord(tunnel_t *t, line_t *l, bool backend_leg, const uint8_t *data, size_t length)
{
    {
        rdpserver_lstate_t *chk = lineGetState(l, t);
        if (chk->tunnel != t || chk->released || ! rdpserverBudgetCheck(t, l, length + 64))
            return false; /* reserve before the write BIO retains the record */
    }
    for (int attempt = 0; attempt < 2; ++attempt)
    {
        rdpserver_lstate_t *ls = lineGetState(l, t);
        if (ls->tunnel != t || ls->released)
            return false;
        rdp_tls_t      *tls = backend_leg ? &ls->btls : &ls->tls;
        const rdp_tls_write_t r = rdptlsWriteRecord(tls, data, length);
        if (r == kRdpTlsWriteFailed)
            return false;
        if (! (backend_leg ? rdpserverFlushBackend(t, l) : rdpserverFlushFront(t, l)))
            return false;
        if (r == kRdpTlsWriteOk)
            return true;
    }
    return false;
}

/* ---- negotiation ------------------------------------------------------------ */

void rdpserverFallbackOnConnectionRequest(tunnel_t *t, line_t *l, sbuf_t *rest)
{
    rdpserver_tstate_t *ts = tunnelGetState(t);
    rdpserver_lstate_t *ls = lineGetState(l, t);

    ls->cr = rdpPreludeReaderTake(&ls->reader, &ls->cr_length);
    if (rest != NULL)
    {
        const size_t n = sbufGetLength(rest);
        if (n > ts->limits.max_opening_bytes)
        {
            lineReuseBuffer(l, rest);
            rdpserverCloseFatal(t, l);
            return;
        }
        ls->held_front        = memoryAllocate(n);
        ls->held_front_length = n;
        memoryCopy(ls->held_front, sbufGetRawPtr(rest), n);
        lineReuseBuffer(l, rest);
    }
    if (! backendLive(t, ls->backend))
    {
        rdpserverCloseFatal(t, l);
        return;
    }
    rdpPreludeReaderInit(&ls->breader, ts->limits.max_opening_bytes);
    ls->phase = kRdpServerBackendNegotiation;
    /* Backend connect + negotiation share the 5 second deadline. */
    rdpserverCancelStage(t, l, kRdpTimerOpening);
    if (! rdpserverArmStage(t, l, kRdpTimerConnect, ts->limits.backend_connect_deadline_ms))
    {
        rdpserverCloseFatal(t, l);
        return;
    }
    /* Forward only the exact original Connection Request. */
    lineRef(l);
    sbuf_t *buf = copyBuffer(l, ls->cr, ls->cr_length);
    discard sendToBackend(t, l, buf);
    lineUnref(l);
}

/* Unrecognized pre-TLS input (no valid TPKT header, e.g. a TLS ClientHello without X.224)
 * is delegated to Windows with the WHOLE input preserved, before any local response or TLS leg.
 * No private classification ever happens on this route (there is no local TLS), so it is neither a
 * private-auth nor a backend-identity shortcut. Consumes buf. false: not delegated (caller closes). */
bool rdpserverFallbackDelegateMalformed(tunnel_t *t, line_t *l, sbuf_t *buf, size_t consumed)
{
    rdpserver_tstate_t *ts = tunnelGetState(t);
    rdpserver_lstate_t *ls = lineGetState(l, t);
    if (! ts->has_fallback || ls->phase != kRdpServerOpening || ! backendLive(t, ls->backend) ||
        ls->reader.unit != NULL || ls->reader.have != kRdpTpktHeaderSize || consumed > sbufGetLength(buf))
        return false;

    const size_t tail  = sbufGetLength(buf) - consumed;
    const size_t total = kRdpTpktHeaderSize + tail;
    if (total > ts->limits.max_opening_bytes)
        return false;
    buffer_pool_t *pool = lineGetBufferPool(l);
    sbuf_t        *out  = bufferpoolGetBestFit(pool, total, bufferpoolGetLargeBufferPadding(pool));
    sbufSetLength(out, total);
    memoryCopy(sbufGetMutablePtr(out), ls->reader.header, kRdpTpktHeaderSize);
    if (tail > 0)
        memoryCopy(sbufGetMutablePtr(out) + kRdpTpktHeaderSize, sbufGetRawPtr(buf) + consumed, tail);
    lineReuseBuffer(l, buf);

    /* Publish the route first; setup deadlines end. */
    ls->phase = kRdpServerRawPass;
    rdpserverCancelSetup(t, l);
    lineRef(l);
    discard sendToBackend(t, l, out);
    if (rdpserverStillMine(t, l))
        rdpserverApplyHolds(t, l);
    lineUnref(l);
    return true;
}

bool rdpserverFallbackFrontendIngest(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    rdpserver_tstate_t *ts = tunnelGetState(t);
    rdpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kRdpServerBackendNegotiation)
    {
        const size_t n = sbufGetLength(buf);
        if (ls->held_front_length + n > ts->limits.max_opening_bytes)
        {
            lineReuseBuffer(l, buf);
            rdpserverCloseFatal(t, l);
            return true;
        }
        uint8_t *grown = memoryAllocate(ls->held_front_length + n);
        if (ls->held_front_length > 0)
            memoryCopy(grown, ls->held_front, ls->held_front_length);
        memoryCopy(grown + ls->held_front_length, sbufGetRawPtr(buf), n);
        memoryFree(ls->held_front);
        ls->held_front = grown;
        ls->held_front_length += n;
        lineReuseBuffer(l, buf);
        return true;
    }
    /* Raw pass: pure byte relay toward Windows. */
    discard sendToBackend(t, l, buf);
    return true;
}

static void handleBackendConfirm(tunnel_t *t, line_t *front, sbuf_t *buf)
{
    rdpserverCancelStage(t, front, kRdpTimerConnect);
    rdpserver_tstate_t *ts = tunnelGetState(t);
    rdpserver_lstate_t *ls = lineGetState(front, t);

    size_t               consumed = 0;
    rdp_prelude_status_t st = rdpPreludeReaderFeed(&ls->breader, sbufGetRawPtr(buf), sbufGetLength(buf), &consumed);
    if (st == kRdpPreludeError)
    {
        lineReuseBuffer(front, buf);
        LOGW("RdpServer: invalid negotiation response from the backend");
        rdpserverCloseFatal(t, front);
        return;
    }
    if (st == kRdpPreludeNeedMore)
    {
        lineReuseBuffer(front, buf);
        return;
    }
    size_t   unit_length = 0;
    uint8_t *unit        = rdpPreludeReaderTake(&ls->breader, &unit_length);
    const size_t extra   = sbufGetLength(buf) - consumed;
    if (extra > 0)
    {
        ls->held_back        = memoryAllocate(extra);
        ls->held_back_length = extra;
        memoryCopy(ls->held_back, sbufGetRawPtr(buf) + consumed, extra);
    }
    lineReuseBuffer(front, buf);

    rdp_connection_confirm_t cc;
    if (! rdpParseConnectionConfirm(unit, unit_length, &cc))
    {
        memoryFree(unit);
        LOGW("RdpServer: malformed Connection Confirm from the backend");
        rdpserverCloseFatal(t, front);
        return;
    }
    const bool intercepted = ! cc.is_failure && cc.has_neg_block && rdpProtocolIsIntercepted(cc.selected_protocol);

    lineRef(front);
    if (! intercepted)
    {
        /* Raw pass: decided before any local TLS starts. Publish the route first. */
        ls->phase = kRdpServerRawPass;
        rdpserverCancelSetup(t, front);
        memoryFree(ls->cr);
        ls->cr        = NULL;
        ls->cr_length = 0;
        uint8_t *held_front        = ls->held_front;
        size_t   held_front_length = ls->held_front_length;
        uint8_t *held_back         = ls->held_back;
        size_t   held_back_length  = ls->held_back_length;
        ls->held_front = ls->held_back = NULL;
        ls->held_front_length = ls->held_back_length = 0;

        bool alive = rdpserverSendRawFront(t, front, unit, unit_length);
        if (alive && held_back_length > 0)
            alive = rdpserverSendRawFront(t, front, held_back, held_back_length);
        if (alive && held_front_length > 0)
            discard sendToBackend(t, front, copyBuffer(front, held_front, held_front_length));
        memoryFree(unit);
        memoryFree(held_front);
        memoryFree(held_back);
        if (alive && rdpserverStillMine(t, front))
            rdpserverApplyHolds(t, front); /* latched Pause from either side takes effect now */
        lineUnref(front);
        return;
    }

    /* Intercepted NLA mode: two independent TLS legs. State exists before the CC
     * leaves, because the peer may answer synchronously. */
    ls->cc        = unit;
    ls->cc_length = unit_length;
    const wid_t wid = lineGetWID(front);
    if (! rdptlsInit(&ls->tls, ts->ssl_contexts[wid], lineGetBufferPool(front), true) ||
        ! rdptlsInit(&ls->btls, ts->client_contexts[wid], lineGetBufferPool(front), false))
    {
        rdpserverCloseFatal(t, front);
        lineUnref(front);
        return;
    }
    ls->btls_up = true;
    ls->phase   = kRdpServerTlsHandshake;
    if (! rdpserverArmStage(t, front, kRdpTimerFrontHs, ts->limits.tls_handshake_deadline_ms) ||
        ! rdpserverArmStage(t, front, kRdpTimerBackHs, ts->limits.tls_handshake_deadline_ms))
    {
        rdpserverCloseFatal(t, front);
        lineUnref(front);
        return;
    }
    uint8_t *held_front        = ls->held_front;
    size_t   held_front_length = ls->held_front_length;
    uint8_t *held_back         = ls->held_back;
    size_t   held_back_length  = ls->held_back_length;
    ls->held_front = ls->held_back = NULL;
    ls->held_front_length = ls->held_back_length = 0;

    if (rdpserverSendRawFront(t, front, ls->cc, ls->cc_length))
    {
        if (held_front_length > 0)
            rdpserverFeedFrontBytes(t, front, held_front, held_front_length);
        if (rdpserverStillMine(t, front))
        {
            ls = lineGetState(front, t);
            if (held_back_length > 0 &&
                ! rdptlsFeed(&ls->btls, copyBuffer(front, held_back, held_back_length)))
                rdpserverCloseFatal(t, front);
        }
        if (rdpserverStillMine(t, front))
            rdpserverBackendPump(t, front);
    }
    memoryFree(held_front);
    memoryFree(held_back);
    lineUnref(front);
}

void rdpserverBackendPayload(tunnel_t *t, line_t *backend, sbuf_t *buf)
{
    rdpserver_lstate_t *bls = lineGetState(backend, t);
    if (bls->tunnel != t || ! bls->is_backend || bls->front == NULL)
    {
        lineReuseBuffer(backend, buf); /* retired backend: settle the buffer only */
        return;
    }
    line_t *front = bls->front;
    lineRef(front);
    rdpserver_lstate_t *ls = lineGetState(front, t);
    if (ls->phase != kRdpServerRawPass && ! rdpserverBudgetCheck(t, front, sbufGetLength(buf)))
    {
        LOGW("RdpServer: retained-storage budget exceeded on the backend leg; closing");
        lineReuseBuffer(backend, buf);
        rdpserverCloseFatal(t, front);
        lineUnref(front);
        return;
    }
    switch (ls->phase)
    {
    case kRdpServerBackendNegotiation:
        handleBackendConfirm(t, front, buf);
        break;
    case kRdpServerRawPass:
        discard lineCallWithRefWithBuf(front, tunnelPrevDownStreamPayload, t, buf);
        break;
    case kRdpServerTlsHandshake:
    case kRdpServerClassifying:
    case kRdpServerBridge:
        if (! ls->btls_up || ! rdptlsFeed(&ls->btls, buf))
        {
            LOGW("RdpServer: backend TLS input refused");
            rdpserverCloseFatal(t, front);
            break;
        }
        rdpserverBackendPump(t, front);
        break;
    default:
        lineReuseBuffer(backend, buf);
        break;
    }
    lineUnref(front);
}

/* ---- backend TLS leg -------------------------------------------------------- */

void rdpserverBackendPump(tunnel_t *t, line_t *l)
{
    lineRef(l);
    rdpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->bpumping)
    {
        ls->bdirty = true;
        lineUnref(l);
        return;
    }
    ls->bpumping = true;
    for (;;)
    {
        ls = lineGetState(l, t);
        if (ls->tunnel != t || ls->released || ! ls->btls_up)
            break;

        if (! ls->backend_verified)
        {
            const rdp_tls_handshake_t hs = rdptlsHandshake(&ls->btls);
            if (! rdpserverFlushBackend(t, l))
                break;
            ls = lineGetState(l, t);
            if (hs == kRdpTlsHandshakeFailed)
            {
                LOGW("RdpServer: backend TLS handshake failed: %s", rdptlsErrorText());
                ls->bpumping = false;
                rdpserverCloseFatal(t, l);
                break;
            }
            if (hs == kRdpTlsHandshakeWantMore)
            {
                if (ls->bdirty)
                {
                    ls->bdirty = false;
                    continue;
                }
                break;
            }
            /* The handshake proved possession of the presented key; the leaf must
             * equal the frontend leaf byte for byte before anything is forwarded. */
            if (! rdpserverLeafMatches(tunnelGetState(t), &ls->btls))
            {
                LOGW("RdpServer: backend certificate does not equal the frontend leaf; closing");
                ls->bpumping = false;
                rdpserverCloseFatal(t, l);
                break;
            }
            ls->backend_verified = true;
            rdpserverCancelStage(t, l, kRdpTimerBackHs);
            if (ls->front_ready &&
                ! rdpserverArmStage(t, l, kRdpTimerClassify,
                                    ((rdpserver_tstate_t *) tunnelGetState(t))->limits.classification_deadline_ms))
            {
                ls->bpumping = false;
                rdpserverCloseFatal(t, l);
                break;
            }
            if (ls->front_ready)
            {
                ls->bpumping = false; /* the route decision may replay through this leg */
                const int step = rdpserverClassifyStep(t, l);
                if (step < 0 || ! rdpserverStillMine(t, l))
                    goto out;
                ls = lineGetState(l, t);
                ls->bpumping = true;
            }
            continue;
        }

        uint8_t        scratch[kRdpServerReadChunk];
        size_t         n  = 0;
        rdp_tls_read_t rr = rdptlsRead(&ls->btls, scratch, sizeof(scratch), &n);
        if (rr == kRdpTlsReadIdle)
        {
            if (! rdpserverFlushBackend(t, l))
                break;
            ls = lineGetState(l, t);
            if (ls->bdirty)
            {
                ls->bdirty = false;
                continue;
            }
            break;
        }
        if (rr != kRdpTlsReadData)
        {
            /* Backend ended: before commitment this is a backend failure; in a bridge it is terminal. */
            ls->bpumping = false;
            if (ls->phase == kRdpServerBridge)
                rdpserverGracefulFrontClose(t, l);
            else
                rdpserverCloseFatal(t, l);
            goto out;
        }
        if (ls->phase == kRdpServerBridge)
        {
            if (! writeRecord(t, l, false, scratch, n))
            {
                if (rdpserverStillMine(t, l))
                {
                    ((rdpserver_lstate_t *) lineGetState(l, t))->bpumping = false;
                    rdpserverCloseFatal(t, l);
                }
                goto out;
            }
            continue;
        }
        const rdpserver_tstate_t *ts = tunnelGetState(t);
        if (! rdpserverRecordsAdd(&ls->back_records, scratch, n, &ts->limits))
        {
            LOGW("RdpServer: early backend records exceeded their bound");
            ls->bpumping = false;
            rdpserverCloseFatal(t, l);
            goto out;
        }
        rdpserverUpdateLocalHold(t, l, false);
        if (! rdpserverStillMine(t, l))
            goto out;
    }
    if (rdpserverStillMine(t, l))
        ((rdpserver_lstate_t *) lineGetState(l, t))->bpumping = false;
out:
    lineUnref(l);
}

/* ---- route commitments -------------------------------------------------------- */

bool rdpserverRetireBackend(tunnel_t *t, line_t *l)
{
    rdpserver_lstate_t *ls = lineGetState(l, t);
    /* Private commit: pre-commit holds end; later pressure comes from the private child. */
    ls->front_local_hold = ls->back_local_hold = ls->back_paused = false;
    if (ls->front_hold_applied)
    {
        ls->front_hold_applied = false;
        lineRef(l);
        tunnelPrevDownStreamResume(t, l);
        const bool alive = rdpserverStillMine(t, l);
        lineUnref(l);
        if (! alive)
            return false;
        ls = lineGetState(l, t);
    }
    line_t *backend = rdpserverDetachBackend(t, ls);
    rdpserverFallbackDestroyState(ls);
    ls->backend_verified = false;
    if (backend != NULL)
    {
        /* Intentional retirement: the line is destroyed, but its memory stays valid (state zeroed, so
         * every late callback is inert) until the frontend session is gone. */
        lineRef(backend);
        ls->retired_backend = backend;
        rdpserverFinishDetachedBackend(t, backend, true);
    }
    return rdpserverStillMine(t, l);
}

void rdpserverCommitBridge(tunnel_t *t, line_t *l)
{
    rdpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->tunnel != t || ls->phase != kRdpServerClassifying || ! ls->backend_verified || ! ls->btls_up)
        return;
    ls->phase = kRdpServerBridge; /* ordinary route is permanent */
    rdpserverCancelSetup(t, l);
    memoryFree(ls->classify);
    ls->classify        = NULL;
    ls->classify_length = 0;

    lineRef(l);
    const bool was_f = ls->pumping, was_b = ls->bpumping;
    ls->pumping = ls->bpumping = true;
    bool ok = true;

    /* Replay every retained frontend record once, in order, one TLS record each. */
    for (size_t i = 0; ok && i < ls->front_records.count; ++i)
    {
        ls = lineGetState(l, t);
        if (ls->tunnel != t)
        {
            ok = false;
            break;
        }
        ok = writeRecord(t, l, true, ls->front_records.items[i].data, ls->front_records.items[i].length);
    }
    /* Then flush early backend records to the frontend in their original order. */
    for (size_t i = 0; ok && rdpserverStillMine(t, l) && i < ((rdpserver_lstate_t *) lineGetState(l, t))->back_records.count; ++i)
    {
        ls = lineGetState(l, t);
        ok = writeRecord(t, l, false, ls->back_records.items[i].data, ls->back_records.items[i].length);
    }
    if (rdpserverStillMine(t, l))
    {
        ls = lineGetState(l, t);
        rdpserverRecordsFree(&ls->front_records);
        rdpserverRecordsFree(&ls->back_records);
        ls->front_local_hold = ls->back_local_hold = false;
        if (ok)
            rdpserverApplyHolds(t, l);
        if (! rdpserverStillMine(t, l))
        {
            lineUnref(l);
            return;
        }
        ls = lineGetState(l, t);
        if (! ok)
        {
            LOGW("RdpServer: failed to replay the retained records into the bridge");
            ls->pumping = ls->bpumping = false;
            rdpserverCloseFatal(t, l);
        }
        else
        {
            ls->pumping  = was_f;
            ls->bpumping = was_b;
            if (! was_b)
                rdpserverBackendPump(t, l);
            if (! was_f && rdpserverStillMine(t, l))
                rdpserverPump(t, l);
        }
    }
    lineUnref(l);
}

void rdpserverBridgeFrontData(tunnel_t *t, line_t *l, const uint8_t *data, size_t length)
{
    if (! writeRecord(t, l, true, data, length) && rdpserverStillMine(t, l))
        rdpserverCloseFatal(t, l);
}

/* ---- events from / toward the backend ----------------------------------------- */

void rdpserverBackendFinish(tunnel_t *t, line_t *backend)
{
    rdpserver_lstate_t *bls = lineGetState(backend, t);
    if (bls->tunnel != t || ! bls->is_backend || bls->front == NULL)
        return; /* intentionally retired: never an error for the frontend */
    line_t *front = bls->front;
    lineRef(front);
    rdpserver_lstate_t *fls  = lineGetState(front, t);
    line_t             *dead = rdpserverDetachBackend(t, fls);
    rdpserverFinishDetachedBackend(t, dead, false);
    if (rdpserverStillMine(t, front))
    {
        fls = lineGetState(front, t);
        switch (fls->phase)
        {
        case kRdpServerBridge:
            rdpserverGracefulFrontClose(t, front);
            break;
        case kRdpServerRawPass:
            rdpserverLinestateDestroy(fls);
            if (lineIsAlive(front))
                tunnelPrevDownStreamFinish(t, front);
            break;
        default:
            LOGW("RdpServer: backend unavailable or ended before commitment; closing");
            rdpserverCloseFatal(t, front);
            break;
        }
    }
    lineUnref(front);
}

/* Combines local queue pressure and downstream-received pressure per source direction
 * Frontend-read direction is held by local pre-commit pressure OR a
 * Pause from the backend chain; backend-read direction by local pressure OR a Pause from
 * the frontend's previous node. A Resume clears only its own inherited component. */
void rdpserverApplyHolds(tunnel_t *t, line_t *l)
{
    if (! rdpserverStillMine(t, l))
        return;
    rdpserver_tstate_t *ts = tunnelGetState(t);
    rdpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->backend == NULL || ls->phase == kRdpServerPrivate)
        return;
    const bool want_front = ls->front_local_hold || ls->back_paused;
    const bool want_back  = ls->back_local_hold || ls->prev_paused;
    lineRef(l);
    if (want_front != ls->front_hold_applied)
    {
        ls->front_hold_applied = want_front;
        if (want_front)
            tunnelPrevDownStreamPause(t, l);
        else
            tunnelPrevDownStreamResume(t, l);
    }
    if (rdpserverStillMine(t, l))
    {
        ls = lineGetState(l, t);
        if (want_back != ls->back_hold_applied && backendLive(t, ls->backend))
        {
            ls->back_hold_applied = want_back;
            if (want_back)
                tunnelUpStreamPause(ts->fallback_entry, ls->backend);
            else
                tunnelUpStreamResume(ts->fallback_entry, ls->backend);
        }
    }
    lineUnref(l);
}

/* 75% high / commit-time release: pre-commit retention only ever grows until the route
 * is committed, so the hold is raised at 75% of entries or bytes and released on commit. */
void rdpserverUpdateLocalHold(tunnel_t *t, line_t *l, bool frontend_side)
{
    const rdpserver_tstate_t *ts = tunnelGetState(t);
    rdpserver_lstate_t       *ls = lineGetState(l, t);
    const rdpserver_records_t *r = frontend_side ? &ls->front_records : &ls->back_records;
    const bool high = r->count * 4 >= (size_t) ts->limits.precommit_entries * 3 ||
                      r->bytes * 4 >= (size_t) ts->limits.precommit_bytes * 3;
    bool *flag = frontend_side ? &ls->front_local_hold : &ls->back_local_hold;
    if (high != *flag)
    {
        *flag = high;
        rdpserverApplyHolds(t, l);
    }
}

void rdpserverBackendPause(tunnel_t *t, line_t *backend, bool paused)
{
    rdpserver_lstate_t *bls = lineGetState(backend, t);
    if (bls->tunnel != t || ! bls->is_backend || bls->front == NULL)
        return;
    line_t *front = bls->front;
    if (! rdpserverStillMine(t, front))
        return;
    rdpserver_lstate_t *fls = lineGetState(front, t);
    fls->back_paused        = paused; /* latched in every pre-commit phase too */
    rdpserverApplyHolds(t, front);
}

void rdpserverFallbackFrontPause(tunnel_t *t, line_t *l, bool paused)
{
    rdpserver_lstate_t *ls = lineGetState(l, t);
    ls->prev_paused        = paused;
    rdpserverApplyHolds(t, l);
}
