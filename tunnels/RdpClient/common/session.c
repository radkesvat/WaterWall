#include "structure.h"

#include "loggers/network_logger.h"

#include <openssl/x509.h>

#define LS(t, l) ((rdpclient_lstate_t *) lineGetState((l), (t)))

bool rdpclientStillMine(tunnel_t *t, line_t *l)
{
    if (! lineIsAlive(l))
        return false;
    const rdpclient_lstate_t *ls = lineGetState(l, t);
    return ls->tunnel == t && ! ls->released;
}

static void stageDeadlineCallback(wtimer_t *timer)
{
    rdpclient_lstate_t *ls = weventGetUserdata(timer);
    ls->stage_timer        = NULL;
    LOGW("RdpClient: closing connection: stage deadline expired (phase=%d)", (int) ls->phase);
    rdpclientCloseFatal(ls->tunnel, ls->line);
}

static void overallDeadlineCallback(wtimer_t *timer)
{
    rdpclient_lstate_t *ls = weventGetUserdata(timer);
    ls->overall_timer      = NULL;
    LOGW("RdpClient: closing connection: overall opening deadline expired");
    rdpclientCloseFatal(ls->tunnel, ls->line);
}

static bool armTimer(wtimer_t **slot, line_t *l, rdpclient_lstate_t *ls, wtimer_cb cb, uint32_t ms)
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

static line_t *detachCarrier(tunnel_t *t, rdpclient_lstate_t *als)
{
    line_t *carrier = als->carrier;
    if (carrier == NULL)
        return NULL;
    rdpclient_tstate_t *ts  = tunnelGetState(t);
    rdpclient_lstate_t *cls = lineGetState(carrier, t);
    rdpclient_worker_t *w   = &ts->workers[lineGetWID(carrier)];
    als->carrier            = NULL;
    if (cls->inv_prev != NULL)
        cls->inv_prev->inv_next = cls->inv_next;
    else
        w->carriers = cls->inv_next;
    if (cls->inv_next != NULL)
        cls->inv_next->inv_prev = cls->inv_prev;
    line_t *front = cls->front;
    lineZeroState(cls, sizeof(*cls));
    if (front != NULL)
        lineUnref(front);
    return carrier;
}

static void finishDetachedCarrier(tunnel_t *t, line_t *carrier, tunnel_t *entry)
{
    discard t;
    lineRef(carrier);
    if (entry != NULL)
        tunnelUpStreamFin(entry, carrier);
    if (lineIsAlive(carrier))
        lineDestroy(carrier);
    lineUnref(carrier);
}

void rdpclientLinestateDestroy(rdpclient_lstate_t *ls)
{
    if (ls->tunnel == NULL)
        return;
    tunnel_t *t  = ls->tunnel;
    ls->released = true;
    wtimerDeleteAndClear(&ls->stage_timer);
    wtimerDeleteAndClear(&ls->overall_timer);
    rdpPreludeReaderDestroy(&ls->reader);
    memoryFree(ls->cc);
    memoryFree(ls->accept);
    rdptlsDestroy(&ls->tls);
    sbuf_t *b;
    while ((b = bufferqueuePopFront(&ls->pending)) != NULL)
        lineReuseBuffer(ls->line, b);
    bufferqueueDestroy(&ls->pending);
    wCryptoZero(ls->exporter, sizeof(ls->exporter));
    line_t *carrier = detachCarrier(t, ls);
    lineZeroState(ls, sizeof(*ls));
    if (carrier != NULL)
        finishDetachedCarrier(t, carrier, t->next);
}

/* Aggregate per-session retained charge: 4 MiB before ServerAccept, 32 MiB after.
 * Counts the held application queue, the ServerAccept buffer, partial prelude, saved CC and the
 * TLS BIO residue/queued output. Reserved BEFORE the storage or BIO grows. false: close. */
bool rdpclientBudgetCheck(tunnel_t *t, line_t *l, size_t extra)
{
    const rdpclient_tstate_t *ts = tunnelGetState(t);
    const rdpclient_lstate_t *ls = LS(t, l);
    size_t                    n  = bufferbudgetGetUsage(&ls->pending_budget).charge + ls->cc_length + extra +
               rdptlsRetained(&ls->tls);
    if (ls->accept != NULL)
        n += kRdpClientAcceptCap;
    if (ls->reader.unit != NULL)
        n += ls->reader.unit_length;
    const size_t cap = ls->phase == kRdpClientEstablished ? ts->limits.session_established_charge
                                                          : ts->limits.session_preauth_charge;
    return n <= cap;
}

void rdpclientCloseFatal(tunnel_t *t, line_t *l)
{
    assert(lineIsAlive(l));
    rdpclient_lstate_t *ls = LS(t, l);
    if (ls->tunnel != t || ls->is_carrier)
        return;
    lineRef(l);
    rdpclientLinestateDestroy(ls);
    if (lineIsAlive(l))
        tunnelPrevDownStreamFinish(t, l);
    lineUnref(l);
}

/* Carrier Finish from next: the carrier is dead before the application line is
 * finished, and nothing is reflected back to next. */
void rdpclientCarrierFinish(tunnel_t *t, line_t *carrier)
{
    rdpclient_lstate_t *cls = LS(t, carrier);
    if (cls->tunnel != t || ! cls->is_carrier || cls->front == NULL)
        return;
    line_t *front = cls->front;
    lineRef(front);
    line_t *dead = detachCarrier(t, LS(t, front));
    finishDetachedCarrier(t, dead, NULL);
    if (rdpclientStillMine(t, front))
    {
        rdpclientLinestateDestroy(LS(t, front));
        tunnelPrevDownStreamFinish(t, front);
    }
    lineUnref(front);
}

void rdpclientCarrierEst(tunnel_t *t, line_t *carrier)
{
    rdpclient_lstate_t *cls = LS(t, carrier);
    if (cls->tunnel != t || ! cls->is_carrier || cls->front == NULL)
        return;
    line_t *front = cls->front;
    if (rdpclientStillMine(t, front))
        tunnelPrevDownStreamEst(t, front); /* transport readiness only, not private readiness */
}

void rdpclientCarrierPause(tunnel_t *t, line_t *carrier, bool paused)
{
    rdpclient_lstate_t *cls = LS(t, carrier);
    if (cls->tunnel != t || ! cls->is_carrier || cls->front == NULL)
        return;
    line_t *front = cls->front;
    if (! rdpclientStillMine(t, front))
        return;
    rdpclient_lstate_t *als = LS(t, front);
    als->next_paused        = paused;
    if (paused)
        tunnelPrevDownStreamPause(t, front);
    else if (! als->prev_paused_by_us)
        tunnelPrevDownStreamResume(t, front);
}

void rdpclientAppPause(tunnel_t *t, line_t *l, bool paused)
{
    rdpclient_lstate_t *als = LS(t, l);
    if (als->tunnel != t || als->is_carrier || als->carrier == NULL)
        return;
    if (paused)
        tunnelNextUpStreamPause(t, als->carrier);
    else
        tunnelNextUpStreamResume(t, als->carrier);
}

void rdpclientWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    ((rdpclient_tstate_t *) tunnelGetState(t))->workers[wid].quiescing = true;
}

void rdpclientWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    rdpclientWorkerQuiesce(t, wid, context);
    rdpclient_tstate_t *ts = tunnelGetState(t);
    while (ts->workers[wid].carriers != NULL)
    {
        rdpclient_lstate_t *cls   = ts->workers[wid].carriers;
        line_t             *front = cls->front;
        line_t             *dead  = detachCarrier(t, LS(t, front));
        /* The borrowed application line's owner closes it. */
        finishDetachedCarrier(t, dead, t->next);
    }
}

/* Drains queued TLS ciphertext toward next. false: the state is gone. */
static bool flushOutput(tunnel_t *t, line_t *l)
{
    for (;;)
    {
        rdpclient_lstate_t *ls = LS(t, l);
        if (ls->tunnel != t || ls->released)
            return false;
        sbuf_t *out = rdptlsTakeOutput(&ls->tls);
        if (out == NULL)
            return true;
        line_t *carrier = ls->carrier;
        if (carrier == NULL)
        {
            lineReuseBuffer(l, out);
            return false;
        }
        if (! lineCallWithRefWithBuf(carrier, tunnelNextUpStreamPayload, t, out))
            return false;
    }
}

/* Frames one application buffer into DATA frames. buf stays owned by the caller. */
static bool sendApp(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    rdpclient_lstate_t *ls   = LS(t, l);
    const uint8_t      *src  = sbufGetRawPtr(buf);
    size_t              left = sbufGetLength(buf);
    uint8_t             frame[kRdpFrameHeaderSize + kRdpMaxFrameBody];
    const size_t        chunk_max = ls->frame_limit < kRdpMaxFrameBody ? ls->frame_limit : kRdpMaxFrameBody;
    while (left > 0)
    {
        const size_t chunk = left < chunk_max ? left : chunk_max;
        rdpFrameWriteHeader(frame, kRdpFrameData, (uint32_t) chunk);
        memoryCopy(frame + kRdpFrameHeaderSize, src, chunk);
        if (! rdptlsWrite(&ls->tls, frame, kRdpFrameHeaderSize + chunk))
            return false;
        {
            const rdpclient_tstate_t *ts = tunnelGetState(t);
            uint8_t pad[kRdpFrameHeaderSize + kRdpMaxPadBody];
            const size_t pad_len = rdpShapingMakePad(&ts->shaping, ls->frame_limit, &ls->pad_added, ls->next_paused, pad);
            if (pad_len > 0 && ! rdptlsWrite(&ls->tls, pad, pad_len))
                return false;
        }
        src += chunk;
        left -= chunk;
        lineRef(l);
        const bool alive = flushOutput(t, l);
        lineUnref(l);
        if (! alive)
            return false;
        ls = LS(t, l);
    }
    return true;
}

static bool feedFrames(tunnel_t *t, line_t *l, const uint8_t *data, size_t length)
{
    while (length > 0)
    {
        rdpclient_lstate_t *ls = LS(t, l);
        size_t              consumed = 0, body_length = 0;
        const uint8_t      *body = NULL;
        rdp_frame_status_t  st   = rdpFrameParserNext(&ls->frames, data, length, &consumed, &body, &body_length);
        if (st == kRdpFrameError)
        {
            LOGW("RdpClient: private frame violation");
            rdpclientCloseFatal(t, l);
            return false;
        }
        if (st == kRdpFrameBody)
        {
            buffer_pool_t *pool = lineGetBufferPool(l);
            sbuf_t        *buf  = bufferpoolGetBestFit(pool, body_length, bufferpoolGetLargeBufferPadding(pool));
            sbufSetLength(buf, body_length);
            memoryCopy(sbufGetMutablePtr(buf), body, body_length);
            if (! lineCallWithRefWithBuf(l, tunnelPrevDownStreamPayload, t, buf) || ! rdpclientStillMine(t, l))
                return false;
        }
        data += consumed;
        length -= consumed;
        if (st == kRdpFrameNeedMore)
            break;
    }
    return true;
}

static bool pinMatches(rdpclient_tstate_t *ts, rdpclient_lstate_t *ls)
{
    const STACK_OF(CRYPTO_BUFFER) *chain = SSL_get0_peer_certificates(ls->tls.ssl);
    if (chain == NULL || sk_CRYPTO_BUFFER_num(chain) == 0)
        return false;
    const CRYPTO_BUFFER *leaf = sk_CRYPTO_BUFFER_value(chain, 0);
    rdp_digest_t         digest;
    if (! rdpSha256(&digest, CRYPTO_BUFFER_data(leaf), CRYPTO_BUFFER_len(leaf)))
        return false;
    return wCryptoEqual(digest.bytes, ts->pin, kRdpDigestSize);
}

/* Handshake just completed: verify, bind, send ClientAuth. */
static bool sendClientAuth(tunnel_t *t, line_t *l)
{
    rdpclient_tstate_t *ts = tunnelGetState(t);
    rdpclient_lstate_t *ls = LS(t, l);

    if (ts->pin_mode && ! pinMatches(ts, ls))
    {
        LOGW("RdpClient: server certificate does not match the configured pin");
        return false;
    }
    if (rdptlsBinding(&ls->tls, ls->exporter) != kRdpTlsBindingOk ||
        ! rdpPreludeHash(&ls->prelude_hash, ls->cr, kRdpConnectionConfirmSize, ls->cc, ls->cc_length))
    {
        LOGW("RdpClient: TLS channel binding unavailable (version/EMS/resumption policy)");
        return false;
    }
    rdp_client_auth_params_t params = {.key_id = ts->key_id, .max_frame_body = ts->limits.max_frame_body};
    getRandomBytes(params.nonce, sizeof(params.nonce));
    uint8_t  padding[kRdpMaxHandshakePadding];
    uint32_t pad_limit = ts->limits.max_handshake_padding;
    if (pad_limit > kRdpMaxHandshakePadding)
        pad_limit = kRdpMaxHandshakePadding;
    uint32_t r = 0;
    getRandomBytes(&r, sizeof(r));
    params.padding_length = (uint16_t) (r % (pad_limit + 1U));
    getRandomBytes(padding, params.padding_length);
    params.padding = padding;
    ls->offered_frame_body = params.max_frame_body;

    uint8_t envelope[kRdpEnvelopeMax];
    size_t  n = rdpClientAuthBuild(envelope, sizeof(envelope), &params, ts->psk, ls->exporter, &ls->prelude_hash);
    if (n == 0 || ! rdpSha256(&ls->sent_hash, envelope, n) || ! rdptlsWrite(&ls->tls, envelope, n))
        return false;
    wCryptoZero(envelope, sizeof(envelope));
    ls->accept = memoryAllocate(kRdpClientAcceptCap);
    ls->phase  = kRdpClientWaitAccept;
    return armTimer(&ls->stage_timer, l, ls, stageDeadlineCallback, ts->limits.classification_deadline_ms);
}

/* ServerAccept verified: drain held application bytes. false: stop. */
static bool becomeEstablished(tunnel_t *t, line_t *l, uint32_t selected)
{
    rdpclient_lstate_t *ls = LS(t, l);
    ls->phase              = kRdpClientEstablished;
    ls->frame_limit        = selected;
    rdpFrameParserInit(&ls->frames, selected);
    wtimerDeleteAndClear(&ls->stage_timer);
    wtimerDeleteAndClear(&ls->overall_timer);
    memoryFree(ls->accept);
    ls->accept        = NULL;
    ls->accept_length = 0;

    for (;;)
    {
        ls = LS(t, l);
        sbuf_t *b = bufferqueuePopFront(&ls->pending);
        if (b == NULL)
            break;
        if (ls->pending_entries > 0)
            --ls->pending_entries;
        const bool ok = sendApp(t, l, b);
        if (lineIsAlive(l))
            lineReuseBuffer(l, b);
        if (! rdpclientStillMine(t, l))
            return false;
        if (! ok)
        {
            rdpclientCloseFatal(t, l);
            return false;
        }
    }
    ls = LS(t, l);
    if (ls->prev_paused_by_us)
    {
        ls->prev_paused_by_us = false;
        if (! ls->next_paused)
            tunnelPrevDownStreamResume(t, l);
    }
    return rdpclientStillMine(t, l);
}

static void pump(tunnel_t *t, line_t *l)
{
    lineRef(l);
    rdpclient_lstate_t *ls = LS(t, l);
    if (ls->pumping)
    {
        ls->dirty = true;
        lineUnref(l);
        return;
    }
    ls->pumping = true;

    for (;;)
    {
        ls = LS(t, l);
        if (ls->tunnel != t || ls->released)
            break;

        if (ls->phase == kRdpClientTlsHandshake)
        {
            const rdp_tls_handshake_t hs = rdptlsHandshake(&ls->tls);
            if (! flushOutput(t, l))
                break;
            ls = LS(t, l);
            if (hs == kRdpTlsHandshakeFailed)
            {
                LOGW("RdpClient: TLS handshake failed: %s", rdptlsErrorText());
                ls->pumping = false;
                rdpclientCloseFatal(t, l);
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
            if (! sendClientAuth(t, l) || ! flushOutput(t, l))
            {
                if (rdpclientStillMine(t, l))
                {
                    LS(t, l)->pumping = false;
                    rdpclientCloseFatal(t, l);
                }
                break;
            }
            continue;
        }

        uint8_t        scratch[kRdpClientReadChunk];
        size_t         n  = 0;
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
            ls->pumping = false;
            rdpclientCloseFatal(t, l);
            break;
        }

        if (ls->phase == kRdpClientEstablished)
        {
            if (! feedFrames(t, l, scratch, n))
                break;
            continue;
        }

        /* WaitAccept */
        if (ls->accept_length + n > kRdpClientAcceptCap)
        {
            ls->pumping = false;
            rdpclientCloseFatal(t, l);
            break;
        }
        memoryCopy(ls->accept + ls->accept_length, scratch, n);
        ls->accept_length += n;

        rdp_envelope_view_t view;
        const rdp_envelope_result_t res =
            rdpEnvelopeRecognize(ls->accept, ls->accept_length, kRdpMsgServerAccept, &view);
        if (res == kRdpEnvelopeNeedMore)
            continue;

        rdpclient_tstate_t *ts       = tunnelGetState(t);
        rdp_server_accept_t accept;
        bool                ok = res == kRdpEnvelopeCompleteCandidate &&
                  rdpServerAcceptDecode(view.token, view.token_length, &accept) &&
                  rdpServerAcceptCheckAgainstOffer(&accept, ts->key_id, &ls->sent_hash, ls->offered_frame_body) &&
                  rdpServerAcceptVerify(ls->accept, view.envelope_length, &accept, ts->psk, ls->exporter,
                                        &ls->prelude_hash);
        if (! ok)
        {
            LOGW("RdpClient: ServerAccept rejected");
            ls->pumping = false;
            rdpclientCloseFatal(t, l);
            break;
        }
        const size_t tail_len  = ls->accept_length - view.envelope_length;
        uint8_t     *tail_copy = NULL;
        if (tail_len > 0)
        {
            tail_copy = memoryAllocate(tail_len);
            memoryCopy(tail_copy, ls->accept + view.envelope_length, tail_len);
        }
        if (! becomeEstablished(t, l, accept.selected_max_frame_body))
        {
            memoryFree(tail_copy);
            break;
        }
        if (tail_len > 0)
        {
            const bool alive = feedFrames(t, l, tail_copy, tail_len);
            memoryFree(tail_copy);
            if (! alive)
                break;
        }
    }
    if (rdpclientStillMine(t, l))
        LS(t, l)->pumping = false;
    lineUnref(l);
}

static void feedTls(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    rdpclient_lstate_t *ls = LS(t, l);
    if (! rdptlsFeed(&ls->tls, buf))
    {
        rdpclientCloseFatal(t, l);
        return;
    }
    pump(t, l);
}

bool rdpclientLinestateStart(tunnel_t *t, line_t *l)
{
    rdpclient_tstate_t *ts = tunnelGetState(t);
    rdpclient_lstate_t *ls = LS(t, l);
    memoryZero(ls, sizeof(*ls));
    ls->tunnel  = t;
    ls->line    = l;
    ls->phase   = kRdpClientWaitConfirm;
    ls->offered = ts->profile->offered_protocols;
    rdpPreludeReaderInit(&ls->reader, ts->limits.max_opening_bytes);
    ls->pending = bufferqueueCreate(2);
    bufferbudgetInit(&ls->pending_budget,
                     (buffer_budget_cost_t) {ts->limits.precommit_bytes, ts->limits.precommit_charge});
    bufferqueueAttachBudget(&ls->pending, &ls->pending_budget);
    if (! armTimer(&ls->overall_timer, l, ls, overallDeadlineCallback, ts->limits.overall_deadline_ms) ||
        ! armTimer(&ls->stage_timer, l, ls, stageDeadlineCallback, ts->limits.opening_deadline_ms))
    {
        rdpclientLinestateDestroy(ls);
        return false;
    }
    rdpBuildConnectionRequest(ls->cr, ls->offered);

    rdpclient_worker_t *w = &ts->workers[lineGetWID(l)];
    if (w->quiescing)
    {
        rdpclientLinestateDestroy(ls);
        return false;
    }
    /* Owned carrier, published in the inventory before Init. */
    line_t *carrier         = lineCreateForTunnel(t, lineGetWID(l));
    rdpclient_lstate_t *cls = LS(t, carrier);
    memoryZero(cls, sizeof(*cls));
    cls->tunnel     = t;
    cls->line       = carrier;
    cls->is_carrier = true;
    cls->front      = l;
    lineRef(l);
    cls->inv_next = w->carriers;
    if (cls->inv_next != NULL)
        cls->inv_next->inv_prev = cls;
    w->carriers  = cls;
    ls->carrier  = carrier;
    lineCopyContext(carrier, l);
    return true;
}

void rdpclientSendConnectionRequest(tunnel_t *t, line_t *l)
{
    rdpclient_lstate_t *ls   = LS(t, l);
    buffer_pool_t      *pool = lineGetBufferPool(l);
    sbuf_t *buf = bufferpoolGetBestFit(pool, kRdpConnectionConfirmSize, bufferpoolGetLargeBufferPadding(pool));
    sbufSetLength(buf, kRdpConnectionConfirmSize);
    memoryCopy(sbufGetMutablePtr(buf), ls->cr, kRdpConnectionConfirmSize);
    tunnelNextUpStreamPayload(t, ls->carrier, buf);
}

static void startTls(tunnel_t *t, line_t *l, sbuf_t *rest)
{
    rdpclient_tstate_t *ts = tunnelGetState(t);
    rdpclient_lstate_t *ls = LS(t, l);

    ls->cc = rdpPreludeReaderTake(&ls->reader, &ls->cc_length);
    rdp_connection_confirm_t cc;
    if (! rdpParseConnectionConfirm(ls->cc, ls->cc_length, &cc) || cc.is_failure || ! cc.has_neg_block ||
        ! rdpProtocolIsIntercepted(cc.selected_protocol) || (cc.selected_protocol & ls->offered) == 0)
    {
        if (rest != NULL)
            lineReuseBuffer(l, rest);
        LOGW("RdpClient: unacceptable Connection Confirm");
        rdpclientCloseFatal(t, l);
        return;
    }
    if (! rdptlsInit(&ls->tls, ts->ssl_contexts[lineGetWID(l)], lineGetBufferPool(l), false))
    {
        if (rest != NULL)
            lineReuseBuffer(l, rest);
        rdpclientCloseFatal(t, l);
        return;
    }
    /* SNI follows the operator's settings only (sni, else hostname, else none); certificate verification never
     * depends on it (pin mode checks the leaf digest, hostname mode checks `hostname`). */
    const char *sni = ts->sni != NULL ? ts->sni : ts->hostname;
    if (! rdpclientApplySslHello(ls->tls.ssl, ts->profile) ||
        (sni != NULL && SSL_set_tlsext_host_name(ls->tls.ssl, sni) != 1) ||
        (! ts->pin_mode && SSL_set1_host(ls->tls.ssl, ts->hostname) != 1))
    {
        if (rest != NULL)
            lineReuseBuffer(l, rest);
        rdpclientCloseFatal(t, l);
        return;
    }
    ls->phase = kRdpClientTlsHandshake;
    if (! armTimer(&ls->stage_timer, l, ls, stageDeadlineCallback, ts->limits.tls_handshake_deadline_ms))
    {
        if (rest != NULL)
            lineReuseBuffer(l, rest);
        rdpclientCloseFatal(t, l);
        return;
    }
    if (rest != NULL)
        feedTls(t, l, rest);
    else
        pump(t, l);
}

void rdpclientIngestDown(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    rdpclient_lstate_t *ls = LS(t, l);
    if (ls->tunnel != t || ls->released || ls->is_carrier)
    {
        lineReuseBuffer(l, buf);
        return;
    }
    if (! rdpclientBudgetCheck(t, l, sbufGetLength(buf)))
    {
        LOGW("RdpClient: retained-storage budget exceeded; closing");
        lineReuseBuffer(l, buf);
        rdpclientCloseFatal(t, l);
        return;
    }
    if (ls->phase != kRdpClientWaitConfirm)
    {
        feedTls(t, l, buf);
        return;
    }
    size_t               consumed = 0;
    rdp_prelude_status_t st = rdpPreludeReaderFeed(&ls->reader, sbufGetRawPtr(buf), sbufGetLength(buf), &consumed);
    if (st == kRdpPreludeError)
    {
        lineReuseBuffer(l, buf);
        LOGW("RdpClient: invalid TPKT/X.224 prelude from the server");
        rdpclientCloseFatal(t, l);
        return;
    }
    if (st == kRdpPreludeNeedMore)
    {
        lineReuseBuffer(l, buf);
        return;
    }
    lineRef(l);
    if (consumed == sbufGetLength(buf))
    {
        lineReuseBuffer(l, buf);
        startTls(t, l, NULL);
    }
    else
    {
        sbufShiftRight(buf, consumed);
        startTls(t, l, buf);
    }
    lineUnref(l);
}

void rdpclientSubmitApp(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    rdpclient_lstate_t *ls = LS(t, l);
    if (ls->tunnel != t || ls->released)
    {
        lineReuseBuffer(l, buf);
        return;
    }
    if (! rdpclientBudgetCheck(t, l, sbufGetLength(buf) + (sbufGetLength(buf) / 4096 + 1) * (kRdpFrameHeaderSize + 64)))
    {
        LOGW("RdpClient: retained-storage budget exceeded; closing");
        lineReuseBuffer(l, buf);
        rdpclientCloseFatal(t, l);
        return;
    }
    if (ls->phase == kRdpClientEstablished)
    {
        lineRef(l);
        const bool ok = sendApp(t, l, buf);
        if (lineIsAlive(l))
        {
            lineReuseBuffer(l, buf);
            if (! ok && rdpclientStillMine(t, l))
                rdpclientCloseFatal(t, l);
        }
        lineUnref(l);
        return;
    }
    rdpclient_tstate_t *ts = tunnelGetState(t);
    if (ls->pending_entries >= ts->limits.precommit_entries || ! bufferqueueTryPushBack(&ls->pending, &buf))
    {
        LOGW("RdpClient: pre-commit application queue limit exceeded");
        if (buf != NULL)
            lineReuseBuffer(l, buf);
        rdpclientCloseFatal(t, l);
        return;
    }
    ++ls->pending_entries;
    if (! ls->prev_paused_by_us && bufferqueueGetLength(&ls->pending) >= (ts->limits.precommit_bytes / 4U) * 3U)
    {
        ls->prev_paused_by_us = true;
        tunnelPrevDownStreamPause(t, l);
    }
}
