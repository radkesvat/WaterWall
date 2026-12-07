#include "structure.h"

#include "loggers/network_logger.h"

bool httpclientSplitIsEnabled(tunnel_t *t)
{
    httpclient_tstate_t *ts = tunnelGetState(t);
    return ts->h1_transport_mode == kHttpClientH1TransportSplit;
}

bool httpclientSplitGenerateId(char *out, size_t out_capacity)
{
    if (out != NULL && out_capacity > 0)
    {
        out[0] = '\0';
    }

    if (out == NULL || out_capacity < kHttpClientSplitIdCapacity)
    {
        return false;
    }

    static const char hex[] = "0123456789abcdef";
    const uint64_t    high  = fastRand64();
    const uint64_t    low   = fastRand64();

    for (size_t i = 0; i < 16U; ++i)
    {
        const unsigned int shift = (unsigned int) ((15U - i) * 4U);
        out[i]                   = hex[(high >> shift) & 0x0FU];
        out[i + 16U]             = hex[(low >> shift) & 0x0FU];
    }
    out[kHttpClientSplitIdHexChars] = '\0';

    return true;
}

static void httpclientSplitInitTransportState(tunnel_t *t, line_t *transport, line_t *main_line, line_t *upload_line,
                                              line_t *download_line, httpclient_split_role_t role, const char *id)
{
    httpclient_lstate_t *ls = lineGetState(transport, t);
    httpclientLinestateInitialize(ls, t, transport);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(transport), IP_PROTO_TCP);
    ls->runtime_proto       = kHttpClientRuntimeHttp1;
    ls->split_role          = role;
    ls->split_main_line     = main_line;
    ls->split_upload_line   = upload_line;
    ls->split_download_line = download_line;
    stringCopyN(ls->split_id, id, sizeof(ls->split_id));
    httpclientOwnedLineRegister(ls);
}

static void httpclientSplitClearPeerReference(tunnel_t *t, line_t *peer_line, line_t *dead_line)
{
    if (peer_line == NULL || peer_line == dead_line || ! lineIsAlive(peer_line))
    {
        return;
    }

    httpclient_lstate_t *peer_ls = lineGetState(peer_line, t);
    if (peer_ls->split_main_line == dead_line)
    {
        peer_ls->split_main_line = NULL;
    }
    if (peer_ls->split_upload_line == dead_line)
    {
        peer_ls->split_upload_line = NULL;
    }
    if (peer_ls->split_download_line == dead_line)
    {
        peer_ls->split_download_line = NULL;
    }
}

static void httpclientSplitDetachCreatedLine(tunnel_t *t, line_t *l, httpclient_lstate_t *ls)
{
    line_t *main_line     = ls->split_main_line;
    line_t *upload_line   = ls->split_upload_line;
    line_t *download_line = ls->split_download_line;

    httpclientSplitClearPeerReference(t, main_line, l);
    httpclientSplitClearPeerReference(t, upload_line, l);
    httpclientSplitClearPeerReference(t, download_line, l);
}

static void httpclientSplitDestroyCreatedLine(tunnel_t *t, line_t *l, bool send_finish)
{
    if (l == NULL || ! lineIsAlive(l))
    {
        return;
    }

    httpclient_lstate_t *ls = lineGetState(l, t);
    httpclientSplitDetachCreatedLine(t, l, ls);
    httpclientLinestateDestroy(ls);
    if (send_finish)
    {
        tunnelNextUpStreamFinish(t, l);
    }
    if (lineIsAlive(l))
    {
        lineDestroy(l);
    }
}

void httpclientSplitDrainCloses(httpclient_worker_state_t *ws, bool graceful)
{
    while (! list_empty(&ws->split_closes))
    {
        httpclient_lstate_t *ls = list_first_entry(&ws->split_closes, httpclient_lstate_t, split_close_node);
        list_del_init(&ls->split_close_node);
        tunnel_t *t = ls->tunnel;
        line_t   *l = ls->line;

        lineRef(l);
        if (graceful && ls->split_send_final_chunk)
            discard httpclientTransportSendHttp1FinalChunk(t, l);
        httpclientSplitDestroyCreatedLine(t, l, true);
        lineUnref(l);
    }
}

static void splitCloseTimer(wtimer_t *timer)
{
    tunnel_t                  *t   = weventGetUserdata(timer);
    httpclient_tstate_t       *ts  = tunnelGetState(t);
    const wid_t                wid = getLoopWorkerWID(weventGetLoop(timer));
    httpclient_worker_state_t *ws  = &ts->workers[wid];
    assert(ws->split_close_timer == timer);
    httpclientSplitDrainCloses(ws, true);
    ws->split_close_timer = NULL;
}

static void splitQueueClose(tunnel_t *t, line_t *l, bool send_final_chunk)
{
    httpclient_lstate_t *ls = lineGetState(l, t);
    assert(! ls->split_retiring);
    ls->split_retiring         = true;
    ls->prev_finished          = true;
    ls->split_main_line        = NULL;
    ls->split_upload_line      = NULL;
    ls->split_download_line    = NULL;
    ls->split_send_final_chunk = send_final_chunk && ls->split_upload_started;

    httpclient_tstate_t       *ts  = tunnelGetState(t);
    const wid_t                wid = lineGetWID(l);
    httpclient_worker_state_t *ws  = &ts->workers[wid];
    list_add_tail(&ls->split_close_node, &ws->split_closes);
    if (ws->split_close_timer == NULL && ! atomicLoadRelaxed(&ts->stopping))
    {
        /* Timer refusal means normal dispatch closed. Worker stop drains the same
         * inventory after the active callback returns. Never close inline here. */
        ws->split_close_timer = wtimerAddDeadline(getWorkerLoop(wid), splitCloseTimer, 1);
        if (ws->split_close_timer != NULL)
            weventSetUserData(ws->split_close_timer, t);
    }
}

static void splitRetireMain(tunnel_t *t, httpclient_lstate_t *ls, line_t *exact_transport, bool send_final_chunk)
{
    line_t *upload          = ls->split_upload_line;
    line_t *download        = ls->split_download_line;
    ls->split_retiring      = true;
    ls->split_main_line     = NULL;
    ls->split_upload_line   = NULL;
    ls->split_download_line = NULL;

    /* An upload close can make HttpServer send a last response on the download.
     * Retire the entire association before any callback, and send the terminator
     * before finishing either open transport. */
    if (upload != NULL && upload != exact_transport)
        splitQueueClose(t, upload, send_final_chunk);
    if (download != NULL && download != exact_transport)
        splitQueueClose(t, download, false);
}

static void httpclientSplitCloseFromTransport(tunnel_t *t, line_t *transport, bool notify_transport)
{
    httpclient_lstate_t *ls   = lineGetState(transport, t);
    line_t              *main = ls->split_main_line;
    if (main == NULL)
    {
        httpclientSplitDestroyCreatedLine(t, transport, notify_transport);
        return;
    }

    /* The main line belongs to prev and only initialized that direction.
     * Keep its retiring state until the exact owned transport is settled. */
    lineRef(main);
    httpclient_lstate_t *main_ls = lineGetState(main, t);
    splitRetireMain(t, main_ls, transport, false);
    httpclientSplitDestroyCreatedLine(t, transport, notify_transport);

    if (lineIsAlive(main) && main_ls->split_role == kHttpClientSplitRoleMain)
    {
        httpclientLinestateDestroy(main_ls);
        tunnelPrevDownStreamFinish(t, main);
    }
    lineUnref(main);
}

static void splitCloseMain(tunnel_t *t, line_t *main, bool send_final_chunk)
{
    if (! lineIsAlive(main))
        return;
    httpclient_lstate_t *ls = lineGetState(main, t);
    if (ls->split_role != kHttpClientSplitRoleMain || ls->split_retiring)
        return;

    splitRetireMain(t, ls, NULL, send_final_chunk);
    httpclientLinestateDestroy(ls);
    tunnelPrevDownStreamFinish(t, main);
}

void httpclientSplitUpStreamInit(tunnel_t *t, line_t *l)
{
    httpclient_tstate_t *ts = tunnelGetState(t);
    if (atomicLoadRelaxed(&ts->stopping) || ! wloopNormalDispatchAllowed(getWorkerLoop(lineGetWID(l))))
    {
        tunnelPrevDownStreamFinish(t, l);
        return;
    }
    httpclient_lstate_t *ls = lineGetState(l, t);

    httpclientLinestateInitialize(ls, t, l);
    ls->runtime_proto   = kHttpClientRuntimeHttp1;
    ls->split_role      = kHttpClientSplitRoleMain;
    ls->split_main_line = l;

    const bool id_generated = httpclientSplitGenerateId(ls->split_id, sizeof(ls->split_id));
    assert(id_generated);
    if (UNLIKELY(! id_generated))
    {
        LOGF("HttpClient: split-ID destination does not satisfy its fixed-size contract");
        abortProgramNow(1);
    }

    if (ts->verbose)
    {
        LOGD("HttpClient: split HTTP/1.1 init upload_method_bytes=%zu upload_path_bytes=%zu "
             "download_method_bytes=%zu download_path_bytes=%zu",
             httpclientLogTextBytes(ts->split_upload_method),
             httpclientLogTextBytes(ts->split_upload_path),
             httpclientLogTextBytes(ts->split_download_method),
             httpclientLogTextBytes(ts->split_download_path));
    }

    lineRef(l);

    line_t *upload_line   = lineCreate(tunnelchainGetLinePools(tunnelGetChain(t)), lineGetWID(l));
    ls->split_upload_line = upload_line;
    httpclientSplitInitTransportState(t, upload_line, l, upload_line, NULL, kHttpClientSplitRoleUpload, ls->split_id);

    if (! lineCallWithRef(upload_line, tunnelNextUpStreamInit, t) || ! lineIsAlive(l) ||
        ls->split_role != kHttpClientSplitRoleMain)
    {
        splitCloseMain(t, l, false);
        lineUnref(l);
        return;
    }

    line_t *download_line   = lineCreate(tunnelchainGetLinePools(tunnelGetChain(t)), lineGetWID(l));
    ls->split_download_line = download_line;

    httpclient_lstate_t *upload_ls = lineGetState(upload_line, t);
    upload_ls->split_download_line = download_line;
    httpclientSplitInitTransportState(
        t, download_line, l, upload_line, download_line, kHttpClientSplitRoleDownload, ls->split_id);

    lineRef(upload_line);
    if (! lineCallWithRef(download_line, tunnelNextUpStreamInit, t) || ! lineIsAlive(upload_line) || ! lineIsAlive(l) ||
        ls->split_role != kHttpClientSplitRoleMain)
    {
        /* Download Init can finish its upload sibling while main and download survive. */
        splitCloseMain(t, l, false);
        lineUnref(upload_line);
        lineUnref(l);
        return;
    }

    lineUnref(upload_line);
    upload_ls->split_upload_started = true;
    bool ok                         = httpclientTransportSendHttp1SplitRequestHeaders(t, upload_line);

    if (ok && lineIsAlive(l) && ls->split_role == kHttpClientSplitRoleMain)
    {
        /* Upload headers can finish the download and retire the main association. */
        ok = httpclientTransportSendHttp1SplitRequestHeaders(t, download_line);
    }

    if (! ok)
        splitCloseMain(t, l, false);

    lineUnref(l);
}

void httpclientSplitUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    httpclient_lstate_t *ls          = lineGetState(l, t);
    line_t              *upload_line = ls->split_upload_line;

    if (ls->split_retiring)
    {
        lineReuseBuffer(l, buf);
        return;
    }

    if (upload_line == NULL)
    {
        lineReuseBuffer(l, buf);
        /* The server ended the upload first; the response may still be arriving on the download. */
        if (ls->split_download_line == NULL || ! lineIsAlive(ls->split_download_line))
        {
            splitCloseMain(t, l, false);
        }
        return;
    }

    lineRef(l);

    bool ok = httpclientTransportSendHttp1ChunkedPayload(t, upload_line, buf);
    if (! ok && lineIsAlive(l) && ls->split_upload_line != NULL)
    {
        splitCloseMain(t, l, false);
    }

    lineUnref(l);
}

void httpclientSplitUpStreamFinish(tunnel_t *t, line_t *l)
{
    httpclient_lstate_t *ls = lineGetState(l, t);
    if (! ls->split_retiring)
        splitRetireMain(t, ls, NULL, true);
    httpclientLinestateDestroy(ls);
}

void httpclientSplitProcessDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    httpclient_lstate_t *ls = lineGetState(l, t);

    if (ls->split_role == kHttpClientSplitRoleUpload)
    {
        lineReuseBuffer(l, buf);
        return;
    }

    if (ls->split_role != kHttpClientSplitRoleDownload || ls->split_main_line == NULL)
    {
        lineReuseBuffer(l, buf);
        return;
    }

    line_t *main_line = ls->split_main_line;
    lineRef(l);
    lineRef(main_line);

    if (ls->response_complete)
    {
        httpclient_tstate_t *ts = tunnelGetState(t);
        if (ts->verbose && ! ls->h1_trailing_bytes_logged)
        {
            LOGD("HttpClient: ignoring bytes after the split HTTP/1.1 response body");
            ls->h1_trailing_bytes_logged = true;
        }
        lineReuseBuffer(l, buf);
        lineUnref(main_line);
        lineUnref(l);
        return;
    }

    bufferstreamPush(&ls->in_stream, buf);

    bool ok = httpclientTransportHandleHttp1ResponseHeaderPhase(t, l, ls);
    if (ok && lineIsAlive(main_line) && ls->h1_headers_parsed)
    {
        ok = httpclientTransportDrainHttp1Body(t, l, ls);
    }

    /* A complete response body is framing state; transport Finish closes the split trio. */

    if (! ok && lineIsAlive(l) && ! ls->split_retiring)
    {
        // Error path: close proactively, finishing both main's prev and this transport's next.
        httpclientSplitCloseFromTransport(t, l, true);
    }

    lineUnref(main_line);
    lineUnref(l);
}

void httpclientSplitDownStreamFinish(tunnel_t *t, line_t *l)
{
    httpclient_lstate_t *ls = lineGetState(l, t);

    if (ls->split_role == kHttpClientSplitRoleUpload && ls->split_download_line != NULL)
    {
        /* The response tail can still be in flight on the download. */
        httpclientSplitDestroyCreatedLine(t, l, false);
        return;
    }

    // Entered because this transport's next finished us, so do not re-finish that next side.
    httpclientSplitCloseFromTransport(t, l, false);
}

void httpclientSplitDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    httpclientTunnelDownStreamPayload(t, l, buf);
}

void httpclientSplitRejectInput(tunnel_t *t, line_t *l)
{
    httpclientSplitCloseFromTransport(t, l, true);
}

void httpclientSplitStop(tunnel_t *t, line_t *line, bool graceful)
{
    httpclient_lstate_t *ls = lineGetState(line, t);
    if (ls->split_main_line == NULL)
        httpclientSplitDestroyCreatedLine(t, line, true);
    else
        splitCloseMain(t, ls->split_main_line, graceful);
}
