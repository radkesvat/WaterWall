#include "transport.h"

#include "loggers/network_logger.h"

/* Only the main line owns an opening. A header can span several writes.
 * Preserve its expanded target and exact unsent suffix across feedback. */
typedef struct httpclient_split_start_s
{
    wloop_deferred_t       wake;
    tunnel_feedback_wait_t handoff;
    http1_header_t         header;
    size_t                 offset;
    enum
    {
        kSplitUploadHeader,
        kSplitDownloadHeader,
        kSplitUploadBody
    } stage;
} httpclient_split_start_t;

void httpclientSplitCancelStartup(httpclient_lstate_t *ls)
{
    httpclient_split_start_t *start = ls->split_start;
    if (start == NULL)
        return;
    ls->split_start = NULL;
    tunnelCancelFeedback(&start->handoff);
    if (wloopDeferPending(&start->wake))
        discard wloopDeferCancel(getCurrentWorkerLoop(), &start->wake);
    memoryFree(start->header.data);
    memoryFree(start);
}

static bool splitOpening(const httpclient_lstate_t *ls)
{
    return ls->split_start != NULL && ls->split_start->stage != kSplitUploadBody;
}

bool httpclientSplitIsEnabled(tunnel_t *t)
{
    httpclient_tstate_t *ts = tunnelGetState(t);
    return ts->h1_transport_mode == kHttpH1TransportSplit;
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
    /* Each transport carries the application's ingress to the next router
     * while selecting its own endpoint. An IP can also have an observed name. */
    lineCopyIngressContext(transport, main_line);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(transport), IP_PROTO_TCP);
    ls->runtime_proto = kHttpClientRuntimeHttp1;
    ls->split_role           = role;
    ls->split_main_line      = main_line;
    ls->split_upload_line    = upload_line;
    ls->split_download_line  = download_line;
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
    assert(l != NULL && lineIsAlive(l));

    httpclient_lstate_t *ls = lineGetState(l, t);
    httpclientSplitDetachCreatedLine(t, l, ls);
    if (send_finish)
        tunnelCloseFrom(t, l, httpclientCleanupLine);
    else
        httpclientLinestateDestroy(ls);
}

static bool hasUploadBody(const httpclient_lstate_t *ls)
{
    return ls->upload_body != NULL || bufferqueueGetEntryCount(&ls->pending_up) != 0;
}

/* The transport owns its active cursor through the last handoff, even
 * when the application finishes. Later bodies stay in the startup FIFO. */
static bool sendUploadChunk(httpclient_lstate_t *ls)
{
    if (! ls->upload_body)
        ls->upload_body = bufferqueuePopFront(&ls->pending_up);
    if (sbufGetLength(ls->upload_body) == 0)
    {
        lineReuseBuffer(ls->line, ls->upload_body);
        ls->upload_body = NULL;
        return true;
    }
    sbuf_t *frame = http1TakeChunk(lineGetBufferPool(ls->line), &ls->upload_body, true, true);
    return httpclientSendRawUp(ls->tunnel, ls->line, ls, frame);
}

static bool finishUpload(httpclient_lstate_t *ls)
{
    while (hasUploadBody(ls))
        if (ls->next_paused || tunnelPayloadPending(ls->line, true) || ! sendUploadChunk(ls))
            return false;
    return ! tunnelPayloadPending(ls->line, true);
}

static void splitDrainCloses(httpclient_worker_state_t *ws, struct list_head *pending, bool graceful)
{
    while (! list_empty(pending))
    {
        httpclient_lstate_t *ls = list_first_entry(pending, httpclient_lstate_t, split_close_node);
        list_del_init(&ls->split_close_node);
        tunnel_t *t = ls->tunnel;
        line_t   *l = ls->line;

        if (! lineCanStartWork(l, t))
            continue;
        /* A fragmented terminator can queue behind a reverse signal on
         * the upload. Let those writes and the upload Finish run before
         * finishing its companion. Other pairs can progress independently. */
        if (! ws->split_stopping && ls->split_upload_line != NULL &&
            tunnelDispatchHasRunnableEntries(ls->split_upload_line))
        {
            list_add_tail(&ls->split_close_node, &ws->split_closes);
            continue;
        }
        if (graceful && ls->split_send_final_chunk)
        {
            /* Stop can run this drain directly outside a loop callback.
             * An independent peer Finish can take cleanup during output. */
            lineRef(l);
            if (finishUpload(ls))
                discard httpclientTransportSendHttp1FinalChunk(t, l);
            const bool attached = lineCanStartWork(l, t);
            lineUnref(l);
            if (! attached)
                continue;
        }
        httpclientSplitDestroyCreatedLine(t, l, true);
    }
}

void httpclientSplitDrainCloses(httpclient_worker_state_t *ws, bool graceful)
{
    splitDrainCloses(ws, &ws->split_closes, graceful);
}

static void splitCloseDeferred(void *userdata)
{
    httpclient_worker_state_t *ws = userdata;
    struct list_head           pending;
    list_init(&pending);
    list_splice_init(&ws->split_closes, &pending);
    splitDrainCloses(ws, &pending, true);
    if (! list_empty(&ws->split_closes) && ! wloopDeferPending(&ws->split_close_deferred))
        discard wloopDefer(getCurrentWorkerLoop(), &ws->split_close_deferred, splitCloseDeferred, ws);
}

static void splitQueueClose(tunnel_t *t, line_t *l, bool send_final_chunk, line_t *prior_upload)
{
    httpclient_lstate_t *ls = lineGetState(l, t);
    assert(! ls->split_retiring);
    ls->split_retiring         = true;
    ls->prev_finished          = true;
    ls->split_main_line        = NULL;
    /* A retiring download observes only its upload's dispatch backlog.
     * The upload slot may retire before the last delivery. */
    if (prior_upload != NULL)
        lineRef(prior_upload);
    ls->split_upload_line      = prior_upload;
    ls->split_download_line    = NULL;
    ls->split_send_final_chunk = send_final_chunk && ls->split_upload_started;

    httpclient_tstate_t       *ts  = tunnelGetState(t);
    const wid_t                wid = lineGetWID(l);
    httpclient_worker_state_t *ws  = &ts->workers[wid];
    list_add_tail(&ls->split_close_node, &ws->split_closes);
    if (! ws->split_stopping && ! wloopDeferPending(&ws->split_close_deferred))
    {
        /* Refused admission leaves the close inventory for worker Stop. */
        discard wloopDefer(getWorkerLoop(wid), &ws->split_close_deferred, splitCloseDeferred, ws);
    }
}

static void splitRetireMain(tunnel_t *t, httpclient_lstate_t *ls, line_t *exact_transport, bool send_final_chunk)
{
    line_t *upload          = ls->split_upload_line;
    line_t *download        = ls->split_download_line;
    httpclientSplitCancelStartup(ls);
    ls->split_retiring      = true;
    ls->split_main_line     = NULL;
    ls->split_upload_line   = NULL;
    ls->split_download_line = NULL;

    /* An upload close can make HttpServer send a last response on the download.
     * Retire the entire association before any callback, and send the terminator
     * before finishing either open transport. */
    if (upload != NULL && upload != exact_transport)
        splitQueueClose(t, upload, send_final_chunk, NULL);
    if (download != NULL && download != exact_transport)
        splitQueueClose(t, download, false, upload != exact_transport ? upload : NULL);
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

    /* A transport owns this callback. The borrowed main has only prev
     * and cannot retire until this cross-line request is delivered. */
    httpclient_lstate_t *main_ls = lineGetState(main, t);
    splitRetireMain(t, main_ls, transport, false);
    httpclientSplitDestroyCreatedLine(t, transport, notify_transport);

    tunnelCloseFrom(t, main, httpclientCleanupLine);
}

static void splitCloseMain(tunnel_t *t, line_t *main, bool send_final_chunk)
{
    httpclient_lstate_t *ls = lineGetState(main, t);
    if (ls->split_role != kHttpClientSplitRoleMain || ls->split_retiring)
        return;

    splitRetireMain(t, ls, NULL, send_final_chunk);
    tunnelCloseFrom(t, main, httpclientCleanupLine);
}

static void splitStart(void *userdata);

static void scheduleStartup(httpclient_lstate_t *ls)
{
    if (! wloopDefer(getCurrentWorkerLoop(), &ls->split_start->wake, splitStart, ls))
        splitCloseMain(ls->tunnel, ls->line, false);
}

void httpclientSplitPressure(tunnel_t *t, httpclient_lstate_t *ls, bool paused)
{
    ls->next_paused                 = paused;
    httpclient_lstate_t      *main  = lineGetState(ls->split_main_line, t);
    httpclient_split_start_t *start = main->split_start;
    if (ls->split_role == kHttpClientSplitRoleUpload && ! main->split_source_held)
    {
        if (paused)
            tunnelPrevDownstreamPause(t, main->line);
        else
            tunnelPrevDownstreamResume(t, main->line);
    }
    if (! paused && start && ! wloopDeferPending(&start->wake) && ! tunnelFeedbackPending(&start->handoff))
        scheduleStartup(main);
}

static void splitStart(void *userdata)
{
    httpclient_lstate_t      *ls       = userdata;
    tunnel_t                 *t        = ls->tunnel;
    line_t                   *main     = ls->line;
    line_t                   *upload   = ls->split_upload_line;
    line_t                   *download = ls->split_download_line;
    httpclient_split_start_t *start    = ls->split_start;
    assert(start && upload && download && ! ls->split_retiring);
    if (! lineCanStartWork(main, t) || ! lineCanStartWork(upload, t) || ! lineCanStartWork(download, t))
        return;
    httpclient_lstate_t *uls = lineGetState(upload, t);
    /* A transport reply and a cross-line application close both wait for
     * this callback to return. Neither may turn a failed first fragment
     * into a complete request or an orderly upload half-close. */
    unsigned remaining = 64;
    while (remaining-- && tunnelDispatchCanStartBatch(main) && tunnelDispatchCanStartBatch(upload) &&
           tunnelDispatchCanStartBatch(download))
    {
        line_t *pending = tunnelPayloadPending(upload, true)     ? upload
                          : tunnelPayloadPending(download, true) ? download
                                                                 : NULL;
        if (pending)
        {
            if (! tunnelAfterLinkedPayload(main, pending, true, &start->handoff, splitStart, ls))
                goto fail;
            return;
        }
        if (start->stage == kSplitUploadBody)
        {
            if (! hasUploadBody(uls))
            {
                httpclientSplitCancelStartup(ls);
                if (ls->split_source_held)
                {
                    ls->split_source_held = false;
                    if (! uls->next_paused)
                        tunnelPrevDownstreamResume(t, main);
                }
                return;
            }
            if (uls->next_paused)
                return;
            if (! sendUploadChunk(uls))
                goto fail;
            continue;
        }

        line_t *wire = start->stage == kSplitUploadHeader ? upload : download;
        if (((httpclient_lstate_t *) lineGetState(wire, t))->next_paused)
            return;
        if (start->header.data == NULL)
        {
            start->header = httpclientBuildHttp1RequestHeaders(t, wire);
            if (start->header.data == NULL)
                goto fail;
        }
        const uint32_t chunk =
            min(start->header.length - start->offset, bufferpoolGetLargeBufferSize(lineGetBufferPool(wire)));
        if (! chunk || ! httpclientSendBytesUp(t, wire, start->header.data + start->offset, chunk))
            goto fail;
        start->offset += chunk;
        if (start->offset == start->header.length)
        {
            memoryFree(start->header.data);
            start->header = (http1_header_t) {0};
            start->offset = 0;
            if (wire == upload)
            {
                uls->split_upload_started = true;
                start->stage              = kSplitDownloadHeader;
            }
            else
                start->stage = kSplitUploadBody;
        }
    }
    scheduleStartup(ls);
    return;
fail:
    splitCloseMain(t, main, false);
}

void httpclientSplitUpstreamInit(tunnel_t *t, line_t *l)
{
    httpclient_tstate_t *ts = tunnelGetState(t);
    if (ts->workers[lineGetWID(l)].split_stopping)
    {
        tunnelCloseFrom(t, l, NULL);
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

    line_t *upload_line     = lineCreateForTunnel(t, lineGetWID(l));
    line_t *download_line   = lineCreateForTunnel(t, lineGetWID(l));
    ls->split_upload_line   = upload_line;
    ls->split_download_line = download_line;
    ls->split_start         = memoryAllocateZero(sizeof(*ls->split_start));
    httpclientSplitInitTransportState(
        t, upload_line, l, upload_line, download_line, kHttpClientSplitRoleUpload, ls->split_id);
    httpclientSplitInitTransportState(
        t, download_line, l, upload_line, download_line, kHttpClientSplitRoleDownload, ls->split_id);

    tunnelNextUpstreamInit(t, upload_line);
    tunnelNextUpstreamInit(t, download_line);
    scheduleStartup(ls);
}

void httpclientSplitUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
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
        if (ls->split_download_line == NULL)
        {
            splitCloseMain(t, l, false);
        }
        return;
    }

    if (! lineCanStartWork(upload_line, t))
    {
        lineReuseBuffer(l, buf);
        return;
    }
    httpclient_lstate_t *uls = lineGetState(upload_line, t);
    if (ls->split_start || uls->next_paused || tunnelDeliveryPending(upload_line, true))
    {
        if (! httpclientQueuePendingUp(upload_line, uls, buf))
        {
            splitCloseMain(t, l, false);
            return;
        }
    }
    else
    {
        assert(! hasUploadBody(uls));
        if (sbufGetLength(buf) > kHttp1ChunkBody && sbufGetQueueCharge(buf) > kHttpClientPendingMaxCharge)
        {
            lineReuseBuffer(l, buf);
            splitCloseMain(t, l, false);
            return;
        }
        uls->upload_body = buf;
        if (! sendUploadChunk(uls))
        {
            splitCloseMain(t, l, false);
            return;
        }
        if (! uls->upload_body)
            return;
    }
    if (! ls->split_source_held)
    {
        ls->split_source_held = true;
        if (! uls->next_paused)
            tunnelPrevDownstreamPause(t, l);
    }
    if (! ls->split_start)
    {
        ls->split_start        = memoryAllocateZero(sizeof(*ls->split_start));
        ls->split_start->stage = kSplitUploadBody;
        scheduleStartup(ls);
    }
}

void httpclientSplitUpstreamFinish(tunnel_t *t, line_t *l)
{
    httpclient_lstate_t *ls = lineGetState(l, t);
    if (! ls->split_retiring)
        splitRetireMain(t, ls, NULL, true);
    httpclientLinestateDestroy(ls);
}

bool httpclientSplitProcessDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    httpclient_lstate_t *ls = lineGetState(l, t);

    if (ls->split_role == kHttpClientSplitRoleUpload)
    {
        lineReuseBuffer(l, buf);
        return true;
    }

    assert(ls->split_role == kHttpClientSplitRoleDownload && ls->split_main_line != NULL);

    if (ls->response_complete)
    {
        httpclient_tstate_t *ts = tunnelGetState(t);
        if (ts->verbose && ! ls->h1_trailing_bytes_logged)
        {
            LOGD("HttpClient: ignoring bytes after the split HTTP/1.1 response body");
            ls->h1_trailing_bytes_logged = true;
        }
        lineReuseBuffer(l, buf);
        return true;
    }

    bufferstreamPush(&ls->in_stream, buf);

    bool ok = httpclientTransportHandleHttp1ResponseHeaderPhase(t, l, ls);
    if (ok && ls->h1_headers_parsed)
    {
        ok = httpclientTransportDrainHttp1Body(t, l, ls);
    }

    /* Transport Finish closes the split trio after a complete response. */
    return ok;
}

void httpclientSplitDownstreamFinish(tunnel_t *t, line_t *l)
{
    httpclient_lstate_t *ls = lineGetState(l, t);

    if (ls->split_role == kHttpClientSplitRoleUpload && ls->split_download_line != NULL &&
        ! splitOpening(lineGetState(ls->split_main_line, t)))
    {
        /* The response tail can still be in flight on the download. */
        httpclientSplitCancelStartup(lineGetState(ls->split_main_line, t));
        httpclientSplitDestroyCreatedLine(t, l, false);
        return;
    }

    // Entered because this transport's next finished us, so do not re-finish that next side.
    httpclientSplitCloseFromTransport(t, l, false);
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
