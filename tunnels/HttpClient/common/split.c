#include "HttpCommon/split_finish.h"
#include "transport.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"

#include "loggers/network_logger.h"

/* Only the main line owns an opening. A header can span several writes.
 * Preserve its expanded target and exact unsent suffix across feedback. */
typedef struct httpclient_split_start_s
{
    wloop_deferred_t       wake;
    http1_header_t         header;
    size_t                 offset;
    enum
    {
        kSplitUploadHeader,
        kSplitDownloadHeader,
        kSplitDownloadHandoff,
        kSplitUploadBody
    } stage;
} httpclient_split_start_t;

void httpclientSplitCancelStartup(httpclient_lstate_t *ls)
{
    httpclient_split_start_t *start = ls->split_start;
    if (start == NULL)
        return;
    ls->split_start = NULL;
    tunnelCancelNotify(ls->tunnel, ls->line, true, kNotifyIdle);
    if (ls->split_upload_line)
        tunnelCancelNotify(ls->tunnel, ls->split_upload_line, true, kNotifyDelivery | kNotifyWritable);
    if (ls->split_download_line)
        tunnelCancelNotify(ls->tunnel, ls->split_download_line, true, kNotifyDelivery | kNotifyWritable);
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
        httpReceiveUnlink(&peer_ls->receive);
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
        tunnelCloseFrom(t, l);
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

static bool awaitUpload(httpclient_lstate_t *ls)
{
    return tunnelRequestTurn(ls->tunnel, ls->line, true, true);
}

/* This wire owns a Deferred Finish even after the main retires.
 * Keep its cursor until the transport can take the next piece. */
static void drainUpload(httpclient_lstate_t *ls)
{
    tunnel_t            *t       = ls->tunnel;
    line_t              *wire    = ls->line;
    size_t               written = 0;
    for (unsigned count = 0;; ++count)
    {
        const tunnel_progress_t progress = tunnelWriteDrain(t, wire, true);
        if (progress == kTunnelFlowStopped)
            break;
        if (progress == kTunnelFlowWaiting)
            return;
        if (httpOutputAtLimit(written, count))
        {
            if (awaitUpload(ls))
                return;
            break;
        }
        if (! hasUploadBody(ls))
        {
            if (httpclientTransportSendHttp1FinalChunk(t, wire))
            {
                tunnelCompleteFinish(t, wire);
                return;
            }
            break;
        }
        if (! sendUploadChunk(ls))
            break;
        written += kHttp1ChunkBody;
    }
    tunnelFailLine(t, wire);
}

void httpclientWireReady(tunnel_t *t, line_t *wire)
{
    httpclient_lstate_t *ls = lineGetState(wire, t);
    if (ls->split_role == kHttpClientSplitRoleUpload)
        drainUpload(ls);
    else
        httpclientResumeHttp2(ls);
}

static void splitDrainCloses(struct list_head *pending)
{
    while (! list_empty(pending))
    {
        httpclient_lstate_t *ls = list_first_entry(pending, httpclient_lstate_t, split_close_node);
        list_del_init(&ls->split_close_node);
        if (ls->split_send_final_chunk)
        {
            httpclient_tstate_t *ts = tunnelGetState(ls->tunnel);
            if (ts->workers[lineGetWID(ls->line)].split_stopping || ! awaitUpload(ls))
                tunnelFailLine(ls->tunnel, ls->line);
        }
        else if (lineCanStartWork(ls->line, ls->tunnel))
            httpclientSplitDestroyCreatedLine(ls->tunnel, ls->line, true);
    }
}

static void splitCloseDeferred(void *userdata)
{
    httpclient_worker_state_t *ws = userdata;
    struct list_head           pending;
    list_init(&pending);
    list_splice_init(&ws->split_closes, &pending);
    splitDrainCloses(&pending);
}

static void splitQueueClose(tunnel_t *t, line_t *l)
{
    httpclient_lstate_t *ls = lineGetState(l, t);
    assert(ls->split_retiring);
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

static void splitDetachTransport(tunnel_t *t, line_t *wire)
{
    if (wire == NULL)
        return;
    httpclient_lstate_t *ls = lineGetState(wire, t);
    tunnelCancelNotify(t, wire, true, kNotifyPressure | kNotifyDelivery | kNotifyWritable);
    ls->split_retiring      = true;
    ls->prev_finished       = true;
    ls->split_main_line     = NULL;
    ls->split_upload_line   = NULL;
    ls->split_download_line = NULL;
    if (ls->split_role == kHttpClientSplitRoleDownload)
        httpReceiveRetireSplit(&ls->receive, t, wire, false);
    /* A pending download EOF no longer has a body consumer. */
    if (ls->next_finished && tunnelFinishIsDeferred(t, wire))
        tunnelCompleteFinish(t, wire);
}

static void splitRetireMain(tunnel_t *t, httpclient_lstate_t *ls, line_t *exact_transport, bool send_final_chunk)
{
    line_t *upload   = ls->split_upload_line;
    line_t *download = ls->split_download_line;
    httpclientSplitCancelStartup(ls);
    ls->split_retiring      = true;
    ls->split_main_line     = NULL;
    ls->split_upload_line   = NULL;
    ls->split_download_line = NULL;

    if (upload == exact_transport)
        upload = NULL;
    if (download == exact_transport)
        download = NULL;
    splitDetachTransport(t, upload);
    splitDetachTransport(t, download);
    if (upload != NULL)
    {
        httpclient_lstate_t *uls = lineGetState(upload, t);
        if (send_final_chunk && uls->split_upload_started)
        {
            uls->split_send_final_chunk = true;
            if (httpSplitStartFinish(t, upload, true, download))
                splitQueueClose(t, upload);
            else
                tunnelFailLine(t, upload);
            return;
        }
        splitQueueClose(t, upload);
    }
    if (download != NULL)
        splitQueueClose(t, download);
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
    if (tunnelFinishIsDeferred(t, main))
    {
        /* This pair still owes its opening and accepted upload. */
        tunnelFailLine(t, transport);
        return;
    }
    splitRetireMain(t, main_ls, transport, false);
    httpclientSplitDestroyCreatedLine(t, transport, notify_transport);

    httpclientCloseDetachedApplication(t, main);
}

static void splitStart(void *userdata);

static void scheduleStartup(httpclient_lstate_t *ls)
{
    if (! wloopDefer(getCurrentWorkerLoop(), &ls->split_start->wake, splitStart, ls))
        tunnelFailLine(ls->tunnel, ls->line);
}

/* A split upload can keep one active encoder cursor and its startup
 * FIFO. Block the application itself while this output needs relief.
 * A later in-flight body then remains in WW on the application line. */
static void holdUploadSource(httpclient_lstate_t *main)
{
    tunnel_t *t = main->tunnel;
    tunnelCancelNotify(t, main->line, true, kNotifyTurn);
    tunnelHoldUpstreamInput(t, main->line);
}

static bool watchUpload(httpclient_lstate_t *wire)
{
    return tunnelNotifyPressure(wire->tunnel, wire->line, true, false);
}

static void releaseUploadSource(httpclient_lstate_t *main)
{
    tunnel_t            *t      = main->tunnel;
    line_t              *source = main->line;
    line_t              *upload = main->split_upload_line;
    if (main->split_retiring || main->split_start || ! tunnelDispatchAdmitCallback(source, t))
        return;

    if (upload)
    {
        if (! tunnelOutputOpen(t, upload, true))
            return;
        if (tunnelNeighborPayloadBlocked(t, upload, true) || tunnelConsumerPaused(t, upload, true))
        {
            if (! tunnelNotifyWritable(t, upload, true, false))
                tunnelFailLine(t, source);
            return;
        }
        if (! watchUpload(lineGetState(upload, t)))
        {
            tunnelFailLine(t, source);
            return;
        }
    }

    tunnelReleaseUpstreamInput(t, source);
}

static void retryUploadSource(httpclient_lstate_t *main)
{
    if (! tunnelRequestTurn(main->tunnel, main->line, true, false))
        tunnelFailLine(main->tunnel, main->line);
}

static void uploadChanged(httpclient_lstate_t *ls)
{
    tunnel_t            *t  = ls->tunnel;
    if (! ls->split_main_line || ! tunnelOutputOpen(t, ls->line, true) ||
        ! tunnelDispatchAdmitCallback(ls->split_main_line, t))
        return;
    httpclient_lstate_t *main = lineGetState(ls->split_main_line, t);
    if (! watchUpload(ls))
    {
        tunnelFailLine(t, ls->line);
        return;
    }
    if (tunnelConsumerPaused(t, ls->line, true))
        holdUploadSource(main);
    else if (! main->split_start)
        retryUploadSource(main);
}

static void splitStartReady(httpclient_lstate_t *ls)
{
    tunnel_t                 *t        = ls->tunnel;
    line_t                   *main     = ls->line;
    line_t                   *upload   = ls->split_upload_line;
    line_t                   *download = ls->split_download_line;
    httpclient_split_start_t *start    = ls->split_start;
    assert(start && upload && download && ! ls->split_retiring);
    // A deferred opening still belongs to the main line.
    const bool closing = tunnelFinishIsDeferred(t, main);
    if ((! closing && ! tunnelDispatchAdmitCallback(main, t)) || ! tunnelDispatchAdmitCallback(upload, t) ||
        ! tunnelDispatchAdmitCallback(download, t))
        return;
    httpclient_lstate_t *uls = lineGetState(upload, t);
    /* A transport reply and a cross-line application close both wait for
     * this callback to return. Neither may turn a failed first fragment
     * into a complete request or an orderly upload half-close. */
    unsigned remaining = 64;
    /* A retained opening runs in a main-line frame. Its wire sends
     * must queue, so wait for each one before the next fragment. */
    while (remaining-- && tunnelDispatchCanStartBatch(main))
    {
        line_t *pending = tunnelDeliveryPending(upload, true)     ? upload
                          : tunnelDeliveryPending(download, true) ? download
                                                                  : NULL;
        if (pending)
        {
            if (! tunnelNotifyDelivery(t, pending, true, false))
                goto fail;
            return;
        }
        if (start->stage == kSplitDownloadHandoff)
        {
            if (closing)
            {
                splitRetireMain(t, ls, NULL, true);
                tunnelCompleteFinish(t, main);
                return;
            }
            start->stage = kSplitUploadBody;
        }
        if (start->stage == kSplitUploadBody && ! hasUploadBody(uls))
        {
            httpclientSplitCancelStartup(ls);
            retryUploadSource(ls);
            return;
        }

        line_t *wire = start->stage == kSplitDownloadHeader ? download : upload;
        if (! tunnelOutputOpen(t, wire, true))
            return; // The departing transport owns the pair's close.
        if (tunnelConsumerPaused(t, wire, true) || tunnelNeighborPayloadBlocked(t, wire, true))
        {
            if (! tunnelNotifyWritable(t, wire, true, false))
                goto fail;
            return;
        }
        if (start->stage == kSplitUploadBody)
        {
            if (! sendUploadChunk(uls))
                goto fail;
            continue;
        }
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
                start->stage = kSplitDownloadHandoff;
        }
    }
    scheduleStartup(ls);
    return;
fail:
    tunnelFailLine(t, main);
}

static void splitStart(void *userdata)
{
    httpclient_lstate_t *ls = userdata;
    if (! tunnelNotifyIdle(ls->tunnel, ls->line, true, true))
        tunnelFailLine(ls->tunnel, ls->line);
}

static void splitWireProgress(httpclient_lstate_t *wire)
{
    tunnel_t *t = wire->tunnel;
    line_t   *l = wire->line;
    if (wire->split_retiring)
    {
        if (wire->split_send_final_chunk)
            drainUpload(wire);
        else
            tunnelCloseFrom(t, l);
        return;
    }
    if (tunnelNotified(t, l, true, kNotifyPressure))
        uploadChanged(wire);
    if (! tunnelNotified(t, l, true, kNotifyDelivery | kNotifyWritable))
        return;

    /* Only the main owns the opening cursor. A transport becoming
     * writable lets it recheck both wires and pending main reactions. */
    httpclient_lstate_t *main = lineGetState(wire->split_main_line, t);
    if (main->split_start)
        splitStart(main);
    else if (tunnelDispatchAdmitCallback(main->line, t))
        retryUploadSource(main);
}

void httpclientProgress(tunnel_t *t, line_t *l)
{
    httpclient_lstate_t *ls   = lineGetState(l, t);
    const bool           read = tunnelNotified(t, l, false, kHttpReceiveProgress);
    if (ls->line_role == kHttpClientLineApplication || ls->split_role == kHttpClientSplitRoleMain)
    {
        if (read)
        {
            line_t              *wire   = ls->carrier_line ? ls->carrier_line : ls->split_download_line;
            httpclient_lstate_t *reader = lineGetState(wire, t);
            httpReceiveTargetProgress(&reader->receive);
        }
        if (tunnelNotified(t, l, true, kNotifyIdle))
            splitStartReady(ls);
        else if (tunnelNotified(t, l, true, kNotifyTurn))
            releaseUploadSource(ls);
        return;
    }

    if (ls->split_role != kHttpClientSplitRoleNone)
    {
        if (tunnelNotified(t, l, true, kNotifyPressure | kNotifyDelivery | kNotifyWritable | kNotifyTurn))
            splitWireProgress(ls);
    }
    else if (tunnelNotified(t, l, true, kNotifyTurn))
    {
        /* The reader can retire this session. Keep the writer turn
         * cancelable when both were ready at the same time. */
        if (! read)
        {
            httpclientResumeHttp2(ls);
            return;
        }
        if (! tunnelRequestTurn(t, l, true, true))
        {
            tunnelFailLine(t, l);
            return;
        }
    }
    else if (tunnelNotified(t, l, true, kNotifyPressure) && tunnelDispatchAdmitCallback(ls->application_line, t) &&
             ! httpclientRefreshSource(ls))
    {
        tunnelFailLine(t, l);
        return;
    }
    if (read)
        httpclientResumeReceive(ls);
}

void httpclientSplitUpstreamInit(tunnel_t *t, line_t *l)
{
    httpclient_tstate_t *ts = tunnelGetState(t);
    if (ts->workers[lineGetWID(l)].split_stopping)
    {
        tunnelCloseFrom(t, l);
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
    httpclientLinkReader(lineGetState(download_line, t), l);
    uploadChanged(lineGetState(upload_line, t));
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
            tunnelCloseFrom(t, l);
        }
        return;
    }

    if (! tunnelDispatchAdmitCallback(upload_line, t))
    {
        lineReuseBuffer(l, buf);
        return;
    }
    httpclient_lstate_t *uls = lineGetState(upload_line, t);
    if (ls->split_start || tunnelConsumerPaused(t, upload_line, true) ||
        tunnelNeighborPayloadBlocked(t, upload_line, true) || tunnelDeliveryPending(upload_line, true))
    {
        if (! httpclientQueuePendingUp(upload_line, uls, buf))
        {
            tunnelFailLine(t, l);
            return;
        }
    }
    else
    {
        assert(! hasUploadBody(uls));
        if (sbufGetLength(buf) > kHttp1ChunkBody && sbufGetQueueCharge(buf) > kHttpClientPendingMaxCharge)
        {
            lineReuseBuffer(l, buf);
            tunnelFailLine(t, l);
            return;
        }
        uls->upload_body = buf;
        if (! sendUploadChunk(uls))
        {
            tunnelFailLine(t, l);
            return;
        }
        if (! uls->upload_body)
            return;
    }
    holdUploadSource(ls);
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
    if (ls->split_retiring)
        return;
    if (splitOpening(ls) && hasUploadBody(lineGetState(ls->split_upload_line, t)))
    {
        /* A body already in the pair can precede both request headers.
         * Finish the opening under the main's deadline. Transfer the
         * body to the terminal wire before waiting for its delivery. */
        ls->prev_finished             = true;
        httpclient_lstate_t *download = lineGetState(ls->split_download_line, t);
        download->prev_finished       = true;
        // Finish revoked the application's pressure wait. Keep the download
        // parser attached while opening, but release its departed reader.
        httpReceiveUnlink(&download->receive);
        httpclientUpdateRead(download);
        tunnelDeferFinish(t, l);
        return;
    }
    splitRetireMain(t, ls, NULL, true);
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
        httpclient_lstate_t *main = lineGetState(ls->split_main_line, t);
        httpclientSplitCancelStartup(main);
        tunnelCancelNotify(t, main->line, true, kNotifyTurn);
        httpclientSplitDestroyCreatedLine(t, l, false);
        retryUploadSource(main);
        return;
    }

    // Entered because this transport's next finished us, so do not re-finish that next side.
    httpclientSplitCloseFromTransport(t, l, false);
}

void httpclientSplitRejectInput(tunnel_t *t, line_t *l)
{
    if (tunnelFinishIsDeferred(t, l))
        tunnelFailLine(t, l);
    else
        httpclientSplitCloseFromTransport(t, l, true);
}

void httpclientSplitAbort(tunnel_t *t, line_t *line)
{
    httpclient_lstate_t *ls = lineGetState(line, t);
    if (ls->split_retiring)
        return;
    line_t *peers[] = {ls->split_main_line, ls->split_upload_line, ls->split_download_line};
    httpclientSplitDetachCreatedLine(t, line, ls);
    for (size_t i = 0; i < ARRAY_SIZE(peers); ++i)
        if (peers[i] != NULL && peers[i] != line)
            tunnelFailLine(t, peers[i]);
}
