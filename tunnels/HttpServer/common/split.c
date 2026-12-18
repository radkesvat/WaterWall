#include "HttpCommon/http1.h"
#include "transport.h"

#include "loggers/network_logger.h"

typedef struct httpserver_split_request_s
{
    const char *method;
    const char *path;
    char        host[512];
    httpserver_h1_framing_t framing;
} httpserver_split_request_t;

bool httpserverSplitIsEnabled(tunnel_t *t)
{
    httpserver_tstate_t *ts = tunnelGetState(t);
    return ts->h1_transport_mode == kHttpH1TransportSplit;
}

void httpserverSplitInitWorkers(httpserver_tstate_t *ts)
{
    ts->split_worker_count = getWorkersCount();
    ts->split_workers      = memoryAllocateZero(sizeof(*ts->split_workers) * ts->split_worker_count);
    for (wid_t wid = 0; wid < ts->split_worker_count; ++wid)
    {
        list_init(&ts->split_workers[wid].main_lines);
        list_init(&ts->split_workers[wid].transports);
        list_init(&ts->split_workers[wid].pending_close);
    }
}

void httpserverSplitDestroyWorkers(httpserver_tstate_t *ts)
{
    for (wid_t wid = 0; wid < ts->split_worker_count; ++wid)
    {
        const httpserver_split_worker_t *worker = &ts->split_workers[wid];
        if (UNLIKELY(! list_empty(&worker->transports) || ! list_empty(&worker->main_lines) ||
                     ! list_empty(&worker->pending_close) || wloopDeferPending(&worker->close_deferred)))
        {
            LOGF("HttpServer: split worker stopped with live close work");
            abortProgramNow(1);
        }
    }
    memoryFree(ts->split_workers);
}

static bool splitFindCookieValue(const char *headers, const char *name, char *out, size_t out_cap)
{
    char cookie[1024];
    if (! httpFindHeaderValue(headers, "Cookie", cookie, sizeof(cookie)))
    {
        return false;
    }

    size_t name_len = strlen(name);
    char  *saveptr  = NULL;
#ifdef COMPILER_MSVC
    char *part = strtok_s(cookie, ";", &saveptr);
#else
    char *part = strtok_r(cookie, ";", &saveptr);
#endif
    while (part != NULL)
    {
        while (*part == ' ' || *part == '\t')
        {
            ++part;
        }
        if (strncmp(part, name, name_len) == 0 && part[name_len] == '=')
        {
            stringCopyN(out, part + name_len + 1, out_cap);
            return true;
        }
#ifdef COMPILER_MSVC
        part = strtok_s(NULL, ";", &saveptr);
#else
        part = strtok_r(NULL, ";", &saveptr);
#endif
    }
    return false;
}

/* Stop at the next literal without consuming it. Trailing literals are
 * anchored to the end of the path. For adjacent placeholders or a delimiter
 * that also occurs in the field, prefer HttpClient's generated width. */
static size_t splitPathFieldLength(const char *path, size_t remaining, const char *suffix, size_t width)
{
    const size_t literal = strcspn(suffix, "{?");
    if (literal > remaining)
        return 0;
    if (suffix[literal] != '{')
        return remaining - literal;

    if (literal == 0)
        return width <= remaining ? width : 0;
    if (width <= remaining - literal && memcmp(path + width, suffix, literal) == 0)
        return width;
    for (size_t len = 1; len <= remaining - literal; ++len)
    {
        if (memcmp(path + len, suffix, literal) == 0)
            return len;
    }
    return 0;
}

/* Match one candidate and capture the ID in the same pass. Comparing the
 * raw template prefix again would treat earlier substitutions as literals. */
static bool splitMatchPath(const httpserver_tstate_t *ts, const char *templ, const char *path, const char *direction,
                           hash_t *hash_out)
{
    const char *end       = path + strcspn(path, "?");
    const char *id        = NULL;
    size_t      id_len    = 0;
    bool        saw_token = false;

    while (*templ != '\0' && *templ != '?')
    {
        const bool is_id = stringStartsWith(templ, "{id}");
        if (stringStartsWith(templ, "{direction}"))
        {
            const size_t len = strlen(direction);
            if (len > (size_t) (end - path) || ! stringStartsWithIgnoreCase(path, direction))
                return false;
            path += len;
            templ += sizeof("{direction}") - 1;
        }
        else if (stringStartsWith(templ, "{token}"))
        {
            const char  *token = ts->split_token == NULL ? "" : ts->split_token;
            const size_t len   = strlen(token);
            if (len > (size_t) (end - path) || ! stringStartsWith(path, token))
                return false;
            path += len;
            templ += sizeof("{token}") - 1;
            saw_token = true;
        }
        else if (is_id || stringStartsWith(templ, "{cache}"))
        {
            templ += is_id ? sizeof("{id}") - 1 : sizeof("{cache}") - 1;
            const size_t len = splitPathFieldLength(path, (size_t) (end - path), templ, is_id ? 32 : 16);
            if (len == 0)
                return false;
            if (is_id)
            {
                if (id != NULL && (id_len != len || memcmp(id, path, len) != 0))
                    return false;
                id     = path;
                id_len = len;
            }
            path += len;
        }
        else
        {
            if (path == end || *templ != *path)
                return false;
            ++templ;
            ++path;
        }
    }

    if (path != end || (ts->split_token != NULL && ts->split_token_placement == kHttpSplitPlacementPath && ! saw_token))
        return false;
    if (ts->split_id_placement == kHttpSplitPlacementPath)
    {
        if (id == NULL)
            return false;
        *hash_out = calcHashBytes(id, id_len);
    }
    return true;
}

static bool splitQueryValue(const char *path, const char *name, char *out, size_t out_cap)
{
    const char *q = strchr(path, '?');
    if (q == NULL)
    {
        return false;
    }
    ++q;

    size_t name_len = strlen(name);
    while (*q != '\0')
    {
        const char *end = strchr(q, '&');
        if (end == NULL)
        {
            end = q + strlen(q);
        }
        const char *eq = memchr(q, '=', (size_t) (end - q));
        if (eq != NULL && (size_t) (eq - q) == name_len && strncmp(q, name, name_len) == 0)
        {
            size_t value_len = (size_t) (end - eq - 1);
            value_len        = min(value_len, out_cap - 1U);
            memoryCopy(out, eq + 1, value_len);
            out[value_len] = '\0';
            return true;
        }
        q = *end == '&' ? end + 1 : end;
    }
    return false;
}

static bool splitFindField(http_split_placement_t placement, const char *name, const char *path, const char *headers,
                           char *out, size_t out_cap)
{
    switch (placement)
    {
    case kHttpSplitPlacementQuery:
        return splitQueryValue(path, name, out, out_cap);
    case kHttpSplitPlacementHeader:
        return httpFindHeaderValue(headers, name, out, out_cap);
    case kHttpSplitPlacementCookie:
        return splitFindCookieValue(headers, name, out, out_cap);
    case kHttpSplitPlacementPath:
        // Path substitutions are checked by splitMatchPath for each eligible half.
        return false;
    }
    return false;
}

static bool splitMatchRequest(const httpserver_tstate_t *ts, const httpserver_split_request_t *info,
                              const char *headers, httpserver_split_role_t *role, hash_t *hash_out)
{
    if (! httpserverAuthorityMatchesExpectedHost(ts->expected_host, info->host))
    {
        LOGW("HttpServer: split HTTP/1.1 host mismatch expected_bytes=%zu got_bytes=%zu",
             httpserverLogTextBytes(ts->expected_host),
             httpserverLogTextBytes(info->host));
        return false;
    }

    if (ts->split_token != NULL && ts->split_token_placement != kHttpSplitPlacementPath)
    {
        char token[256];
        if (! splitFindField(
                ts->split_token_placement, ts->split_token_name, info->path, headers, token, sizeof(token)) ||
            stringCompare(token, ts->split_token) != 0)
        {
            LOGW("HttpServer: split HTTP/1.1 token mismatch");
            return false;
        }
    }

    if (ts->split_id_placement != kHttpSplitPlacementPath)
    {
        char id[256];
        if (! splitFindField(ts->split_id_placement, ts->split_id_name, info->path, headers, id, sizeof(id)) ||
            id[0] == '\0')
        {
            LOGW("HttpServer: split HTTP/1.1 request has no pairing identifier");
            return false;
        }
        *hash_out = calcHashBytes(id, strlen(id));
    }

    // Without a separate direction field, the method and path must identify exactly one half.
    char       direction[128];
    const bool has_direction = splitFindField(
        ts->split_direction_placement, ts->split_direction_name, info->path, headers, direction, sizeof(direction));
    const bool upload = stringAsciiCaseEquals(info->method, ts->split_upload_method) &&
                        (! has_direction || stringAsciiCaseEquals(direction, ts->split_upload_value)) &&
                        splitMatchPath(ts, ts->split_upload_path, info->path, ts->split_upload_value, hash_out);
    const bool download = stringAsciiCaseEquals(info->method, ts->split_download_method) &&
                          (! has_direction || stringAsciiCaseEquals(direction, ts->split_download_value)) &&
                          splitMatchPath(ts, ts->split_download_path, info->path, ts->split_download_value, hash_out);
    if (upload == download)
    {
        LOGW("HttpServer: split HTTP/1.1 request did not match exactly one half method_bytes=%zu path_bytes=%zu",
             httpserverLogTextBytes(info->method),
             httpserverLogTextBytes(info->path));
        return false;
    }

    *role = upload ? kHttpServerSplitRoleUpload : kHttpServerSplitRoleDownload;
    return true;
}

static void splitLockMaps(httpserver_tstate_t *ts)
{
    mutexLock(&ts->split_upload_map_mutex);
    mutexLock(&ts->split_download_map_mutex);
}

static void splitUnlockMaps(httpserver_tstate_t *ts)
{
    mutexUnlock(&ts->split_download_map_mutex);
    mutexUnlock(&ts->split_upload_map_mutex);
}

static void splitRemoveFromMaps(tunnel_t *t, httpserver_lstate_t *ls);
typedef enum split_header_result_e
{
    kSplitHeaderContinue,
    kSplitHeaderRejected,
    kSplitHeaderTransferred
} split_header_result_t;

static split_header_result_t splitPipeCurrentLineToWorker(tunnel_t *t, line_t *l, httpserver_lstate_t *ls,
                                                          wid_t target_wid)
{
    sbuf_t *raw = bufferstreamFullRead(&ls->in_stream);
    if (raw == NULL)
    {
        return kSplitHeaderRejected;
    }

    /* Header detection may finish in the first receive slice of a larger
     * delivery. Detach every later byte before publishing the assignment.
     * Keep the outer suffix separate from the bounded nested FIFO so their
     * combined size need not fit one sbuf or queue counter on 32-bit targets. */
    buffer_pool_t *pool   = lineGetBufferPool(l);
    sbuf_t        *active = ls->receive.active;
    ls->receive.active    = NULL;
    bufferbudgetReservationRelease(&ls->receive.reservation);
    buffer_queue_t pending;
    bufferqueueInitEmpty(&pending);
    sbuf_t *queued;
    while ((queued = bufferqueuePopFront(&ls->receive.pending)) != NULL)
        bufferqueuePushBack(&pending, queued);

    splitRemoveFromMaps(t, ls);
    const bool piped = pipeTo(t, l, target_wid);
    if (piped)
    {
        /* Only the companion will parse HTTP. Keep the original child
         * attached and dormant until its own wrapper forwards Finish. */
        ls->split_role    = kHttpServerSplitRoleMoved;
        ls->next_finished = true;
        bool attached = pipeReplayUpStreamPayload(t, l, raw);
        if (attached && active != NULL)
        {
            attached = pipeReplayUpStreamPayload(t, l, active);
            active   = NULL;
        }
        while (attached && (queued = bufferqueuePopFront(&pending)) != NULL)
            attached = pipeReplayUpStreamPayload(t, l, queued);
    }
    else
        bufferpoolReuseBuffer(pool, raw);
    if (active != NULL)
        bufferpoolReuseBuffer(pool, active);
    bufferqueueDestroy(&pending);
    /* Once ownership moved, replay can also retire the wrapper. No
     * parser state is available to the original receive continuation. */
    return piped ? kSplitHeaderTransferred : kSplitHeaderRejected;
}

static void splitRemoveFromMaps(tunnel_t *t, httpserver_lstate_t *ls)
{
    httpserver_tstate_t *ts = tunnelGetState(t);
    if (! ts->split_maps_initialized)
    {
        return;
    }

    if (ls->split_role == kHttpServerSplitRoleUpload)
    {
        mutexLock(&ts->split_upload_map_mutex);
        hmap_httpserver_split_t_iter it = hmap_httpserver_split_t_find(&ts->split_upload_map, ls->split_hash);
        if (it.ref != hmap_httpserver_split_t_end(&ts->split_upload_map).ref && it.ref->second == ls)
        {
            hmap_httpserver_split_t_erase_at(&ts->split_upload_map, it);
        }
        mutexUnlock(&ts->split_upload_map_mutex);
    }
    else if (ls->split_role == kHttpServerSplitRoleDownload)
    {
        mutexLock(&ts->split_download_map_mutex);
        hmap_httpserver_split_t_iter it = hmap_httpserver_split_t_find(&ts->split_download_map, ls->split_hash);
        if (it.ref != hmap_httpserver_split_t_end(&ts->split_download_map).ref && it.ref->second == ls)
        {
            hmap_httpserver_split_t_erase_at(&ts->split_download_map, it);
        }
        mutexUnlock(&ts->split_download_map_mutex);
    }
}

static void splitClearPeerReference(tunnel_t *t, line_t *peer_line, line_t *dead_line)
{
    if (peer_line == NULL || peer_line == dead_line || ! lineIsAlive(peer_line))
    {
        return;
    }

    httpserver_lstate_t *peer_ls = lineGetState(peer_line, t);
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

static void splitDetachLine(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    line_t *main_line     = ls->split_main_line;
    line_t *upload_line   = ls->split_upload_line;
    line_t *download_line = ls->split_download_line;

    splitClearPeerReference(t, main_line, l);
    splitClearPeerReference(t, upload_line, l);
    splitClearPeerReference(t, download_line, l);
}

static void splitCloseTransport(tunnel_t *t, line_t *l, bool send_down_finish)
{
    httpserver_lstate_t *ls = lineGetState(l, t);
    assert(ls->line == l);
    send_down_finish = send_down_finish && ! ls->prev_finished;
    splitRemoveFromMaps(t, ls);
    splitDetachLine(t, l, ls);
    if (send_down_finish)
        tunnelCloseFrom(t, l, httpserverCleanupLine);
    else
        httpserverLinestateDestroy(ls);
}

static void splitCloseMain(tunnel_t *t, line_t *main_line, bool send_next_finish)
{
    httpserver_lstate_t *main_ls = lineGetState(main_line, t);

    splitDetachLine(t, main_line, main_ls);
    main_ls->split_main_line     = NULL;
    main_ls->split_upload_line   = NULL;
    main_ls->split_download_line = NULL;
    if (send_next_finish)
        tunnelCloseFrom(t, main_line, httpserverCleanupLine);
    else
        httpserverLinestateDestroy(main_ls);
}

static void splitRunPendingClose(httpserver_split_worker_t *worker, struct list_head *pending)
{
    while (! list_empty(pending))
    {
        httpserver_lstate_t *ls = list_first_entry(pending, httpserver_lstate_t, split_entry);
        tunnel_t            *t  = ls->tunnel;
        line_t              *l  = ls->line;
        assert(lineIsAlive(l) && ls->split_close != kHttpServerSplitCloseNone);
        if (! lineCanStartWork(l, t))
        {
            list_del(&ls->split_entry);
            ls->split_entry = (struct list_head) {0};
            continue;
        }
        if (ls->line_role == kHttpServerLineService)
        {
            httpserverServiceClose(t, l);
            continue;
        }
        if (ls->line_role == kHttpServerLineWire)
        {
            if (ls->split_close == kHttpServerSplitCloseFinish)
            {
                httpserverWireClose(t, l, true);
                continue;
            }
            lineRef(l);
            list_del(&ls->split_entry);
            ls->split_entry = (struct list_head) {0};
            ls->split_close = kHttpServerSplitCloseNone;
            if (httpserverFinishResponse(t, l))
                httpserverResumeInput(t, l);
            lineUnref(l);
            continue;
        }
        if (ls->split_role == kHttpServerSplitRoleMain)
        {
            splitCloseMain(t, l, true);
            continue;
        }

        /* The response headers can queue the terminator behind a
         * transport signal. Keep just this pair's upload open until
         * those writes and the download Finish have reached its owner. */
        if (! worker->stopping && ls->split_download_line != NULL && tunnelDispatchHasFeedback(ls->split_download_line))
        {
            list_move_tail(&ls->split_entry, &worker->pending_close);
            continue;
        }
        if (ls->split_role != kHttpServerSplitRoleDownload || ls->fin_sent ||
            (! ls->h1_response_headers_sent && ls->split_close != kHttpServerSplitCloseResponse))
        {
            splitCloseTransport(t, l, true);
            continue;
        }

        lineRef(l);
        if (ls->h1_response_headers_sent || httpserverTransportSendHttp1ResponseHeaders(t, l))
        {
            ls->h1_response_headers_sent = true;
            ls->fin_sent                 = true;
            discard httpserverTransportSendHttp1FinalChunk(t, l);
        }
        /* Stop can run this drain directly outside a loop callback. */
        if (lineCanStartWork(l, t))
            splitCloseTransport(t, l, true);
        lineUnref(l);
    }
}

static void splitCloseDeferred(void *userdata)
{
    httpserver_split_worker_t *worker = userdata;
    struct list_head           pending;
    list_init(&pending);
    list_splice_init(&worker->pending_close, &pending);
    splitRunPendingClose(worker, &pending);
    if (! list_empty(&worker->pending_close) && ! wloopDeferPending(&worker->close_deferred))
        discard wloopDefer(getCurrentWorkerLoop(), &worker->close_deferred, splitCloseDeferred, worker);
}

void httpserverQueueClose(tunnel_t *t, line_t *l, httpserver_split_close_t how)
{
    if (l == NULL)
    {
        return;
    }

    httpserver_lstate_t *ls = lineGetState(l, t);
    assert(lineIsAlive(l) && ls->line == l && ls->split_close == kHttpServerSplitCloseNone);
    const wid_t          wid = lineGetWID(l);
    httpserver_tstate_t *ts  = tunnelGetState(t);
    assert(lineIsOnCurrentWorker(l) && wid < ts->split_worker_count);
    httpserver_split_worker_t *worker = &ts->split_workers[wid];

    /* A transport owner can close independently before this list is drained.
     * Its Finish removes the entry synchronously, before destroying its line. */
    ls->split_main_line     = NULL;
    ls->split_upload_line   = NULL;
    ls->split_download_line = NULL;
    ls->split_close         = how;
    if (ls->split_role == kHttpServerSplitRoleMain || ls->line_role == kHttpServerLineService)
    {
        list_move_tail(&ls->split_entry, &worker->pending_close);
    }
    else
    {
        ls->next_finished = true;
        list_add_tail(&ls->split_entry, &worker->pending_close);
    }

    if (! wloopDeferPending(&worker->close_deferred) && ! worker->stopping)
    {
        discard wloopDefer(getWorkerLoop(wid), &worker->close_deferred, splitCloseDeferred, worker);
        /* Closed admission leaves the list for owner-worker Stop. */
    }
}

static void splitCloseFromTransport(tunnel_t *t, line_t *l, bool finish_sender)
{
    httpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->line != l || ls->split_close != kHttpServerSplitCloseNone)
        return;

    /* A close or final write on the download can make its previous owner
     * call back on the original upload. Retire the group before delivery. */
    if (ls->split_download_line != l)
        httpserverQueueClose(t, ls->split_download_line, kHttpServerSplitCloseFinish);
    if (ls->split_upload_line != l)
        httpserverQueueClose(t, ls->split_upload_line, kHttpServerSplitCloseFinish);
    httpserverQueueClose(t, ls->split_main_line, kHttpServerSplitCloseFinish);

    splitCloseTransport(t, l, finish_sender);
}

void httpserverSplitWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard              context;
    httpserver_tstate_t *ts = tunnelGetState(t);
    assert(currentThreadOwnsWorker(wid) && wid < ts->split_worker_count);
    httpserver_split_worker_t *worker = &ts->split_workers[wid];
    worker->stopping                  = true;
    if (wloopDeferPending(&worker->close_deferred))
        discard wloopDeferCancel(getWorkerLoop(wid), &worker->close_deferred);

    /* Stop begins outside an originating Finish. Own every remaining main
     * regardless of whether the transport owners have run their hooks. */
    while (! list_empty(&worker->main_lines))
    {
        httpserver_lstate_t *ls = list_first_entry(&worker->main_lines, httpserver_lstate_t, split_entry);
        if (ls->line_role == kHttpServerLineService)
        {
            httpserverServiceClose(t, ls->line);
            continue;
        }
        httpserverQueueClose(t, ls->split_download_line, kHttpServerSplitCloseFinish);
        httpserverQueueClose(t, ls->split_upload_line, kHttpServerSplitCloseFinish);
        httpserverQueueClose(t, ls->line, kHttpServerSplitCloseFinish);
    }
    splitRunPendingClose(worker, &worker->pending_close);

    /* A transport may outlive its service, or still be awaiting a match.
     * Withdraw the HTTP slot even when the source owner stops later. */
    while (! list_empty(&worker->transports))
    {
        httpserver_lstate_t *ls = list_first_entry(&worker->transports, httpserver_lstate_t, transport_entry);
        if (ls->line_role == kHttpServerLineWire)
            httpserverWireClose(t, ls->line, true);
        else
            splitCloseTransport(t, ls->line, true);
    }
}

static bool splitPair(tunnel_t *t, line_t *upload_line, line_t *download_line)
{
    httpserver_lstate_t *uls = lineGetState(upload_line, t);
    httpserver_lstate_t *dls = lineGetState(download_line, t);
    const wid_t          wid = lineGetWID(upload_line);
    httpserver_tstate_t *ts  = tunnelGetState(t);
    assert(lineIsOnCurrentWorker(upload_line) && lineGetWID(download_line) == wid && wid < ts->split_worker_count);
    httpserver_split_worker_t *worker = &ts->split_workers[wid];
    if (worker->stopping)
    {
        return false;
    }

    /* The upload carries the request's ingress identity in either arrival order.
     * The service gets a fresh TCP destination independent of both transports. */
    line_t *main_line = lineCreateForTunnel(t, wid);
    lineCopyIngressContext(main_line, upload_line);
    const line_mark_t *mark = lineGetMark(upload_line);
    if (mark != NULL)
        lineSetMark(main_line, mark);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(main_line), IP_PROTO_TCP);
    httpserver_lstate_t *mls = lineGetState(main_line, t);
    httpserverLinestateInitialize(mls, t, main_line);

    mls->split_role          = kHttpServerSplitRoleMain;
    mls->split_main_line     = main_line;
    mls->split_upload_line   = upload_line;
    mls->split_download_line = download_line;
    mls->runtime_proto       = kHttpServerRuntimeHttp1;
    list_add(&mls->split_entry, &worker->main_lines);

    uls->split_main_line     = main_line;
    uls->split_upload_line   = upload_line;
    uls->split_download_line = download_line;
    dls->split_main_line     = main_line;
    dls->split_upload_line   = upload_line;
    dls->split_download_line = download_line;

    /* A download can match an upload that already buffered bytes.
     * In that case this callback owns the waiting upload's receive pass. */
    const bool own_receive_guard = ! uls->receive.draining;
    uls->receive.draining        = true;

    tunnelNextUpStreamInit(t, main_line);
    /* A different line cannot enter before this pairing callback returns.
     * Its Init, saved Pause and waiting body use the same upstream edge. */
    if (dls->prev_paused)
    {
        dls->prev_paused = false;
        tunnelNextUpStreamPause(t, main_line);
    }
    return own_receive_guard ? httpserverDrainSplitInput(t, upload_line)
                             : httpserverTransportDrainHttp1RequestBody(t, upload_line, uls);
}

static void splitApplyParsedHeader(line_t *l, httpserver_lstate_t *ls, size_t header_end,
                                   const httpserver_split_request_t *info, httpserver_split_role_t role, hash_t hash)
{
    sbuf_t *header_buf = bufferstreamReadExact(&ls->in_stream, header_end);
    lineReuseBuffer(l, header_buf);

    ls->runtime_proto     = kHttpServerRuntimeHttp1;
    ls->h1_headers_parsed = true;
    ls->split_role        = role;
    ls->split_hash        = hash;

    if (role == kHttpServerSplitRoleUpload)
    {
        ls->prev_paused       = false;
        ls->split_upload_line = l;
        ls->h1_body_mode      = info->framing.mode;
        ls->h1_body_remaining = info->framing.length;
        /* An explicit zero length completes in the paired body drain. */
        ls->h1_request_finished = ls->h1_body_mode == kHttpServerH1BodyNone;
        if (ls->h1_body_mode == kHttpServerH1BodyChunked)
            ls->chunk_decoder = (http_chunk_decoder_t) {0};
        return;
    }

    ls->split_download_line = l;
    ls->h1_body_mode        = kHttpServerH1BodyNone;
    ls->h1_request_finished = true;
}

static split_header_result_t splitInsertOrPairUpload(tunnel_t *t, line_t *l, size_t header_end,
                                                     const httpserver_split_request_t *info, hash_t hash)
{
    httpserver_tstate_t *ts            = tunnelGetState(t);
    httpserver_lstate_t *ls            = lineGetState(l, t);
    line_t              *download_line = NULL;

    splitLockMaps(ts);
    hmap_httpserver_split_t_iter it = hmap_httpserver_split_t_find(&ts->split_download_map, hash);
    if (it.ref != hmap_httpserver_split_t_end(&ts->split_download_map).ref)
    {
        httpserver_lstate_t *dls = it.ref->second;
        download_line            = dls->split_download_line;
        assert(dls->split_role == kHttpServerSplitRoleDownload && download_line != NULL);
        wid_t download_wid = lineGetWID(download_line);
        if (download_wid != lineGetWID(l))
        {
            splitUnlockMaps(ts);
            return splitPipeCurrentLineToWorker(t, l, ls, download_wid);
        }
        hmap_httpserver_split_t_erase_at(&ts->split_download_map, it);
        splitApplyParsedHeader(l, ls, header_end, info, kHttpServerSplitRoleUpload, hash);
        splitUnlockMaps(ts);
        bool ok = splitPair(t, l, download_line);
        if (! ok && dls->split_close == kHttpServerSplitCloseNone && lineCanStartWork(download_line, t))
        {
            splitCloseTransport(t, download_line, true);
        }
        return ok ? kSplitHeaderContinue : kSplitHeaderRejected;
    }

    splitApplyParsedHeader(l, ls, header_end, info, kHttpServerSplitRoleUpload, hash);
    bool inserted = hmap_httpserver_split_t_insert(&ts->split_upload_map, hash, ls).inserted;
    splitUnlockMaps(ts);
    if (! inserted)
    {
        LOGW("HttpServer: duplicate split upload request closed");
        return kSplitHeaderRejected;
    }
    return kSplitHeaderContinue;
}

static split_header_result_t splitInsertOrPairDownload(tunnel_t *t, line_t *l, size_t header_end,
                                                       const httpserver_split_request_t *info, hash_t hash)
{
    httpserver_tstate_t *ts          = tunnelGetState(t);
    httpserver_lstate_t *ls          = lineGetState(l, t);
    line_t              *upload_line = NULL;

    splitLockMaps(ts);
    hmap_httpserver_split_t_iter it = hmap_httpserver_split_t_find(&ts->split_upload_map, hash);
    if (it.ref != hmap_httpserver_split_t_end(&ts->split_upload_map).ref)
    {
        httpserver_lstate_t *uls = it.ref->second;
        upload_line              = uls->split_upload_line;
        assert(uls->split_role == kHttpServerSplitRoleUpload && upload_line != NULL);
        wid_t upload_wid = lineGetWID(upload_line);
        if (upload_wid != lineGetWID(l))
        {
            splitUnlockMaps(ts);
            return splitPipeCurrentLineToWorker(t, l, ls, upload_wid);
        }
        hmap_httpserver_split_t_erase_at(&ts->split_upload_map, it);
        splitApplyParsedHeader(l, ls, header_end, info, kHttpServerSplitRoleDownload, hash);
        splitUnlockMaps(ts);
        bool ok = splitPair(t, upload_line, l);
        if (! ok && uls->split_close == kHttpServerSplitCloseNone && lineCanStartWork(upload_line, t))
        {
            splitCloseTransport(t, upload_line, true);
        }
        return ok ? kSplitHeaderContinue : kSplitHeaderRejected;
    }

    splitApplyParsedHeader(l, ls, header_end, info, kHttpServerSplitRoleDownload, hash);
    bool inserted = hmap_httpserver_split_t_insert(&ts->split_download_map, hash, ls).inserted;
    splitUnlockMaps(ts);
    if (! inserted)
    {
        LOGW("HttpServer: duplicate split download request closed");
        return kSplitHeaderRejected;
    }
    /* Pairing can happen inside the download header callback. Serialize
     * early service output behind the complete opening header. */
    return httpserverTransportFlushPendingDown(t, l, ls) ? kSplitHeaderContinue : kSplitHeaderRejected;
}

static split_header_result_t splitHandleHeaders(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    if (ls->h1_headers_parsed)
    {
        return kSplitHeaderContinue;
    }

    char  *header_text;
    size_t header_end;
    if (! http1PeekHeader(&ls->in_stream, &header_text, &header_end))
    {
        LOGE("HttpServer: invalid or oversized HTTP/1.1 split request header");
        return kSplitHeaderRejected;
    }
    if (header_text == NULL)
        return kSplitHeaderContinue;

    httpserver_split_request_t info   = {0};
    const char                *fields = httpserverParseRequestLine(header_text, &info.method, &info.path);
    if (fields == NULL || ! httpserverAcceptRequestFraming(t, l, fields, &info.framing))
    {
        LOGE("HttpServer: invalid split HTTP/1.1 request headers");
        memoryFree(header_text);
        return kSplitHeaderRejected;
    }

    httpFindHeaderValue(fields, "Host", info.host, sizeof(info.host));
    httpserver_split_role_t role;
    hash_t                  hash;
    if (! splitMatchRequest(tunnelGetState(t), &info, fields, &role, &hash))
    {
        memoryFree(header_text);
        return kSplitHeaderRejected;
    }

    if (role == kHttpServerSplitRoleDownload && httpserverRequestHasBody(&info.framing))
    {
        LOGW("HttpServer: split download request must not carry a body");
        memoryFree(header_text);
        return kSplitHeaderRejected;
    }

    memoryFree(header_text);

    if (role == kHttpServerSplitRoleUpload)
    {
        return splitInsertOrPairUpload(t, l, header_end, &info, hash);
    }
    return splitInsertOrPairDownload(t, l, header_end, &info, hash);
}

void httpserverSplitUpStreamInit(tunnel_t *t, line_t *l)
{
    httpserver_tstate_t       *ts     = tunnelGetState(t);
    httpserver_split_worker_t *worker = &ts->split_workers[lineGetWID(l)];
    if (worker->stopping)
    {
        tunnelCloseFrom(t, l, NULL);
        return;
    }
    httpserver_lstate_t *ls = lineGetState(l, t);
    httpserverLinestateInitialize(ls, t, l);
    list_add(&ls->transport_entry, &worker->transports);
    ls->runtime_proto = kHttpServerRuntimeHttp1;
    ls->split_role    = kHttpServerSplitRoleUnknown;
}

bool httpserverSplitProcessUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    httpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->split_close != kHttpServerSplitCloseNone)
    {
        lineReuseBuffer(l, buf);
        return true;
    }

    if (ls->h1_request_finished)
    {
        httpserver_tstate_t *ts = tunnelGetState(t);
        if (ts->verbose && ! ls->h1_trailing_bytes_logged)
        {
            LOGD("HttpServer: ignoring trailing bytes on a completed split HTTP/1.1 request");
            ls->h1_trailing_bytes_logged = true;
        }
        lineReuseBuffer(l, buf);
        return true;
    }

    size_t         capacity;
    const uint64_t total = (uint64_t) bufferstreamGetLength(&ls->in_stream) + sbufGetLength(buf);
    if (! sbufTryComputeCapacity(total, bufferpoolGetLargeBufferPadding(lineGetBufferPool(l)), &capacity))
    {
        lineReuseBuffer(l, buf);
        splitCloseFromTransport(t, l, true);
        return false;
    }
    bufferstreamPush(&ls->in_stream, buf);

    const split_header_result_t result = splitHandleHeaders(t, l, ls);
    if (result == kSplitHeaderTransferred)
        return false;
    bool ok = result == kSplitHeaderContinue;
    if (ok && ls->split_close == kHttpServerSplitCloseNone && ls->h1_headers_parsed &&
        ls->split_role == kHttpServerSplitRoleUpload)
    {
        if (ls->split_main_line != NULL)
        {
            ok = httpserverTransportDrainHttp1RequestBody(t, l, ls);
        }
        else if (bufferstreamGetLength(&ls->in_stream) > httpserverSplitWaitingLimit(l))
        {
            httpserver_tstate_t *ts = tunnelGetState(t);
            if (! ts->no_split_upload_buffering_limit) // probably running test cases
            {
                LOGW("HttpServer: closing split upload: waiting for download pairing exceeded buffer limit "
                     "(retained_bytes=%zu, effective_limit_bytes=%" PRIu64 ")",
                     bufferstreamGetLength(&ls->in_stream),
                     (uint64_t) httpserverSplitWaitingLimit(l));
                ok = false;
            }
        }
    }

    if (! ok)
        splitCloseFromTransport(t, l, true);
    return ok;
}

void httpserverSplitUpStreamFinish(tunnel_t *t, line_t *l)
{
    httpserver_lstate_t *ls = lineGetState(l, t);

    ls->prev_finished = true;

    if (ls->split_close != kHttpServerSplitCloseNone ||
        (ls->split_role == kHttpServerSplitRoleUpload && ls->h1_request_finished))
    {
        splitCloseTransport(t, l, false);
        return;
    }

    splitCloseFromTransport(t, l, false);
}

void httpserverSplitDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    httpserver_lstate_t *mls           = lineGetState(l, t);
    line_t              *download_line = mls->split_download_line;
    if (download_line == NULL || ! lineCanStartWork(download_line, t))
    {
        lineReuseBuffer(l, buf);
        return;
    }

    /* The main frame serializes cross-line wire delivery. */
    httpserver_lstate_t *dls = lineGetState(download_line, t);
    if (! httpserverTransportWriteResponse(t, download_line, dls, buf))
        splitCloseFromTransport(t, download_line, true);
}

static void splitFinishService(tunnel_t *t, line_t *l, bool notify_service)
{
    httpserver_lstate_t *mls = lineGetState(l, t);

    /* A retiring upload observes only its download's dispatch backlog.
     * The download slot may retire before the last delivery. */
    httpserverQueueClose(t, mls->split_download_line, kHttpServerSplitCloseResponse);
    httpserverQueueClose(t, mls->split_upload_line, kHttpServerSplitCloseFinish);
    if (mls->split_upload_line && mls->split_download_line)
    {
        httpserver_lstate_t *upload = lineGetState(mls->split_upload_line, t);
        lineRef(mls->split_download_line);
        upload->split_download_line = mls->split_download_line;
    }
    splitCloseMain(t, l, notify_service);
}

void httpserverSplitDownStreamFinish(tunnel_t *t, line_t *l)
{
    splitFinishService(t, l, false);
}

void httpserverSplitFinishRequest(tunnel_t *t, line_t *main)
{
    if (main != NULL)
        splitFinishService(t, main, true);
}

void httpserverSplitRejectInput(tunnel_t *t, line_t *l)
{
    splitCloseFromTransport(t, l, true);
}
