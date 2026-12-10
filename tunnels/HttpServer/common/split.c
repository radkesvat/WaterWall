#include "structure.h"

#include "loggers/network_logger.h"

typedef struct httpserver_split_request_s
{
    char    method[32];
    char    path[2048];
    char    host[512];
    bool    transfer_chunked;
    bool    has_content_length;
    int64_t content_length;
} httpserver_split_request_t;

bool httpserverSplitIsEnabled(tunnel_t *t)
{
    httpserver_tstate_t *ts = tunnelGetState(t);
    return ts->h1_transport_mode == kHttpServerH1TransportSplit;
}

void httpserverSplitInitWorkers(httpserver_tstate_t *ts)
{
    ts->split_worker_count = getWorkersCount();
    ts->split_workers      = memoryAllocateZero(sizeof(*ts->split_workers) * ts->split_worker_count);
    for (wid_t wid = 0; wid < ts->split_worker_count; ++wid)
    {
        list_init(&ts->split_workers[wid].main_lines);
        list_init(&ts->split_workers[wid].pending_close);
    }
}

void httpserverSplitDestroyWorkers(httpserver_tstate_t *ts)
{
    for (wid_t wid = 0; wid < ts->split_worker_count; ++wid)
    {
        const httpserver_split_worker_t *worker = &ts->split_workers[wid];
        if (UNLIKELY(! list_empty(&worker->main_lines) || ! list_empty(&worker->pending_close) ||
                     wloopDeferPending(&worker->close_deferred)))
        {
            LOGF("HttpServer: split worker stopped with live close work");
            abortProgramNow(1);
        }
    }
    memoryFree(ts->split_workers);
}

static bool splitHeaderNameEquals(const char *a, const char *b)
{
    return stringAsciiCaseEquals(a, b);
}

static bool splitParseContentLength(const char *value, int64_t *out)
{
    assert(value != NULL && out != NULL);
    while (*value == ' ' || *value == '\t')
    {
        ++value;
    }
    if (*value == '\0')
    {
        return false;
    }

    char              *endp   = NULL;
    unsigned long long parsed = strtoull(value, &endp, 10);
    if (endp == value)
    {
        return false;
    }
    while (*endp == ' ' || *endp == '\t')
    {
        ++endp;
    }
    if (*endp != '\0' || parsed > (unsigned long long) INT64_MAX)
    {
        return false;
    }
    *out = (int64_t) parsed;
    return true;
}

static bool splitFindHeaderValue(const char *headers, const char *name, char *out, size_t out_cap)
{
    if (headers == NULL || name == NULL || out == NULL || out_cap == 0)
    {
        return false;
    }

    out[0]           = '\0';
    const char *line = strstr(headers, "\r\n");
    if (line == NULL)
    {
        return false;
    }
    line += 2;

    while (*line != '\0')
    {
        const char *next = strstr(line, "\r\n");
        if (next == NULL || next == line)
        {
            return false;
        }

        const char *colon = memchr(line, ':', (size_t) (next - line));
        if (colon != NULL)
        {
            size_t key_len = (size_t) (colon - line);
            char   key[128];
            if (key_len < sizeof(key))
            {
                memoryCopy(key, line, key_len);
                key[key_len] = '\0';

                if (splitHeaderNameEquals(key, name))
                {
                    const char *value = colon + 1;
                    while (value < next && (*value == ' ' || *value == '\t'))
                    {
                        ++value;
                    }
                    size_t value_len = (size_t) (next - value);
                    value_len        = min(value_len, out_cap - 1U);
                    memoryCopy(out, value, value_len);
                    out[value_len] = '\0';
                    return true;
                }
            }
        }

        line = next + 2;
    }

    return false;
}

static bool splitFindCookieValue(const char *headers, const char *name, char *out, size_t out_cap)
{
    char cookie[1024];
    if (! splitFindHeaderValue(headers, "Cookie", cookie, sizeof(cookie)))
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

static size_t splitPathPartLen(const char *path)
{
    const char *q = strchr(path, '?');
    return q == NULL ? strlen(path) : (size_t) (q - path);
}

static bool splitPathTemplateMatches(const char *templ, const char *path)
{
    size_t ti   = 0;
    size_t pi   = 0;
    size_t tlen = splitPathPartLen(templ);
    size_t plen = splitPathPartLen(path);

    while (ti < tlen)
    {
        if (ti + 4 <= tlen && strncmp(templ + ti, "{id}", 4) == 0)
        {
            ti += 4;
        }
        else if (ti + 11 <= tlen && strncmp(templ + ti, "{direction}", 11) == 0)
        {
            ti += 11;
        }
        else if (ti + 7 <= tlen && strncmp(templ + ti, "{cache}", 7) == 0)
        {
            ti += 7;
        }
        else if (ti + 7 <= tlen && strncmp(templ + ti, "{token}", 7) == 0)
        {
            ti += 7;
        }
        else
        {
            if (pi >= plen || templ[ti] != path[pi])
            {
                return false;
            }
            ++ti;
            ++pi;
            continue;
        }

        size_t literal_start = ti;
        while (ti < tlen && strncmp(templ + ti, "{id}", 4) != 0 && strncmp(templ + ti, "{direction}", 11) != 0 &&
               strncmp(templ + ti, "{cache}", 7) != 0 && strncmp(templ + ti, "{token}", 7) != 0)
        {
            ++ti;
        }
        size_t literal_len = ti - literal_start;
        if (literal_len == 0)
        {
            if (ti >= tlen)
            {
                pi = plen;
            }
            continue;
        }

        bool found = false;
        while (pi + literal_len <= plen)
        {
            if (strncmp(path + pi, templ + literal_start, literal_len) == 0)
            {
                found = true;
                break;
            }
            ++pi;
        }
        if (! found)
        {
            return false;
        }
    }

    return pi == plen;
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

static bool splitExtractPathVar(const char *templ, const char *path, const char *token, char *out, size_t out_cap)
{
    const char *pos = strstr(templ, token);
    if (pos == NULL)
    {
        return false;
    }

    size_t prefix_len = (size_t) (pos - templ);
    if (strncmp(templ, path, prefix_len) != 0)
    {
        return false;
    }

    const char *value_start      = path + prefix_len;
    const char *suffix           = pos + strlen(token);
    size_t      suffix_len       = splitPathPartLen(suffix);
    const char *next_placeholder = strstr(suffix, "{");
    if (next_placeholder != NULL && (size_t) (next_placeholder - suffix) < suffix_len)
    {
        suffix_len = (size_t) (next_placeholder - suffix);
    }

    const char *path_end  = path + splitPathPartLen(path);
    const char *value_end = path_end;
    if (suffix_len > 0)
    {
        const char *found = NULL;
        for (const char *p = value_start; p + suffix_len <= path_end; ++p)
        {
            if (strncmp(p, suffix, suffix_len) == 0)
            {
                found = p;
                break;
            }
        }
        if (found == NULL)
        {
            return false;
        }
        value_end = found;
    }

    size_t value_len = (size_t) (value_end - value_start);
    if (value_len == 0)
    {
        return false;
    }
    value_len = min(value_len, out_cap - 1U);
    memoryCopy(out, value_start, value_len);
    out[value_len] = '\0';
    return true;
}

static bool splitParseRequest(const char *headers, httpserver_split_request_t *info)
{
    *info = (httpserver_split_request_t) {0};

    char *tmp      = stringDuplicate(headers);
    char *line_end = strstr(tmp, "\r\n");
    if (line_end == NULL)
    {
        memoryFree(tmp);
        return false;
    }
    *line_end = '\0';

    if (sscanf(tmp, "%31s %2047s HTTP/%*d.%*d", info->method, info->path) != 2)
    {
        memoryFree(tmp);
        return false;
    }
    memoryFree(tmp);

    splitFindHeaderValue(headers, "Host", info->host, sizeof(info->host));

    char value[256];
    if (splitFindHeaderValue(headers, "Transfer-Encoding", value, sizeof(value)) &&
        stringAsciiCaseContainsToken(value, "chunked"))
    {
        info->transfer_chunked = true;
    }

    if (splitFindHeaderValue(headers, "Content-Length", value, sizeof(value)))
    {
        if (! splitParseContentLength(value, &info->content_length))
        {
            return false;
        }
        info->has_content_length = true;
    }

    return ! (info->transfer_chunked && info->has_content_length);
}

static bool splitExtractPlacedValue(httpserver_split_placement_t placement, const char *name, const char *path,
                                    const char *headers, const char *path_template, const char *path_token, char *out,
                                    size_t out_cap)
{
    switch (placement)
    {
    case kHttpServerSplitPlacementQuery:
        return splitQueryValue(path, name, out, out_cap);
    case kHttpServerSplitPlacementHeader:
        return splitFindHeaderValue(headers, name, out, out_cap);
    case kHttpServerSplitPlacementCookie:
        return splitFindCookieValue(headers, name, out, out_cap);
    case kHttpServerSplitPlacementPath:
        return splitExtractPathVar(path_template, path, path_token, out, out_cap);
    }
    return false;
}

static httpserver_split_role_t splitDetermineRole(httpserver_tstate_t *ts, const httpserver_split_request_t *info,
                                                  const char *headers)
{
    char direction[128];
    if (ts->split_direction_placement == kHttpServerSplitPlacementPath)
    {
        if (splitExtractPathVar(ts->split_upload_path, info->path, "{direction}", direction, sizeof(direction)) &&
            stringAsciiCaseEquals(direction, ts->split_upload_value))
        {
            return kHttpServerSplitRoleUpload;
        }
        if (splitExtractPathVar(ts->split_download_path, info->path, "{direction}", direction, sizeof(direction)) &&
            stringAsciiCaseEquals(direction, ts->split_download_value))
        {
            return kHttpServerSplitRoleDownload;
        }
    }
    else if (splitExtractPlacedValue(ts->split_direction_placement,
                                     ts->split_direction_name,
                                     info->path,
                                     headers,
                                     ts->split_upload_path,
                                     "{direction}",
                                     direction,
                                     sizeof(direction)))
    {
        if (stringAsciiCaseEquals(direction, ts->split_upload_value))
        {
            return kHttpServerSplitRoleUpload;
        }
        if (stringAsciiCaseEquals(direction, ts->split_download_value))
        {
            return kHttpServerSplitRoleDownload;
        }
    }

    bool upload_match = stringAsciiCaseEquals(info->method, ts->split_upload_method) &&
                        splitPathTemplateMatches(ts->split_upload_path, info->path);
    bool download_match = stringAsciiCaseEquals(info->method, ts->split_download_method) &&
                          splitPathTemplateMatches(ts->split_download_path, info->path);
    if (upload_match && ! download_match)
    {
        return kHttpServerSplitRoleUpload;
    }
    if (download_match && ! upload_match)
    {
        return kHttpServerSplitRoleDownload;
    }
    return kHttpServerSplitRoleUnknown;
}

static bool splitValidateRequest(tunnel_t *t, line_t *l, const httpserver_split_request_t *info, const char *headers,
                                 httpserver_split_role_t role, hash_t *hash_out)
{
    httpserver_tstate_t *ts = tunnelGetState(t);
    const char *method = role == kHttpServerSplitRoleDownload ? ts->split_download_method : ts->split_upload_method;
    const char *path_template = role == kHttpServerSplitRoleDownload ? ts->split_download_path : ts->split_upload_path;

    if (! stringAsciiCaseEquals(info->method, method) || ! splitPathTemplateMatches(path_template, info->path))
    {
        LOGW("HttpServer: split HTTP/1.1 request mismatch method_bytes=%zu path_bytes=%zu",
             httpserverLogTextBytes(info->method),
             httpserverLogTextBytes(info->path));
        return false;
    }

    if (! httpserverAuthorityMatchesExpectedHost(ts->expected_host, info->host))
    {
        LOGW("HttpServer: split HTTP/1.1 host mismatch expected_bytes=%zu got_bytes=%zu",
             httpserverLogTextBytes(ts->expected_host),
             httpserverLogTextBytes(info->host));
        return false;
    }

    if (ts->split_token != NULL)
    {
        char token[256];
        if (! splitExtractPlacedValue(ts->split_token_placement,
                                      ts->split_token_name,
                                      info->path,
                                      headers,
                                      path_template,
                                      "{token}",
                                      token,
                                      sizeof(token)) ||
            stringCompare(token, ts->split_token) != 0)
        {
            LOGW("HttpServer: split HTTP/1.1 token mismatch");
            return false;
        }
    }

    char id[256];
    if (! splitExtractPlacedValue(
            ts->split_id_placement, ts->split_id_name, info->path, headers, path_template, "{id}", id, sizeof(id)))
    {
        LOGW("HttpServer: split HTTP/1.1 request has no pairing identifier");
        return false;
    }

    *hash_out = calcHashBytes(id, strlen(id));
    discard l;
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

static bool splitPipeCurrentLineToWorker(tunnel_t *t, line_t *l, httpserver_lstate_t *ls, wid_t target_wid)
{
    sbuf_t *raw = bufferstreamFullRead(&ls->in_stream);
    if (raw == NULL)
    {
        return false;
    }

    /* Header detection may finish in the first receive slice of a larger
     * delivery. Detach every later byte before destroying this worker's state.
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
    httpserverLinestateDestroy(ls);

    const bool piped = pipeTo(t, l, target_wid);
    if (piped)
    {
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
    if (! piped)
        tunnelPrevDownStreamFinish(t, l);
    return true;
}

static void splitRemoveFromMaps(tunnel_t *t, httpserver_lstate_t *ls)
{
    httpserver_tstate_t *ts = tunnelGetState(t);
    if (ls->split_hash == 0)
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
    httpserverLinestateDestroy(ls);
    if (send_down_finish)
    {
        tunnelPrevDownStreamFinish(t, l);
    }
}

static void splitCloseMain(tunnel_t *t, line_t *main_line, bool send_next_finish)
{
    httpserver_lstate_t *main_ls = lineGetState(main_line, t);

    lineRef(main_line);
    splitDetachLine(t, main_line, main_ls);
    httpserverLinestateDestroy(main_ls);
    if (send_next_finish)
    {
        tunnelNextUpStreamFinish(t, main_line);
    }
    lineDestroy(main_line);
    lineUnref(main_line);
}

static void splitRunPendingClose(struct list_head *pending, wloop_t *loop)
{
    while (! list_empty(pending))
    {
        if (loop != NULL && UNLIKELY(! wloopNormalDispatchAllowed(loop)))
            break;

        httpserver_lstate_t *ls = list_first_entry(pending, httpserver_lstate_t, split_entry);
        tunnel_t            *t  = ls->tunnel;
        line_t              *l  = ls->line;
        assert(lineIsAlive(l) && ls->split_close != kHttpServerSplitCloseNone);
        if (ls->line_role == kHttpServerLineService)
        {
            httpserverServiceClose(t, l, true);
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
            httpserverFinishResponse(t, l);
            if (lineIsAlive(l) && ls->line == l)
                httpserverResumeInput(t, l);
            lineUnref(l);
            continue;
        }
        if (ls->split_role == kHttpServerSplitRoleMain)
        {
            splitCloseMain(t, l, true);
            continue;
        }

        lineRef(l);
        if (ls->split_close == kHttpServerSplitCloseResponse && ! ls->h1_response_headers_sent &&
            httpserverTransportSendHttp1ResponseHeaders(t, l))
        {
            ls->h1_response_headers_sent = true;
        }
        if (lineIsAlive(l) && ls->line == l && ls->split_role == kHttpServerSplitRoleDownload &&
            ls->h1_response_headers_sent && ! ls->fin_sent)
        {
            ls->fin_sent = true;
            discard httpserverTransportSendHttp1FinalChunk(t, l);
        }
        if (lineIsAlive(l) && ls->line == l)
        {
            splitCloseTransport(t, l, true);
        }
        lineUnref(l);
    }
}

static void splitCloseDeferred(void *userdata)
{
    httpserver_split_worker_t *worker = userdata;
    struct list_head           pending;
    list_init(&pending);
    list_splice_init(&worker->pending_close, &pending);
    splitRunPendingClose(&pending, getCurrentWorkerLoop());
    /* Stop must see older entries before any appended during this drain. */
    list_splice_init(&pending, &worker->pending_close);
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
            httpserverServiceClose(t, ls->line, true);
            continue;
        }
        httpserverQueueClose(t, ls->split_download_line, kHttpServerSplitCloseFinish);
        httpserverQueueClose(t, ls->split_upload_line, kHttpServerSplitCloseFinish);
        httpserverQueueClose(t, ls->line, kHttpServerSplitCloseFinish);
    }
    splitRunPendingClose(&worker->pending_close, NULL);
}

static bool splitPair(tunnel_t *t, line_t *upload_line, line_t *download_line)
{
    httpserver_lstate_t *uls = lineGetState(upload_line, t);
    httpserver_lstate_t *dls = lineGetState(download_line, t);
    const wid_t          wid = lineGetWID(upload_line);
    httpserver_tstate_t *ts  = tunnelGetState(t);
    assert(lineIsOnCurrentWorker(upload_line) && lineGetWID(download_line) == wid && wid < ts->split_worker_count);
    httpserver_split_worker_t *worker = &ts->split_workers[wid];
    if (worker->stopping || ! wloopNormalDispatchAllowed(getWorkerLoop(wid)))
    {
        return false;
    }

    line_t *main_line = lineCreate(tunnelchainGetLinePools(tunnelGetChain(t)), wid);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(main_line), IP_PROTO_TCP);
    httpserver_lstate_t *mls       = lineGetState(main_line, t);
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

    /* Pairing may run from the download while the upload has buffered bytes.
     * Init and the first body output can inject more upload input, which must
     * queue behind that retained prefix rather than start a recursive drain. */
    const bool own_receive_guard = ! uls->receive.draining;
    uls->receive.draining        = true;

    if (! lineCallWithRef(main_line, tunnelNextUpStreamInit, t))
    {
        return false;
    }

    if (lineIsAlive(download_line) && dls->split_main_line == main_line && dls->prev_paused)
    {
        dls->prev_paused = false;
        if (! lineCallWithRef(main_line, tunnelNextUpStreamPause, t))
            return false;
    }

    // Init or Pause can re-enter and close both transports. Callers hold a reference to the waiting peer, so
    // both allocations remain present here, but their line states may already have been destroyed.
    if (! lineIsAlive(upload_line) || ! lineIsAlive(download_line) || uls->line != upload_line ||
        dls->line != download_line)
    {
        return false;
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
        if (info->transfer_chunked)
        {
            ls->h1_body_mode      = kHttpServerH1BodyChunked;
            ls->chunk_decoder     = (http_chunk_decoder_t) {0};
        }
        else if (info->has_content_length)
        {
            ls->h1_body_mode      = kHttpServerH1BodyContentLen;
            ls->h1_body_remaining = info->content_length;
        }
        else
        {
            ls->h1_body_mode        = kHttpServerH1BodyNone;
            ls->h1_request_finished = true;
        }
        return;
    }

    ls->split_download_line = l;
    ls->h1_body_mode        = kHttpServerH1BodyNone;
    ls->h1_request_finished = true;
}

static bool splitInsertOrPairUpload(tunnel_t *t, line_t *l, size_t header_end, const httpserver_split_request_t *info,
                                    hash_t hash)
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
        if (dls->split_role != kHttpServerSplitRoleDownload || download_line == NULL || ! lineIsAlive(download_line))
        {
            hmap_httpserver_split_t_erase_at(&ts->split_download_map, it);
            goto insert_upload;
        }
        wid_t download_wid = lineGetWID(download_line);
        if (download_wid != lineGetWID(l))
        {
            splitUnlockMaps(ts);
            return splitPipeCurrentLineToWorker(t, l, ls, download_wid);
        }
        hmap_httpserver_split_t_erase_at(&ts->split_download_map, it);
        // splitPair() re-enters the chain and can close this peer down to its last reference. A
        // reference keeps the allocation readable for the liveness check below instead of letting
        // it return to the pool, but does not claim that the line remains alive.
        lineRef(download_line);
        splitApplyParsedHeader(l, ls, header_end, info, kHttpServerSplitRoleUpload, hash);
        splitUnlockMaps(ts);
        bool ok = splitPair(t, l, download_line);
        if (! ok && lineIsAlive(download_line) && dls->line == download_line &&
            dls->split_close == kHttpServerSplitCloseNone)
        {
            splitCloseTransport(t, download_line, true);
        }
        lineUnref(download_line);
        return ok;
    }

insert_upload:
    splitApplyParsedHeader(l, ls, header_end, info, kHttpServerSplitRoleUpload, hash);
    bool inserted = hmap_httpserver_split_t_insert(&ts->split_upload_map, hash, ls).inserted;
    splitUnlockMaps(ts);
    if (! inserted)
    {
        LOGW("HttpServer: duplicate split upload request closed");
        return false;
    }
    return true;
}

static bool splitInsertOrPairDownload(tunnel_t *t, line_t *l, size_t header_end, const httpserver_split_request_t *info,
                                      hash_t hash)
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
        if (uls->split_role != kHttpServerSplitRoleUpload || upload_line == NULL || ! lineIsAlive(upload_line))
        {
            hmap_httpserver_split_t_erase_at(&ts->split_upload_map, it);
            goto insert_download;
        }
        wid_t upload_wid = lineGetWID(upload_line);
        if (upload_wid != lineGetWID(l))
        {
            splitUnlockMaps(ts);
            return splitPipeCurrentLineToWorker(t, l, ls, upload_wid);
        }
        hmap_httpserver_split_t_erase_at(&ts->split_upload_map, it);
        // splitPair() re-enters the chain and can close this peer down to its last reference. A
        // reference keeps the allocation readable for the liveness check below instead of letting
        // it return to the pool, but does not claim that the line remains alive.
        lineRef(upload_line);
        splitApplyParsedHeader(l, ls, header_end, info, kHttpServerSplitRoleDownload, hash);
        splitUnlockMaps(ts);
        bool ok = splitPair(t, upload_line, l);
        if (! ok && lineIsAlive(upload_line) && uls->line == upload_line &&
            uls->split_close == kHttpServerSplitCloseNone)
        {
            splitCloseTransport(t, upload_line, true);
        }
        lineUnref(upload_line);
        return ok;
    }

insert_download:
    splitApplyParsedHeader(l, ls, header_end, info, kHttpServerSplitRoleDownload, hash);
    bool inserted = hmap_httpserver_split_t_insert(&ts->split_download_map, hash, ls).inserted;
    splitUnlockMaps(ts);
    if (! inserted)
    {
        LOGW("HttpServer: duplicate split download request closed");
        return false;
    }
    if (! ls->h1_response_headers_sent)
    {
        if (! httpserverTransportSendHttp1ResponseHeaders(t, l))
        {
            return false;
        }
        ls->h1_response_headers_sent = true;
    }
    return true;
}

static bool splitHandleHeaders(tunnel_t *t, line_t *l, httpserver_lstate_t *ls)
{
    if (ls->h1_headers_parsed)
    {
        return true;
    }

    size_t     header_end = 0;
    const bool complete   = bufferstreamFindDoubleCRLF(&ls->in_stream, &header_end);
    if ((complete ? header_end : bufferstreamGetLength(&ls->in_stream)) > kHttpServerMaxHeaderBytes)
    {
        LOGE("HttpServer: split HTTP/1.1 request header exceeded maximum size");
        return false;
    }
    if (! complete)
    {
        return true;
    }

    char *header_text = memoryAllocate(header_end + 1);
    bufferstreamCopyBytesAt(&ls->in_stream, 0, (uint8_t *) header_text, header_end);
    header_text[header_end] = '\0';

    httpserver_split_request_t info;
    if (! splitParseRequest(header_text, &info))
    {
        LOGE("HttpServer: invalid split HTTP/1.1 request headers");
        memoryFree(header_text);
        return false;
    }

    httpserver_split_role_t role = splitDetermineRole(tunnelGetState(t), &info, header_text);
    if (role != kHttpServerSplitRoleUpload && role != kHttpServerSplitRoleDownload)
    {
        LOGW("HttpServer: split HTTP/1.1 request direction is unknown");
        memoryFree(header_text);
        return false;
    }

    hash_t hash = 0;
    if (! splitValidateRequest(t, l, &info, header_text, role, &hash))
    {
        memoryFree(header_text);
        return false;
    }

    if (role == kHttpServerSplitRoleDownload &&
        (info.transfer_chunked || (info.has_content_length && info.content_length > 0)))
    {
        LOGW("HttpServer: split download request must not carry a body");
        memoryFree(header_text);
        return false;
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
    httpserver_lstate_t *ls = lineGetState(l, t);
    httpserverLinestateInitialize(ls, t, l);
    ls->runtime_proto = kHttpServerRuntimeHttp1;
    ls->split_role    = kHttpServerSplitRoleUnknown;
}

void httpserverSplitProcessUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    httpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->split_close != kHttpServerSplitCloseNone)
    {
        lineReuseBuffer(l, buf);
        return;
    }
    lineRef(l);

    if (ls->h1_request_finished)
    {
        httpserver_tstate_t *ts = tunnelGetState(t);
        if (ts->verbose && ! ls->h1_trailing_bytes_logged)
        {
            LOGD("HttpServer: ignoring trailing bytes on a completed split HTTP/1.1 request");
            ls->h1_trailing_bytes_logged = true;
        }
        lineReuseBuffer(l, buf);
        lineUnref(l);
        return;
    }

    size_t         capacity;
    const uint64_t total = (uint64_t) bufferstreamGetLength(&ls->in_stream) + sbufGetLength(buf);
    if (! sbufTryComputeCapacity(total, bufferpoolGetLargeBufferPadding(lineGetBufferPool(l)), &capacity))
    {
        lineReuseBuffer(l, buf);
        splitCloseFromTransport(t, l, true);
        lineUnref(l);
        return;
    }
    bufferstreamPush(&ls->in_stream, buf);

    bool ok = splitHandleHeaders(t, l, ls);
    if (ok && lineIsAlive(l) && ls->split_close == kHttpServerSplitCloseNone && ls->h1_headers_parsed &&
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

    if (! ok && lineIsAlive(l) && ls->line == l)
    {
        splitCloseFromTransport(t, l, true);
    }

    lineUnref(l);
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
    if (download_line == NULL || ! lineIsAlive(download_line))
    {
        lineReuseBuffer(l, buf);
        return;
    }

    lineRef(l);
    lineRef(download_line);
    httpserver_lstate_t *dls = lineGetState(download_line, t);
    if (! dls->h1_response_headers_sent)
    {
        if (! httpserverTransportSendHttp1ResponseHeaders(t, download_line))
        {
            lineReuseBuffer(l, buf);
            if (lineIsAlive(download_line))
            {
                splitCloseFromTransport(t, download_line, true);
            }
            lineUnref(download_line);
            lineUnref(l);
            return;
        }
        dls->h1_response_headers_sent = true;
    }

    if (! httpserverTransportSendHttp1ChunkedPayload(t, download_line, buf))
    {
        if (lineIsAlive(download_line))
        {
            splitCloseFromTransport(t, download_line, true);
        }
        lineUnref(download_line);
        lineUnref(l);
        return;
    }
    lineUnref(download_line);
    lineUnref(l);
}

static void splitFinishService(tunnel_t *t, line_t *l, bool notify_service)
{
    httpserver_lstate_t *mls = lineGetState(l, t);

    /* A final response write can synchronously close the borrowed download.
     * Settle the owned main before that transport can call back into it. */
    httpserverQueueClose(t, mls->split_download_line, kHttpServerSplitCloseResponse);
    httpserverQueueClose(t, mls->split_upload_line, kHttpServerSplitCloseFinish);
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

void httpserverSplitUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    httpserverTunnelUpStreamPayload(t, l, buf);
}

void httpserverSplitRejectInput(tunnel_t *t, line_t *l)
{
    splitCloseFromTransport(t, l, true);
}
