#include "structure.h"
#include "tunnel_dispatch.h"

#include "loggers/network_logger.h"

static void checkWaitingLimit(tunnel_t *t, line_t *l, halfduplexserver_lstate_t *ls)
{
    if (sbufGetLength(ls->buffering) >= halfduplexserverWaitingLimit(l))
    {
        LOGW("HalfDuplexServer: closing unpaired upload: waiting buffer limit reached "
             "(buffered_bytes=%zu, effective_limit_bytes=%" PRIu64 ")",
             sbufGetLength(ls->buffering),
             halfduplexserverWaitingLimit(l));
        tunnelCloseFrom(t, l);
    }
}

static sbuf_t *handleBuffering(line_t *l, halfduplexserver_lstate_t *ls, sbuf_t *buf)
{
    if (ls->buffering)
    {
        buf           = sbufAppendMerge(lineGetBufferPool(l), ls->buffering, buf);
        ls->buffering = NULL;
    }

    if (sbufGetLength(buf) < kHLFDIntroSize)
    {
        ls->buffering = buf;
        return NULL;
    }

    return buf;
}

static bool extractPairIdAndSetupConnection(line_t *l, halfduplexserver_lstate_t *ls, const sbuf_t *buf,
                                            bool *is_upload, halfduplex_pair_id_t *pair_id)
{
    assert(! sbufIsSplice(buf));
    const uint8_t *intro   = sbufGetRawPtr(buf);
    const uint8_t  command = intro[kHLFDCommandOffset];
    if (command != kHLFDCmdUpload && command != kHLFDCmdDownload)
    {
        return false;
    }

    *is_upload = command == kHLFDCmdUpload;
    memoryCopy(pair_id->bytes, intro + kHLFDPairIdOffset, sizeof(pair_id->bytes));
    ls->pair_id = *pair_id;

    if (*is_upload)
    {
        ls->upload_line   = l;
        ls->upload_tunnel = ls->ingress_tunnel;
    }
    else
    {
        ls->download_line   = l;
        ls->download_tunnel = ls->ingress_tunnel;
    }

    return true;
}

static halfduplexserver_pending_decision_t pendingClaim(halfduplexserver_tstate_t *ts, halfduplexserver_lstate_t *ls,
                                                        halfduplex_pair_id_t pair_id, bool is_upload, sbuf_t *buf)
{
    hmap_cons_t *const opposite_map = is_upload ? &ts->download_line_map : &ts->upload_line_map;
    hmap_cons_t *const own_map      = is_upload ? &ts->upload_line_map : &ts->download_line_map;
    line_t *const      current_line = is_upload ? ls->upload_line : ls->download_line;

    halfduplexserver_pending_decision_t decision = {
        .result = kHalfDuplexServerPendingDuplicate, .peer = NULL, .target_wid = kInvalidWID};

#ifdef WW_HALFDUPLEXSERVER_RENDEZVOUS_TEST_SEAM
    halfduplexserverPendingBeforeLockTestSeam(is_upload);
#endif
    mutexLock(&ts->pending_line_maps_mutex);

    hmap_cons_t_iter opposite = hmap_cons_t_find(opposite_map, pair_id);
    if (opposite.ref != hmap_cons_t_end(opposite_map).ref)
    {
        halfduplexserver_lstate_t                *peer      = opposite.ref->second;
        const bool                                detached  = peer->state == kCsUploadDetached;
        line_t *const                             peer_line = is_upload ? peer->download_line : peer->upload_line;
        const halfduplexserver_detached_upload_t *upload =
            detached ? container_of(peer, halfduplexserver_detached_upload_t, entry) : NULL;
        decision.target_wid = detached ? upload->worker : lineGetWID(peer_line);
        if (decision.target_wid == lineGetWID(current_line))
        {
            hmap_cons_t_erase_at(opposite_map, opposite);
            if (detached)
            {
                --ts->detached_count;
                ts->detached_charge -= upload->charge;
            }
            decision.peer   = peer;
            decision.result = kHalfDuplexServerPendingMatchedLocal;
        }
        else
        {
            decision.result = kHalfDuplexServerPendingMatchedRemote;
        }
        mutexUnlock(&ts->pending_line_maps_mutex);
        return decision;
    }

#ifdef WW_HALFDUPLEXSERVER_RENDEZVOUS_TEST_SEAM
    halfduplexserverPendingMissTestSeam(is_upload);
#endif

    if (is_upload)
    {
        ls->buffering = buf;
    }
    decision.result = hmap_cons_t_insert(own_map, pair_id, ls).inserted ? kHalfDuplexServerPendingInserted
                                                                        : kHalfDuplexServerPendingDuplicate;
    if (decision.result == kHalfDuplexServerPendingInserted)
        ls->state = is_upload ? kCsUploadInTable : kCsDownloadInTable;
    mutexUnlock(&ts->pending_line_maps_mutex);
    return decision;
}

#ifdef WW_HALFDUPLEXSERVER_RENDEZVOUS_TEST_SEAM
halfduplexserver_pending_decision_t halfduplexserverTestPendingClaim(halfduplexserver_tstate_t *ts,
                                                                     halfduplexserver_lstate_t *ls,
                                                                     halfduplex_pair_id_t pair_id, bool is_upload,
                                                                     sbuf_t *buf)
{
    return pendingClaim(ts, ls, pair_id, is_upload, buf);
}
#endif

static line_t *createAndInitializeMainLine(tunnel_t *t, line_t *upload_line, line_t *download_line,
                                           halfduplexserver_lstate_t *upload_ls, halfduplexserver_lstate_t *download_ls)
{
    line_t *main_line = lineCreateForTunnel(t, lineGetWID(upload_line));
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(main_line), IP_PROTO_TCP);

    upload_ls->main_line   = main_line;
    download_ls->main_line = main_line;

    halfduplexserver_lstate_t *ls_mainline = lineGetState(main_line, t);
    halfduplexserverLinestateInitialize(ls_mainline);

    ls_mainline->upload_line     = upload_line;
    ls_mainline->download_line   = download_line;
    ls_mainline->main_line       = main_line;
    ls_mainline->upload_tunnel   = upload_ls->ingress_tunnel;
    ls_mainline->download_tunnel = download_ls->ingress_tunnel;
    upload_ls->download_tunnel   = download_ls->ingress_tunnel;
    download_ls->upload_tunnel   = upload_ls->ingress_tunnel;

    return main_line;
}

static void initializeMainLineConnection(tunnel_t *t, line_t *main, sbuf_t *initial)
{
    halfduplexserver_lstate_t *ls       = lineGetState(main, t);
    halfduplexserverRegisterService(t, main);
    assert(! sbufIsSplice(initial));
    sbufShiftRight(initial, kHLFDIntroSize);
    ls->startup_pool    = lineGetBufferPool(main);
    ls->startup_initial = initial;
    if (sbufGetLength(initial) == 0)
    {
        ls->startup_initial = NULL;
        bufferpoolReuseBuffer(ls->startup_pool, initial);
    }
    bufferbudgetInit(
        &ls->startup_budget,
        (buffer_budget_cost_t) {.bytes = kHalfDuplexServerStartupBytes, .charge = kHalfDuplexServerStartupCharge});
    bufferqueueInitEmpty(&ls->startup_pending);
    bufferqueueAttachBudget(&ls->startup_pending, &ls->startup_budget);
    ls->startup_active                        = true;
    const halfduplexserver_lstate_t *download = lineGetState(ls->download_line, ls->download_tunnel);
    /* Both submissions wait behind this transport callback. Keep the
     * initial body on the service until it can observe feedback from Init. */
    tunnelNextUpstreamInit(t, main);
    if (download->transport_paused && tunnelCanSend(ls->download_tunnel, ls->download_line, false))
        tunnelNextUpstreamPause(t, main);
    halfduplexserverScheduleStartup(t, main);
}

static void handlePipeToWorker(tunnel_t *t, line_t *l, sbuf_t *buf, wid_t target_wid, halfduplexserver_lstate_t *ls)
{
    if (pipeTo(t, l, target_wid))
    {
        /* The local child remains attached for the wrapper's final Finish. */
        ls->upload_line = ls->download_line = NULL;
        ls->upload_tunnel = ls->download_tunnel = NULL;
        ls->state                               = kCsTransportMigrated;
        discard pipeReplayUpstreamPieces(t, l, buf);
        return;
    }

    lineReuseBuffer(l, buf);
    tunnelCloseFrom(t, l);
}

static void handleUploadConnectionFound(tunnel_t *t, line_t *l, sbuf_t *buf, halfduplexserver_lstate_t *ls,
                                        halfduplexserver_lstate_t *download_line_ls)
{
    line_t *download_line = download_line_ls->download_line;
    ls->download_line     = download_line;

    ls->state                     = kCsUploadDirect;
    download_line_ls->state       = kCsDownloadDirect;
    download_line_ls->upload_line = l;

    line_t *main_line = createAndInitializeMainLine(halfduplexserverOwner(t), l, download_line, ls, download_line_ls);

    initializeMainLineConnection(halfduplexserverOwner(t), main_line, buf);
}

static void handleDuplicateUploadConnection(tunnel_t *t, line_t *l, halfduplexserver_lstate_t *ls)
{
    LOGW("HalfDuplexServer: duplicate upload connection closed");
    lineReuseBuffer(l, ls->buffering);
    ls->buffering = NULL;
    tunnelCloseFrom(t, l);
}

static void handleDownloadConnectionFound(tunnel_t *t, line_t *l, sbuf_t *buf, halfduplexserver_lstate_t *ls,
                                          halfduplexserver_lstate_t *upload_line_ls)
{
    lineReuseBuffer(l, buf);

    if (upload_line_ls->state == kCsUploadDetached)
    {
        halfduplexserver_detached_upload_t *upload =
            container_of(upload_line_ls, halfduplexserver_detached_upload_t, entry);
        const uint64_t deadline  = upload_line_ls->close_drain.deadline_ms;
        const bool     remaining = closeDrainTimeRemaining(&upload_line_ls->close_drain) != 0;
        sbuf_t        *initial   = upload_line_ls->buffering;
        closeDrainEnd(&upload_line_ls->close_drain);
        memoryFree(upload);
        if (! remaining)
        {
            LOGW("HalfDuplexServer: detached upload timed out with %u undelivered upload bytes",
                 sbufGetLength(initial) - kHLFDIntroSize);
            lineReuseBuffer(l, initial);
            tunnelCloseFrom(t, l);
            return;
        }
        tunnel_t *owner = halfduplexserverOwner(t);
        line_t   *main  = lineCreateForTunnel(owner, lineGetWID(l));
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(main), IP_PROTO_TCP);
        halfduplexserver_lstate_t *service = lineGetState(main, owner);
        halfduplexserverLinestateInitialize(service);
        service->main_line       = main;
        service->download_line   = l;
        service->download_tunnel = t;
        ls->state                = kCsDownloadDirect;
        ls->main_line            = main;
        halfduplexserverBeginServiceClose(owner, main, deadline);
        initializeMainLineConnection(owner, main, initial);
        return;
    }

    ls->state                     = kCsDownloadDirect;
    line_t *upload_line           = upload_line_ls->upload_line;
    ls->upload_line               = upload_line;
    upload_line_ls->state         = kCsUploadDirect;
    upload_line_ls->download_line = l;

    line_t *main_line = createAndInitializeMainLine(halfduplexserverOwner(t), upload_line, l, upload_line_ls, ls);

    assert(upload_line_ls->buffering);
    sbuf_t *buf_upline        = upload_line_ls->buffering;
    upload_line_ls->buffering = NULL;

    initializeMainLineConnection(halfduplexserverOwner(t), main_line, buf_upline);
}

static void handleDuplicateDownloadConnection(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    lineReuseBuffer(l, buf);
    LOGW("HalfDuplexServer: duplicate download connection closed");
    tunnelCloseFrom(t, l);
}

static void handleUnknownState(tunnel_t *t, line_t *l, sbuf_t *buf, halfduplexserver_tstate_t *ts,
                               halfduplexserver_lstate_t *ls)
{
    buf = handleBuffering(l, ls, buf);
    if (! buf)
    {
        return;
    }

    bool                 is_upload;
    halfduplex_pair_id_t pair_id;
    if (! extractPairIdAndSetupConnection(l, ls, buf, &is_upload, &pair_id))
    {
        lineReuseBuffer(l, buf);
        tunnelCloseFrom(t, l);
        return;
    }

    const halfduplexserver_pending_decision_t decision = pendingClaim(ts, ls, pair_id, is_upload, buf);
    switch (decision.result)
    {
    case kHalfDuplexServerPendingInserted:
        if (! is_upload)
        {
            lineReuseBuffer(l, buf);
        }
        else
        {
            checkWaitingLimit(t, l, ls);
        }
        return;

    case kHalfDuplexServerPendingDuplicate:
        if (is_upload)
        {
            handleDuplicateUploadConnection(t, l, ls);
        }
        else
        {
            handleDuplicateDownloadConnection(t, l, buf);
        }
        return;

    case kHalfDuplexServerPendingMatchedRemote:
        handlePipeToWorker(t, l, buf, decision.target_wid, ls);
        return;

    case kHalfDuplexServerPendingMatchedLocal:
        if (decision.peer->state != kCsUploadDetached)
        {
            line_t *peer = is_upload ? decision.peer->download_line : decision.peer->upload_line;
            if (! tunnelDispatchAdmitCallback(peer, decision.peer->ingress_tunnel))
            {
                // The claim already removed the peer's table entry. Its
                // cleanup still owns any retained introduction and body.
                decision.peer->state = kCsTransportFinishPending;
                lineReuseBuffer(l, buf);
                tunnelFailLine(t, l);
                return;
            }
        }
        if (is_upload)
        {
            handleUploadConnectionFound(t, l, buf, ls, decision.peer);
        }
        else
        {
            handleDownloadConnectionFound(t, l, buf, ls, decision.peer);
        }
        return;
    }

    assert(false);
}

static void handleUploadInTable(tunnel_t *t, line_t *l, sbuf_t *buf, halfduplexserver_lstate_t *ls)
{
    assert(ls->buffering != NULL);
    ls->buffering = sbufAppendMerge(lineGetBufferPool(l), ls->buffering, buf);

    checkWaitingLimit(t, l, ls);
}

void halfduplexserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tunnel_t                  *owner = halfduplexserverOwner(t);
    halfduplexserver_tstate_t *ts    = tunnelGetState(owner);
    halfduplexserver_lstate_t *ls    = lineGetState(l, t);

    // Only setup parses or retains bytes. Direct paths preserve the wrapper;
    // download-only input is discarded without materialization.
    if (ls->state == kCsUnkown || ls->state == kCsUploadInTable)
    {
        /* A source that stops later may flush the last intro before
         * Finish. Pairing now could publish a service after its owner
         * drained, with no remaining turn to run Init or replay. */
        if (UNLIKELY(wloopIsQuiescing(getCurrentWorkerLoop())))
        {
            lineReuseBuffer(l, buf);
            return;
        }
        buffer_pool_t *pool    = lineGetBufferPool(l);
        const uint16_t padding = bufferpoolGetLargeBufferPadding(pool);
        assert(ls->buffering == NULL || ! sbufIsSplice(ls->buffering));
        const uint64_t retained = ls->buffering ? sbufGetLength(ls->buffering) : 0;
        const uint64_t total    = retained + sbufGetLength(buf);
        size_t         capacity;
        if (! sbufTryComputeCapacity(total, padding, &capacity))
            goto setup_failure;

        if (sbufIsSplice(buf))
        {
            /* The combined size above already proves this input's padded geometry. */
            buf = sbufEnsureOrdinary(pool, buf);
        }
        // Reserve before the ordinary merge, including full onward padding.
        if (ls->buffering != NULL &&
            (total > sbufGetWritableCapacity(ls->buffering) || sbufGetHeadroom(ls->buffering) < padding))
        {
            sbuf_t *merged = bufferpoolGetBestFit(pool, total, padding);
            sbufConcatNoCheck(merged, ls->buffering);
            bufferpoolReuseBuffer(pool, ls->buffering);
            ls->buffering = merged;
        }
    }

    switch (ls->state)
    {
    case kCsUnkown:
        handleUnknownState(t, l, buf, ts, ls);
        break;

    case kCsUploadInTable:
        handleUploadInTable(t, l, buf, ls);
        break;

    case kCsUploadDirect:
        if (LIKELY(ls->main_line != NULL))
        {
            line_t                    *main    = ls->main_line;
            halfduplexserver_lstate_t *main_ls = lineGetState(main, owner);
            if (main_ls->startup_active || main_ls->next_paused)
            {
                main_ls->startup_active = true;
                sbuf_t *ordinary        = sbufTryEnsureOrdinary(lineGetBufferPool(l), buf);
                if (ordinary == NULL)
                {
                    lineReuseBuffer(l, buf);
                    halfduplexserverCloseGroup(t, main, NULL, "startup upload rejected");
                    return;
                }
                buf = ordinary;
                if (! bufferqueueTryPushBack(&main_ls->startup_pending, &buf))
                {
                    const buffer_budget_cost_t usage           = bufferbudgetGetUsage(&main_ls->startup_budget);
                    const buffer_budget_cost_t limits          = bufferbudgetGetLimits(&main_ls->startup_budget);
                    const size_t               incoming_bytes  = sbufGetLength(buf);
                    const size_t               incoming_charge = sbufGetQueueCharge(buf);
                    LOGW("HalfDuplexServer: closing pair: startup queue refused: %s "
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
                    halfduplexserverCloseGroup(t, main, NULL, "startup upload rejected");
                    return;
                }
                halfduplexserverScheduleStartup(owner, main);
                // The first retained delivery owns a local producer hold.
                // A ready in-process source could otherwise send its entire
                // stream before the worker gets a chance to replay startup.
                tunnelBlockUpstreamPayload(t, l);
                if (! main_ls->source_paused)
                {
                    main_ls->source_paused = true;
                    tunnelPrevDownstreamPause(t, l);
                }
                return;
            }
            tunnelNextUpstreamPayload(owner, main, buf);
        }
        else
        {
            lineReuseBuffer(l, buf);
        }
        break;

    case kCsDownloadDirect:
    case kCsDownloadInTable:
    case kCsTransportMigrated:
    case kCsTransportFinishPending:
        lineReuseBuffer(l, buf);
        break;
    case kCsService:
    case kCsServiceFinishPending:
    case kCsUploadDetached:
        assert(false); // Detached rendezvous entries have no associated line.
        break;
    }
    return;

setup_failure:
    lineReuseBuffer(l, buf);
    tunnelCloseFrom(t, l);
}
