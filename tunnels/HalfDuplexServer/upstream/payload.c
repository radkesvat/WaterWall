#include "structure.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"

#include "loggers/network_logger.h"

static void checkWaitingLimit(tunnel_t *t, line_t *l, stream_input_t *stream)
{
    // Match an available peer first. The rendezvous limit includes the
    // validated introduction even after consuming its bytes.
    const uint64_t bytes = kHLFDIntroSize + (uint64_t) streamAvailable(stream);
    if (bytes >= halfduplexserverWaitingLimit(l))
    {
        LOGW("HalfDuplexServer: closing unpaired upload: waiting buffer limit reached "
             "(buffered_bytes=%" PRIu64 ", effective_limit_bytes=%" PRIu64 ")",
             bytes,
             halfduplexserverWaitingLimit(l));
        tunnelCloseFrom(t, l);
    }
}

static bool extractPairIdAndSetupConnection(line_t *l, halfduplexserver_lstate_t *ls, const uint8_t *intro,
                                            bool *is_upload, halfduplex_pair_id_t *pair_id)
{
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
                                                        halfduplex_pair_id_t pair_id, bool is_upload)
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
                                                                     halfduplex_pair_id_t pair_id, bool is_upload)
{
    return pendingClaim(ts, ls, pair_id, is_upload);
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

static void initializeMainLineConnection(tunnel_t *t, line_t *main)
{
    halfduplexserver_lstate_t *ls = lineGetState(main, t);
    halfduplexserverRegisterService(t, main);
    // Keep the accepted intro suffix ahead of writes during service Init.
    // The ingress's WW input owns both until handoff or upload Finish.
    if (ls->upload_line)
    {
        ls->initial_bytes = tunnelInputBytes(ls->upload_tunnel, ls->upload_line, true);
        tunnelSetInputDrainable(ls->upload_tunnel, ls->upload_line, true, true);
    }
    ls->startup_active = true;
    tunnelNextUpstreamInit(t, main);
    halfduplexserverBindService(ls);
    halfduplexserverScheduleStartup(t, main);
}

static void handlePipeToWorker(tunnel_t *t, line_t *l, stream_input_t *stream, wid_t target_wid,
                               halfduplexserver_lstate_t *ls)
{
    if (! pipeTo(t, l, target_wid))
    {
        tunnelCloseFrom(t, l);
        return;
    }
    /* The wrapper owns later data. Submit this complete intro and its
     * suffix first, before returning from the current input callback. */
    ls->upload_line = ls->download_line = NULL;
    ls->upload_tunnel = ls->download_tunnel = NULL;
    ls->state                               = kCsTransportMigrated;
    discard pipeReplayUpstreamInput(t, l, stream);
}

static void handleUploadConnectionFound(tunnel_t *t, line_t *l, halfduplexserver_lstate_t *ls,
                                        halfduplexserver_lstate_t *download_line_ls)
{
    line_t *download_line = download_line_ls->download_line;
    ls->download_line     = download_line;

    ls->state                     = kCsUploadDirect;
    download_line_ls->state       = kCsDownloadDirect;
    download_line_ls->upload_line = l;

    line_t *main_line = createAndInitializeMainLine(halfduplexserverOwner(t), l, download_line, ls, download_line_ls);

    initializeMainLineConnection(halfduplexserverOwner(t), main_line);
}

static void handleDownloadConnectionFound(tunnel_t *t, line_t *l, halfduplexserver_lstate_t *ls,
                                          halfduplexserver_lstate_t *upload_line_ls)
{
    if (upload_line_ls->state == kCsUploadDetached)
    {
        halfduplexserver_detached_upload_t *upload =
            container_of(upload_line_ls, halfduplexserver_detached_upload_t, entry);
        const uint64_t deadline  = upload_line_ls->close_drain.deadline_ms;
        const bool     remaining = closeDrainTimeRemaining(&upload_line_ls->close_drain) != 0;
        buffer_queue_t detached  = upload_line_ls->detached;
        closeDrainEnd(&upload_line_ls->close_drain);
        memoryFree(upload);
        if (! remaining)
        {
            LOGW("HalfDuplexServer: detached upload timed out with %zu undelivered upload bytes",
                 bufferqueueGetLength(&detached));
            bufferqueueDestroy(&detached);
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
        service->detached = detached;
        initializeMainLineConnection(owner, main);
        return;
    }

    ls->state                     = kCsDownloadDirect;
    line_t *upload_line           = upload_line_ls->upload_line;
    ls->upload_line               = upload_line;
    upload_line_ls->state         = kCsUploadDirect;
    upload_line_ls->download_line = l;

    line_t *main_line = createAndInitializeMainLine(halfduplexserverOwner(t), upload_line, l, upload_line_ls, ls);

    initializeMainLineConnection(halfduplexserverOwner(t), main_line);
}

static void handleUnknownState(tunnel_t *t, line_t *l, stream_input_t *stream, halfduplexserver_tstate_t *ts,
                               halfduplexserver_lstate_t *ls)
{
    if (streamAvailable(stream) < kHLFDIntroSize)
        return;
    const uint8_t *intro = streamPeek(stream, kHLFDIntroSize);
    if (! intro)
        return;
    bool                 is_upload;
    halfduplex_pair_id_t pair_id;
    if (! extractPairIdAndSetupConnection(l, ls, intro, &is_upload, &pair_id))
    {
        tunnelCloseFrom(t, l);
        return;
    }

    const halfduplexserver_pending_decision_t decision = pendingClaim(ts, ls, pair_id, is_upload);
    if (decision.result == kHalfDuplexServerPendingMatchedRemote)
    {
        handlePipeToWorker(t, l, stream, decision.target_wid, ls);
        return;
    }
    if (decision.result == kHalfDuplexServerPendingDuplicate)
    {
        LOGW("HalfDuplexServer: duplicate %s connection closed", is_upload ? "upload" : "download");
        tunnelCloseFrom(t, l);
        return;
    }
    streamConsume(stream, is_upload ? kHLFDIntroSize : streamAvailable(stream));
    if (decision.result == kHalfDuplexServerPendingInserted)
    {
        if (is_upload)
        {
            tunnelSetInputDrainable(t, l, true, true);
            checkWaitingLimit(t, l, stream);
        }
        return;
    }
    assert(decision.result == kHalfDuplexServerPendingMatchedLocal);
    if (decision.peer->state != kCsUploadDetached)
    {
        line_t *peer = is_upload ? decision.peer->download_line : decision.peer->upload_line;
        if (! tunnelDispatchAdmitCallback(peer, decision.peer->ingress_tunnel))
        {
            // The claim already removed the peer's table entry.
            decision.peer->state = kCsTransportFinishPending;
            tunnelFailLine(t, l);
            return;
        }
    }
    if (is_upload)
        handleUploadConnectionFound(t, l, ls, decision.peer);
    else
        handleDownloadConnectionFound(t, l, ls, decision.peer);
}

input_result_t halfduplexserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    tunnel_t                  *owner = halfduplexserverOwner(t);
    halfduplexserver_lstate_t *ls    = lineGetState(l, t);
    switch (ls->state)
    {
    case kCsUnkown:
    case kCsUploadInTable: {
        // An owner can flush after the peer inventory has drained.
        stream_input_t *stream = inputStream(input);
        streamDiscardEmpty(stream);
        if (UNLIKELY(wloopIsQuiescing(getCurrentWorkerLoop())))
        {
            if (streamAvailable(stream))
                streamConsume(stream, streamAvailable(stream));
            break;
        }
        if (ls->state == kCsUnkown)
            handleUnknownState(t, l, stream, tunnelGetState(owner), ls);
        else
            checkWaitingLimit(t, l, stream);
        break;
    }
    case kCsUploadDirect: {
        line_t                    *main    = ls->main_line;
        halfduplexserver_lstate_t *service = lineGetState(main, owner);
        if (! service->startup_active && ! tunnelConsumerPaused(owner, main, true) &&
            inputLength(input) <= kTunnelPayloadHandoffBytes && inputCharge(input) <= 2U * kTunnelPayloadHandoffBytes)
        {
            tunnelNextUpstreamPayload(owner, main, inputTake(input));
            break;
        }
        streamDiscardEmpty(inputStream(input));
        service->startup_active = true;
        // The first extra arrival closes this gate. The service reopens
        // it after its Init, every earlier body and consumer feedback.
        tunnelHoldUpstreamInput(t, l);
        halfduplexserverScheduleStartup(owner, main);
        break;
    }
    case kCsDownloadDirect:
    case kCsDownloadInTable:
    case kCsTransportMigrated:
    case kCsTransportFinishPending:
        inputDrop(input);
        break;
    case kCsService:
    case kCsServiceFinishPending:
    case kCsUploadDetached:
        assert(false); // Services and detached rendezvous entries have no upstream input.
        break;
    }
    return kInputReady;
}
