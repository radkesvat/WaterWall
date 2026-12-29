#include "structure.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"
#include "tunnel_stream.h"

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

static halfduplexserver_pending_decision_t pendingClaim(halfduplexserver_tstate_t *ts, halfduplexserver_lstate_t *ls,
                                                        bool is_upload)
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

    hmap_cons_t_iter opposite = hmap_cons_t_find(opposite_map, ls->pair_id);
    if (opposite.ref != hmap_cons_t_end(opposite_map).ref)
    {
        halfduplexserver_lstate_t                *peer      = opposite.ref->second;
        const bool                                detached  = peer->state == kHalfDuplexUploadDetached;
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

    if (hmap_cons_t_insert(own_map, ls->pair_id, ls).inserted)
    {
        decision.result = kHalfDuplexServerPendingInserted;
        ls->state       = is_upload ? kHalfDuplexUploadWaiting : kHalfDuplexDownloadWaiting;
    }
    mutexUnlock(&ts->pending_line_maps_mutex);
    return decision;
}

#ifdef WW_HALFDUPLEXSERVER_RENDEZVOUS_TEST_SEAM
halfduplexserver_pending_decision_t halfduplexserverTestPendingClaim(halfduplexserver_tstate_t *ts,
                                                                     halfduplexserver_lstate_t *ls, bool is_upload)
{
    return pendingClaim(ts, ls, is_upload);
}
#endif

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
    ls->state                           = kHalfDuplexTransportMigrated;
    discard pipeReplayUpstreamInput(t, l, stream);
}

static void pairTransports(tunnel_t *owner, halfduplexserver_lstate_t *upload, halfduplexserver_lstate_t *download)
{
    halfduplexserver_lstate_t *service;
    if (upload->state == kHalfDuplexUploadDetached)
    {
        const uint64_t deadline  = upload->close_drain.deadline_ms;
        const bool     remaining = closeDrainTimeRemaining(&upload->close_drain) != 0;
        buffer_queue_t detached  = upload->detached;
        closeDrainEnd(&upload->close_drain);
        memoryFree(container_of(upload, halfduplexserver_detached_upload_t, entry));
        if (! remaining)
        {
            LOGW("HalfDuplexServer: detached upload timed out with %zu undelivered upload bytes",
                 bufferqueueGetLength(&detached));
            bufferqueueDestroy(&detached);
            tunnelCloseFrom(download->ingress_tunnel, download->download_line);
            return;
        }
        service           = halfduplexserverCreateService(owner, download);
        service->detached = detached;
        halfduplexserverBeginServiceClose(owner, service->main_line, deadline);
    }
    else
    {
        service                = halfduplexserverCreateService(owner, download);
        service->upload_line   = upload->upload_line;
        service->upload_tunnel = upload->ingress_tunnel;
        upload->state          = kHalfDuplexUploadPaired;
        upload->main_line      = service->main_line;

        // Keep the accepted intro suffix ahead of writes during service Init.
        // The ingress's WW input owns both until handoff or upload Finish.
        service->initial_bytes = tunnelInputBytes(service->upload_tunnel, service->upload_line, true);
        tunnelSetInputDrainable(service->upload_tunnel, service->upload_line, true, true);
    }
    tunnelNextUpstreamInit(owner, service->main_line);
    halfduplexserverBindService(service);
    halfduplexserverScheduleStartup(owner, service->main_line);
}

static void handleIntro(tunnel_t *t, line_t *l, stream_input_t *stream, tunnel_t *owner, halfduplexserver_lstate_t *ls)
{
    if (streamAvailable(stream) < kHLFDIntroSize)
        return;
    const uint8_t *intro = streamPeek(stream, kHLFDIntroSize);
    if (! intro)
        return;
    const uint8_t command = intro[kHLFDCommandOffset];
    if (command != kHLFDCmdUpload && command != kHLFDCmdDownload)
    {
        tunnelCloseFrom(t, l);
        return;
    }
    const bool is_upload = command == kHLFDCmdUpload;
    memoryCopy(ls->pair_id.bytes, intro + kHLFDPairIdOffset, sizeof(ls->pair_id.bytes));
    if (is_upload)
        ls->upload_line = l;
    else
        ls->download_line = l;

    const halfduplexserver_pending_decision_t decision = pendingClaim(tunnelGetState(owner), ls, is_upload);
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
    if (decision.peer->state != kHalfDuplexUploadDetached)
    {
        line_t *peer = is_upload ? decision.peer->download_line : decision.peer->upload_line;
        if (! tunnelDispatchAdmitCallback(peer, decision.peer->ingress_tunnel))
        {
            // The claim already removed the peer's table entry.
            decision.peer->state = kHalfDuplexTransportFinishPending;
            tunnelFailLine(t, l);
            return;
        }
    }
    if (is_upload)
        pairTransports(owner, ls, decision.peer);
    else
        pairTransports(owner, decision.peer, ls);
}

input_result_t halfduplexserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    tunnel_t                  *owner = halfduplexserverOwner(t);
    halfduplexserver_lstate_t *ls    = lineGetState(l, t);
    switch (ls->state)
    {
    case kHalfDuplexAwaitingIntro:
    case kHalfDuplexUploadWaiting: {
        stream_input_t *stream = inputStream(input);
        streamDiscardEmpty(stream);
        if (ls->state == kHalfDuplexAwaitingIntro)
            handleIntro(t, l, stream, owner, ls);
        else
            checkWaitingLimit(t, l, stream);
        break;
    }
    case kHalfDuplexUploadPaired: {
        line_t                    *main    = ls->main_line;
        halfduplexserver_lstate_t *service = lineGetState(main, owner);
        if (! service->startup_active && ! tunnelConsumerPaused(owner, main, true) &&
            ! tunnelPayloadShouldYield(main, true) && tunnelStreamItemFits(input))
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
    case kHalfDuplexDownloadPaired:
    case kHalfDuplexDownloadWaiting:
    case kHalfDuplexTransportMigrated:
    case kHalfDuplexTransportFinishPending:
        inputDrop(input);
        break;
    case kHalfDuplexService:
    case kHalfDuplexServiceFinishPending:
    case kHalfDuplexUploadDetached:
        assert(false); // Services and detached rendezvous entries have no upstream input.
        break;
    }
    return kInputReady;
}
