/*
 * Covers: CONNECT upload and control admission with the Payload budget full.
 * Setup: Included by http_proxy_client_lifecycle_test.c using its connected endpoints.
 * CTest: Shared header; see the including suite for execution.
 */
typedef enum
{
    kInlineReply,
    kOverflowPayload,
    kQueuedFinish,
    kOverflowReply,
    kQueuedReply,
    kQueuedPause,
    kQueuedResume
} full_queue_case_t;

static unsigned full_cleanups[3], full_aborts, other_uploads;
static bool     full_resume;

static void fullCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    require(l == line, "cleanup on unrelated line");
    ++full_cleanups[t == prev ? 0 : t == proxy ? 1 : 2];
    full_aborts += reason == kLineCleanupAbort;
    if (t == proxy)
        hpcDestroyState(t, l, reason);
}

static void fullReversal(tunnel_t *t, line_t *l)
{
    if (full_resume)
        tunnelReleaseDownstreamInput(t, l);
    else
        tunnelHoldPressure(t, l, false);
    require(lineCanStartWork(l, t) && lineRunnableEventCount(l) == 0 &&
                lineQueuedCost(l, true).charge == kLinePayloadLimit,
            "pressure reversal was refused or charged against parked uploads");
}

static void fullRead(void *userdata)
{
    tunnelPrevDownstreamPayload(next, line, userdata);
    require(((hpc_lstate_t *) lineGetState(line, proxy))->accepted && writes == 1 &&
                lineQueuedCost(line, true).charge == kLinePayloadLimit && ! lineQueuedCost(line, false).charge,
            "eligible header-only reply consumed budget or replayed inside the read");
}

static void fullReadAndClose(void *userdata)
{
    fullRead(userdata);
    const size_t uploads = lineQueuedPayloadCount(line, true);
    tunnelCloseFrom(prev, line);
    require(lineHasCloseDeadline(line) && line->backlog_count == uploads + 1 &&
                lineQueuedCost(line, true).charge == kLinePayloadLimit,
            "Finish could not follow a full replay queue");
}

static void unrelatedInit(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
}

static input_result_t unrelatedUpload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    ++other_uploads;
    lineReuseBuffer(l, buf);
    return kInputReady;
}

static void fullQueue(void)
{
    testCaseSet("CONNECT exact shared queue charge, overflow and ordered release");
    tunnel_t *source = tunnelCreate(NULL, 0, 0), *sink = tunnelCreate(NULL, 0, 0);
    sink->fnInitU    = unrelatedInit;
    sink->fnPayloadU = unrelatedUpload;
    tunnelBind(source, sink);
    tunnel_t       *other_path[] = {source, sink};
    tunnel_chain_t *other_chain  = twfChainCreate(other_path, ARRAY_SIZE(other_path), false);
    line_t         *other        = twfObservedLine(source);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(other), IP_PROTO_TCP);
    tunnelNextUpstreamInit(source, other);
    for (unsigned which = kInlineReply; which <= kQueuedResume; ++which)
    {
        openLine(connect_settings);
        prev->onLineCleanup = proxy->onLineCleanup = next->onLineCleanup = fullCleanup;
        full_cleanups[0] = full_cleanups[1] = full_cleanups[2] = full_aborts = 0;
        upload_count_t                  count                                = {0};
        const tunnel_payload_delivery_t trace    = {.context = &count, .commit = commitUpload, .settle = settleUpload};
        static const char               header[] = "HTTP/1.1 200 OK\r\n\r\n";
        sbuf_t                         *reply    = input(header, sizeof(header) - 1);
        /* Reserve one complete data record only in the case where the
         * queued 200 must fit. A parked Finish uses its own control space. */
        const size_t records = 2048 - (which == kQueuedReply);
        const size_t limit =
            kLinePayloadLimit - (which == kQueuedReply ? tunnelQueuedEventSize() + sbufGetQueueCharge(reply) : 0);
        const size_t overhead  = sizeof(sbuf_t) + kSbufAllocationAlignment + 64;
        size_t       remaining = limit - records * (tunnelQueuedEventSize() + overhead);
        for (size_t i = 0; i < records; ++i)
        {
            const size_t capacity = (remaining / (records - i)) & ~(size_t) kCpuLineCacheSizeMin1;
            sbuf_t      *small    = sbufCreateWithPadding(capacity, 64);
            remaining -= capacity;
            char byte = (char) ('a' + i % 26);
            sbufAppendBytesInPlace(small, &byte, 1);
            require(tunnelSubmitPayload(prev, line, true, small, NULL, &trace) == kTunnelPayloadQueued,
                    "in-budget upload refused");
        }
        require(! remaining && lineQueuedCost(line, true).charge == limit && ! lineQueuedCost(line, false).charge &&
                    ! lineRunnableEventCount(line) && writes == 1 && count.entered == 0,
                "parked uploads mischarged or runnable before acceptance");
        switch ((full_queue_case_t) which)
        {
        case kOverflowPayload:
            sendText(false, "x");
            break;
        case kQueuedPause:
        case kQueuedResume:
        case kInlineReply:
        case kQueuedFinish:
            if (which == kQueuedPause || which == kQueuedResume)
            {
                full_resume = which == kQueuedResume;
                if (full_resume)
                    tunnelHoldPressure(prev, line, false);
                prev->fnEstD = fullReversal;
                tunnelPrevDownstreamEst(proxy, line);
                require(! lineRunnableEventCount(line) && ! tunnelConsumerPaused(next, line, false),
                        "download pressure blocked the CONNECT reply");
            }
            wloopInvokeNormalCallback(getWorkerLoop(0), which == kQueuedFinish ? fullReadAndClose : fullRead, reply);
            reply = NULL;
            break;
        case kOverflowReply:
        case kQueuedReply:
            sourceClose();
            require(lineIsAlive(line) && lineHasCloseDeadline(line) && ! lineRunnableEventCount(line) &&
                        line->backlog_count == records + 1 && lineQueuedCost(line, true).charge == limit,
                    "orderly Finish did not park independently behind blocked uploads");
            /* A parked Finish at the proxy forces the 200 to queue. */
            require(tunnelSubmitPayload(next, line, false, reply, NULL, NULL) ==
                        (which == kQueuedReply ? kTunnelPayloadQueued : kTunnelPayloadRefused),
                    "queued 200 did not require a complete Payload reservation");
            reply = NULL;
            break;
        }
        if (reply)
            lineReuseBuffer(line, reply);
        settleClient();
        if (which != kOverflowPayload && which != kOverflowReply)
        {
            const char *body = strstr(sent, "\r\n\r\n");
            require(body && stringLength(body + 4) == records && count.delivered == records &&
                        count.entered == records && ! count.canceled && writes == records + 1,
                    "upload replay lost a grant or byte");
            for (size_t i = 0; i < records; ++i)
                require(body[4 + i] == (char) ('a' + i % 26), "upload replay reordered bytes");
            require((lineIsAlive(line) ? tunnelConsumerPaused(next, line, false) : false) == (which == kQueuedPause),
                    "saved download pressure was lost or replayed twice");
            if (which == kInlineReply || which == kQueuedPause || which == kQueuedResume)
                sourceClose();
            require(! lineIsAlive(line) && ! full_aborts && finishes == 1 && ! previous_finishes,
                    "clean replay did not end in a single ordered Finish");
        }
        else
            require(! lineIsAlive(line) && line->aborting && full_aborts >= 2 && ! count.entered && ! count.delivered &&
                        count.canceled == records && ! finishes && ! previous_finishes && writes == 1,
                    "overflow missed Abort, delivered after refusal or leaked a grant");
        require(full_cleanups[0] == 1 && full_cleanups[1] == 1 && full_cleanups[2] == 1 &&
                    ! lineQueuedCost(line, true).charge && ! lineQueuedCost(line, false).charge,
                "full queue cleanup retained a participant or charge");
        tunnelNextUpstreamPayload(source, other, input("x", 1));
        require(other_uploads == which + 1, "unrelated line lost progress");
        closeLine();
    }
    tunnelCloseFrom(source, other);
    twfReleaseObservedLine(other);
    twfChainDestroy(other_chain);
    tunnelDestroy(source);
    tunnelDestroy(sink);
}

static void connectReadPressure(void)
{
    testCaseSet("CONNECT consumes replies under downstream read pressure");
    for (unsigned outcome = 0; outcome < 3; ++outcome)
    {
        openLine(connect_settings);
        sendText(false, "upload");
        tunnelHoldDownstreamInput(prev, line);
        require(! tunnelConsumerPaused(next, line, false) && ! tunnelInputHeld(proxy, line, false),
                "saved Pause blocked CONNECT reads");
        if (outcome == 1)
        {
            tunnelReleaseDownstreamInput(prev, line);
        }
        if (outcome == 2)
            sourceClose();
        sendText(true, "HTTP/1.1 200 OK\r\n\r\nbanner");
        require(writes == 2 && strstr(sent, "\r\n\r\nupload") &&
                    tunnelConsumerPaused(next, line, false) == (outcome == 0),
                "CONNECT lost uploads or applied obsolete read pressure");
        if (! outcome)
        {
            require(! received_length && tunnelReceiverPayloadPending(prev, line, false),
                    "coalesced banner bypassed the downstream gate");
            tunnelReleaseDownstreamInput(prev, line);
            settleClient();
            require(! tunnelConsumerPaused(next, line, false), "download producer did not restart");
        }
        require(outcome == 2 ? ! lineIsAlive(line) && ! received_length && finishes == 1
                             : ! stringCompare(received, "banner"),
                "banner lost, repeated or delivered to a closed source");
        closeLine();
    }
}
