#include "loggers/network_logger.h"
#include "structure.h"
#include "tunnel_dispatch.h"
#include "tunnel_stream.h"

static sbuf_t *makeDownloadIntro(halfduplexclient_pair_t *pair)
{
    assert(pair->intro_phase == kHalfDuplexIntroPending);
    buffer_pool_t *pool  = lineGetBufferPool(pair->download);
    sbuf_t        *intro = bufferpoolGetBestFit(pool, kHLFDIntroSize, bufferpoolGetLargeBufferPadding(pool));
    PUT_BE64(pair->pair_id, fastRand64());
    PUT_BE64(pair->pair_id + kHLFDPairIdSize / 2, fastRand64());
    uint8_t *wire = sbufGetMutablePtr(intro);
    wire[0]       = kHLFDCmdDownload;
    memoryCopy(wire + kHLFDPairIdOffset, pair->pair_id, kHLFDPairIdSize);
    sbufSetLength(intro, kHLFDIntroSize);
    pair->intro_phase = kHalfDuplexDownloadIntroPrepared;
    return intro;
}

static sbuf_t *frameUploadIntro(halfduplexclient_pair_t *pair, sbuf_t *input)
{
    assert(pair->intro_phase == kHalfDuplexDownloadIntroDelivered);
    assert(tunnelGetNode(pair->tunnel)->required_padding_left >= kHLFDIntroSize);
    sbuf_t *framed = input;
    if (! sbufIsSplice(input) && sbufGetHeadroom(input) >= kHLFDIntroSize)
        sbufShiftLeft(framed, kHLFDIntroSize);
    else
    {
        buffer_pool_t *pool    = lineGetBufferPool(pair->upload);
        const uint16_t padding = bufferpoolGetLargeBufferPadding(pool);
        const size_t   length  = sbufGetLength(input);
        // Both paths supply at most one handoff plus a resident splice prefix.
        assert(length <= kTunnelPayloadHandoffBytes + UINT16_MAX);
        const size_t total = length + kHLFDIntroSize;
        framed             = bufferpoolGetBestFit(pool, total, padding);
        sbufSetLength(framed, kHLFDIntroSize);
        framed = sbufMoveRangeTo(pool, input, framed, length, total, padding);
        bufferpoolReuseBuffer(pool, input);
    }
    uint8_t *wire = sbufGetMutablePtr(framed);
    wire[0]       = kHLFDCmdUpload;
    memoryCopy(wire + kHLFDPairIdOffset, pair->pair_id, kHLFDPairIdSize);
    pair->intro_phase = kHalfDuplexBothIntrosPrepared;
    return framed;
}

static delivery_result_t acceptIntro(void *context)
{
    const halfduplexclient_pair_t *pair = context;
    return pair->ending ? kDeliveryFailLine : kDeliveryAccept;
}

static void settleIntro(void *context, bool delivered)
{
    halfduplexclient_pair_t *pair = context;
    if (! pair->ending)
    {
        if (delivered)
            pair->intro_phase = kHalfDuplexDownloadIntroDelivered;
        else
            halfduplexclientEndPair(pair, "download introduction canceled");
    }
    halfduplexclientReleasePair(pair);
}

static void pump(void *userdata);

// Inline application input and its scoped decisions already have admission.
// A transport or loop wake can arrive with Finish parked on the application.
static void resumePump(void *userdata)
{
    halfduplexclient_pair_t *pair = userdata;
    if (! pair->main || tunnelDispatchAdmitCallback(pair->main, pair->tunnel))
        pump(pair);
}

// A retained upload must observe feedback from each earlier handoff,
// including the final one before source Resume or transport close.
static void pump(void *userdata)
{
    halfduplexclient_pair_t *pair = userdata;
    tunnel_t                *t    = pair->tunnel;
    // The pair is registered until EndPair, which cancels this wake.
    // Replies on each member and all sibling events wait for our return.
    const bool closing   = pair->main == NULL;
    size_t     bytes     = 0;
    unsigned   remaining = 64;
    for (;;)
    {
        if (closing && closeDrainTimeRemaining(&pair->deadline) == 0)
        {
            halfduplexclientEndPair(pair, "close drain deadline ended");
            break;
        }
        if (remaining-- == 0 || bytes >= kTunnelPayloadHandoffBytes)
        {
            halfduplexclientSchedulePump(pair);
            return;
        }
        if (closing && pair->download != NULL && pair->download_read_paused)
        {
            pair->download_read_paused = false;
            tunnelNextUpstreamResume(t, pair->download);
            continue;
        }
        // Both children can report pressure or immediate rejection.
        // Leave the application's blocked input out of this dependency.
        line_t *pending = pair->download != NULL && tunnelDeliveryPending(pair->download, true) ? pair->download
                          : pair->upload != NULL && tunnelDeliveryPending(pair->upload, true)   ? pair->upload
                                                                                                : NULL;
        if (pending != NULL)
        {
            const bool waiting = tunnelAfterPayload(pending, true, &pair->delivery, resumePump, pair);
            discard    waiting; // The pair is inventoried through worker Stop.
            return;
        }
        if (bufferqueueGetEntryCount(&pair->pending) == 0)
        {
            if (closing && pair->upload != NULL)
            {
                line_t *upload = pair->upload;
                pair->upload   = NULL;
                tunnelCloseFrom(t, upload);
                if (pair->download == NULL)
                    halfduplexclientEndPair(pair, NULL);
            }
            else if (! closing && pair->source_pause_sent && ! pair->upload_paused && ! pair->download_paused)
            {
                tunnelUnblockUpstreamPayload(t, pair->main);
                if (tunnelReceiverPayloadPending(t, pair->main, true))
                {
                    if (pair->upload == NULL)
                    {
                        // Obsolete input drops without another transport
                        // handoff. Release pressure once it has settled.
                        const bool waiting = tunnelDecide(
                            t, pair->main, true, kTunnelDecisionInputDrained, false, &pair->delivery, pump, pair);
                        discard waiting;
                    }
                    return; // Live replay schedules its next write.
                }
                pair->source_pause_sent = false;
                tunnelPrevDownstreamResume(t, pair->main);
            }
            break;
        }
        const bool download = pair->intro_phase == kHalfDuplexIntroPending;
        if (closing ? (download ? pair->download_paused : pair->upload_paused)
                    : (pair->upload_paused || pair->download_paused))
            break;

        // After the download intro is delivered, a detached upload can
        // continue even while the download endpoint is finishing that write.
        const bool need_download = ! closing || pair->intro_phase < kHalfDuplexDownloadIntroDelivered;
        if (! tunnelCanSend(t, pair->upload, true) || (need_download && ! tunnelCanSend(t, pair->download, true)))
        {
            halfduplexclientEndPair(pair, "transport withdrew before upload submission");
            return;
        }
        if (download)
        {
            // Keep the entire first upload charged while the download waits.
            const tunnel_payload_delivery_t grant = {.context = pair, .commit = acceptIntro, .settle = settleIntro};
            ++pair->refs;
            bytes += kHLFDIntroSize;
            if (tunnelSubmitPayload(t, pair->download, true, makeDownloadIntro(pair), NULL, &grant) ==
                kTunnelPayloadRefused)
                return;
        }
        else
        {
            assert(pair->intro_phase >= kHalfDuplexDownloadIntroDelivered);
            sbuf_t *buf = tunnelPopStreamPiece(pair->upload, &pair->pending);
            if (pair->intro_phase == kHalfDuplexDownloadIntroDelivered)
                buf = frameUploadIntro(pair, buf);
            bytes += sbufGetLength(buf);
            if (tunnelSubmitPayload(t, pair->upload, true, buf, NULL, NULL) == kTunnelPayloadRefused)
            {
                halfduplexclientEndPair(pair, "upload delivery refused");
                return;
            }
        }
    }
}

void halfduplexclientSchedulePump(halfduplexclient_pair_t *pair)
{
    // Quiescence can cancel/refuse a wake. Stop still owns every pair.
    if (! wloopDeferPending(&pair->wake) && ! tunnelFeedbackPending(&pair->delivery))
        discard wloopDefer(getCurrentWorkerLoop(), &pair->wake, resumePump, pair);
}

void halfduplexclientTunnelUpstreamPayload(tunnel_t *t, line_t *main, sbuf_t *buf)
{
    halfduplexclient_pair_t *pair = halfduplexclientGetPair(t, main);
    if (pair->ending || pair->upload == NULL)
    {
        lineReuseBuffer(main, buf);
        return;
    }
    if (pair->source_pause_sent || pair->intro_phase != kHalfDuplexBothIntrosPrepared)
    {
        if (UNLIKELY(! bufferqueueTryPushBack(&pair->pending, &buf)))
        {
            LOGW("HalfDuplexClient: closing pair: pending upstream refused "
                 "(pending_bytes=%zu, incoming_bytes=%zu, byte_limit=%u, pending_charge_bytes=%zu, "
                 "incoming_charge_bytes=%zu, charge_limit_bytes=%u)",
                 bufferqueueGetLength(&pair->pending),
                 sbufGetLength(buf),
                 (unsigned) kHalfDuplexClientMaxPendingBytes,
                 bufferqueueGetCharge(&pair->pending),
                 sbufGetQueueCharge(buf),
                 (unsigned) kHalfDuplexClientMaxPendingCharge);
            lineReuseBuffer(main, buf);
            halfduplexclientEndPair(pair, "pending upload rejected");
            return;
        }
        tunnelBlockUpstreamPayload(t, main);
        if (! pair->source_pause_sent)
        {
            pair->source_pause_sent = true;
            tunnelPrevDownstreamPause(t, main);
        }
        // Never pop even a small first body until the download side has
        // accepted the introduction and reported any immediate rejection.
        if (! tunnelFeedbackPending(&pair->delivery) && ! wloopDeferPending(&pair->wake))
            pump(pair);
        return;
    }
    if (tunnelSubmitPayload(t, pair->upload, true, buf, NULL, NULL) == kTunnelPayloadRefused)
        halfduplexclientEndPair(pair, "upload delivery refused");
}
