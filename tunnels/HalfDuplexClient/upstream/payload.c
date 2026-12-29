#include "../../Internals/paired_streams.h"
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

static input_result_t pump(halfduplexclient_pair_t *pair, input_t *input);

// Inline application input and its scoped decisions already have admission.
// A transport or loop wake can arrive with Finish parked on the application.
static void resumePump(void *userdata)
{
    halfduplexclient_pair_t *pair = userdata;
    if (! pair->main)
    {
        discard pump(pair, NULL);
        return;
    }
    if (! tunnelDispatchAdmitCallback(pair->main, pair->tunnel))
        return;
    if (tunnelInputAwaitingResume(pair->tunnel, pair->main, true))
        tunnelResumeInput(pair->tunnel, pair->main, true);
    else if (! halfduplexclientTransportPaused(pair))
        tunnelReleaseUpstreamInput(pair->tunnel, pair->main);
}

// A retained upload must observe feedback from each earlier handoff,
// including the final one before source release or transport close.
static input_result_t pump(halfduplexclient_pair_t *pair, input_t *input)
{
    tunnel_t                *t    = pair->tunnel;
    // The pair is registered until EndPair, which cancels this wake.
    // Replies on each member and all sibling events wait for our return.
    const bool closing   = pair->main == NULL;
    assert(closing == (input == NULL));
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
            return kInputBlocked;
        }
        // Both children can report pressure or immediate rejection.
        // Leave the application's blocked input out of this dependency.
        line_t *pending = pair->download != NULL && tunnelDeliveryPending(pair->download, true) ? pair->download
                          : pair->upload != NULL && tunnelDeliveryPending(pair->upload, true)   ? pair->upload
                                                                                                : NULL;
        if (pending != NULL)
        {
            const bool waiting = tunnelNotifyDelivery(t, pending, true, false);
            discard    waiting; // The pair is inventoried through worker Stop.
            return kInputBlocked;
        }
        // A live pair also depends on the other child's pressure.
        if (! closing && halfduplexclientTransportPaused(pair))
        {
            halfduplexclientBindPair(pair);
            return kInputBlocked;
        }
        if (closing ? ! pair->detached_upload : ! inputHasItem(input))
        {
            if (closing && pair->upload != NULL)
            {
                line_t *upload = pair->upload;
                pair->upload   = NULL;
                tunnelCloseFrom(t, upload);
                if (pair->download == NULL)
                    halfduplexclientEndPair(pair, NULL);
            }
            else if (! closing)
                tunnelReleaseUpstreamInput(t, pair->main);
            break;
        }
        const bool download = pair->intro_phase == kHalfDuplexIntroPending;
        // The live download intro is a single control handoff with a
        // delivery grant. A detached drain waits on its exact output.
        if ((! download || closing) && pairedWaitWritable(t, download ? pair->download : pair->upload, true))
            return kInputBlocked;

        // After the download intro is delivered, a detached upload can
        // continue even while the download endpoint is finishing that write.
        const bool need_download = ! closing || pair->intro_phase < kHalfDuplexDownloadIntroDelivered;
        if (! tunnelCanSend(t, pair->upload, true) || (need_download && ! tunnelCanSend(t, pair->download, true)))
        {
            halfduplexclientEndPair(pair, "transport withdrew before upload submission");
            return kInputReady;
        }
        if (download)
        {
            // Keep the entire first upload charged while the download waits.
            const tunnel_payload_delivery_t grant = {.context = pair, .commit = acceptIntro, .settle = settleIntro};
            ++pair->refs;
            bytes += kHLFDIntroSize;
            if (tunnelSubmitPayload(t, pair->download, true, makeDownloadIntro(pair), NULL, &grant) ==
                kTunnelPayloadRefused)
                return kInputBlocked;
        }
        else
        {
            assert(pair->intro_phase >= kHalfDuplexDownloadIntroDelivered);
            sbuf_t *buf;
            if (closing)
                buf = tunnelTakeStreamPiece(pair->upload, &pair->detached_upload);
            // A whole item needs only the intro's actual headroom. Range
            // extraction would first restore the entire pool reservation.
            else if (! inputLength(input) || tunnelStreamItemFits(input))
                buf = inputTake(input);
            else
                buf = streamTakeBytes(inputStream(input), MIN_SIZE(inputLength(input), kTunnelPayloadHandoffBytes));
            if (! buf)
                return kInputReady;
            if (pair->intro_phase == kHalfDuplexDownloadIntroDelivered)
                buf = frameUploadIntro(pair, buf);
            bytes += sbufGetLength(buf);
            if (tunnelSubmitPayload(t, pair->upload, true, buf, NULL, NULL) == kTunnelPayloadRefused)
            {
                halfduplexclientEndPair(pair, "upload delivery refused");
                return kInputReady;
            }
        }
    }
    return kInputReady;
}

static bool waitingForTransport(halfduplexclient_pair_t *pair)
{
    return (pair->upload && tunnelNotifyPending(pair->tunnel, pair->upload, true, kNotifyDelivery | kNotifyWritable)) ||
           (pair->download &&
            tunnelNotifyPending(pair->tunnel, pair->download, true, kNotifyDelivery | kNotifyWritable));
}

void halfduplexclientProgress(tunnel_t *t, line_t *line)
{
    halfduplexclient_pair_t *pair = halfduplexclientGetPair(t, line);
    if (tunnelNotified(t, line, true, kNotifyPressure) ||
        tunnelNotified(t, line, false, kNotifyPressure | kNotifyCapacity))
        halfduplexclientBindPair(pair);
    if (tunnelNotified(t, line, true, kNotifyDelivery | kNotifyWritable) && ! tunnelWakePending(&pair->wake))
        resumePump(pair);
}

void halfduplexclientSchedulePump(halfduplexclient_pair_t *pair)
{
    // Quiescence can cancel/refuse a wake. Stop still owns every pair.
    if (! tunnelWakePending(&pair->wake) && ! waitingForTransport(pair))
    {
        line_t    *owner     = pair->main ? pair->main : pair->upload;
        const bool scheduled = tunnelDefer(pair->tunnel, owner, &pair->wake, kTunnelWakeOrdinary, resumePump, pair);
        discard    scheduled;
    }
}

input_result_t halfduplexclientTunnelUpstreamPayload(tunnel_t *t, line_t *main, input_t *input)
{
    halfduplexclient_pair_t *pair = halfduplexclientGetPair(t, main);
    if (pair->ending || ! pair->upload)
    {
        if (inputHasItem(input))
            inputDrop(input);
        return kInputReady;
    }
    if (inputIsRetry(input) || pair->intro_phase != kHalfDuplexBothIntrosPrepared ||
        tunnelInputReleasing(t, main, true) || halfduplexclientTransportPaused(pair) || ! tunnelStreamItemFits(input))
    {
        // The entire first body, even an empty one, stays in WW until
        // actual download delivery and both transports' feedback.
        if (waitingForTransport(pair) || tunnelWakePending(&pair->wake))
            return kInputBlocked;
        return pump(pair, input);
    }
    if (tunnelSubmitPayload(t, pair->upload, true, inputTake(input), NULL, NULL) == kTunnelPayloadRefused)
        halfduplexclientEndPair(pair, "upload delivery refused");
    return kInputReady;
}
