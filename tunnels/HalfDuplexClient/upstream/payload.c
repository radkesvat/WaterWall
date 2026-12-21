#include "loggers/network_logger.h"
#include "structure.h"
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
    assert(pair->intro_phase == kHalfDuplexDownloadIntroPrepared);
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
        // Finish and local close unlink each member before retiring it.
        // Wait for feedback on all members still attached to this pair.
        if (remaining-- == 0 || bytes >= kTunnelPayloadHandoffBytes ||
            (pair->main != NULL && ! tunnelDispatchCanStartBatch(pair->main)) ||
            (pair->upload != NULL && ! tunnelDispatchCanStartBatch(pair->upload)) ||
            (pair->download != NULL && ! tunnelDispatchCanStartBatch(pair->download)))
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
        line_t *pending = pair->download != NULL && tunnelPayloadPending(pair->download, true) ? pair->download
                          : pair->upload != NULL && tunnelPayloadPending(pair->upload, true)   ? pair->upload
                                                                                               : NULL;
        if (pending != NULL)
        {
            const bool waiting = tunnelAfterPayload(pending, true, &pair->delivery, pump, pair);
            discard    waiting; // The pair is inventoried through worker Stop.
            break;
        }
        if (bufferqueueGetEntryCount(&pair->pending) == 0)
        {
            if (closing && pair->upload != NULL)
            {
                line_t *upload = pair->upload;
                pair->upload   = NULL;
                tunnelCloseFrom(t, upload, halfduplexclientCleanup);
                if (pair->download == NULL)
                    halfduplexclientEndPair(pair, NULL);
            }
            else if (! closing && pair->source_pause_sent && ! pair->upload_paused && ! pair->download_paused)
            {
                pair->source_pause_sent = false;
                tunnelPrevDownstreamResume(t, pair->main);
            }
            break;
        }
        const bool download = pair->intro_phase == kHalfDuplexIntroPending;
        if (closing ? (download ? pair->download_paused : pair->upload_paused)
                    : (pair->upload_paused || pair->download_paused))
            break;

        if (download)
        {
            // Keep the entire first upload charged while the download waits.
            bytes += kHLFDIntroSize;
            tunnelNextUpstreamPayload(t, pair->download, makeDownloadIntro(pair));
        }
        else
        {
            sbuf_t *buf = tunnelPopStreamPiece(pair->upload, true, &pair->pending);
            if (pair->intro_phase == kHalfDuplexDownloadIntroPrepared)
                buf = frameUploadIntro(pair, buf);
            bytes += sbufGetLength(buf);
            tunnelNextUpstreamPayload(t, pair->upload, buf);
        }
    }
}

void halfduplexclientSchedulePump(halfduplexclient_pair_t *pair)
{
    // Quiescence can cancel/refuse a wake. Stop still owns every pair.
    if (! wloopDeferPending(&pair->wake) && ! tunnelFeedbackPending(&pair->delivery))
        discard wloopDefer(getCurrentWorkerLoop(), &pair->wake, pump, pair);
}

void halfduplexclientTunnelUpstreamPayload(tunnel_t *t, line_t *main, sbuf_t *buf)
{
    halfduplexclient_pair_t *pair = halfduplexclientGetPair(t, main);
    if (pair->ending || pair->upload == NULL)
    {
        lineReuseBuffer(main, buf);
        return;
    }
    if (pair->source_pause_sent ||
        (pair->intro_phase == kHalfDuplexIntroPending && sbufGetLength(buf) > kTunnelPayloadHandoffBytes))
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
            halfduplexclientEndPair(pair, NULL);
            return;
        }
        if (! pair->source_pause_sent)
        {
            pair->source_pause_sent = true;
            tunnelPrevDownstreamPause(t, main);
            halfduplexclientSchedulePump(pair);
        }
        return;
    }
    if (pair->intro_phase == kHalfDuplexIntroPending)
    {
        // This admitted batch crosses lines. Both submissions queue before
        // either transport can call back. No future Est is required.
        sbuf_t *download = makeDownloadIntro(pair);
        buf              = frameUploadIntro(pair, buf);
        tunnelNextUpstreamPayload(t, pair->download, download);
    }
    tunnelNextUpstreamPayload(t, pair->upload, buf);
}
