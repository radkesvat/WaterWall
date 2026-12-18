#include "loggers/network_logger.h"
#include "structure.h"

static bool frameIntro(line_t *child, sbuf_t *input, sbuf_t **upload, sbuf_t **download)
{
    buffer_pool_t *pool    = lineGetBufferPool(child);
    const uint16_t padding = bufferpoolGetLargeBufferPadding(pool);
    uint32_t       length  = sbufGetLength(input);
    const uint64_t total   = (uint64_t) length + kHLFDIntroSize;
    const bool     reuse   = ! sbufIsSplice(input) && sbufGetHeadroom(input) >= kHLFDIntroSize;
    sbuf_t        *framed  = reuse ? input : bufferpoolTryGetBestFit(pool, total, padding);
    if (framed == NULL)
    {
        LOGW("HalfDuplexClient: closing pair: upload intro allocation geometry refused "
             "(payload_bytes=%u, intro_bytes=%u, requested_bytes=%" PRIu64 ")",
             length,
             (unsigned) kHLFDIntroSize,
             total);
        bufferpoolReuseBuffer(pool, input);
        return false;
    }

    sbuf_t *intro = bufferpoolGetBestFit(pool, kHLFDIntroSize, padding);
    uint8_t pair_id[kHLFDPairIdSize];
    PUT_BE64(pair_id, fastRand64());
    PUT_BE64(pair_id + kHLFDPairIdSize / 2, fastRand64());
    uint8_t *wire = sbufGetMutablePtr(intro);
    wire[0]       = kHLFDCmdDownload;
    memoryCopy(wire + kHLFDPairIdOffset, pair_id, kHLFDPairIdSize);
    sbufSetLength(intro, kHLFDIntroSize);
    if (reuse)
        sbufShiftLeft(framed, kHLFDIntroSize);
    wire    = sbufGetMutablePtr(framed);
    wire[0] = kHLFDCmdUpload;
    memoryCopy(wire + kHLFDPairIdOffset, pair_id, kHLFDPairIdSize);
    if (! reuse)
    {
        sbufSetLength(framed, kHLFDIntroSize);
        if (sbufIsSplice(input))
            sbufSpliceReadToBuffer(input, framed, length);
        else
        {
            memoryCopyLarge(wire + kHLFDIntroSize, sbufGetRawPtr(input), length);
            sbufSetLength(framed, total);
        }
        bufferpoolReuseBuffer(pool, input);
    }
    *upload   = framed;
    *download = intro;
    return true;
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
    unsigned remaining = 64;
    for (;;)
    {
        if (closing && closeDrainTimeRemaining(&pair->deadline) == 0)
        {
            halfduplexclientEndPair(pair, "close drain deadline ended");
            break;
        }
        // Finish and local close unlink each member before retiring it.
        // Wait for feedback on all members still attached to this pair.
        if (remaining-- == 0 || (pair->main != NULL && ! tunnelDispatchCanStartBatch(pair->main)) ||
            (pair->upload != NULL && ! tunnelDispatchCanStartBatch(pair->upload)) ||
            (pair->download != NULL && ! tunnelDispatchCanStartBatch(pair->download)))
        {
            halfduplexclientSchedulePump(pair);
            return;
        }
        if (closing && pair->download != NULL && pair->download_read_paused)
        {
            pair->download_read_paused = false;
            tunnelNextUpStreamResume(t, pair->download);
            continue;
        }
        if (pair->upload_intro == NULL && bufferqueueGetEntryCount(&pair->pending) == 0)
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
                tunnelPrevDownStreamResume(t, pair->main);
            }
            break;
        }
        const bool download = pair->intro == kHalfDuplexIntroPending;
        if (closing ? (download ? pair->download_paused : pair->upload_paused)
                    : (pair->upload_paused || pair->download_paused))
            break;

        sbuf_t *buf        = pair->upload_intro;
        pair->upload_intro = NULL;
        if (buf == NULL)
            buf = bufferqueuePopFront(&pair->pending);
        if (download)
        {
            sbuf_t *intro;
            if (! frameIntro(pair->upload, buf, &pair->upload_intro, &intro))
            {
                halfduplexclientEndPair(pair, closing ? "could not frame the upload intro" : NULL);
                break;
            }
            pair->intro = kHalfDuplexDownloadIntroSent;
            tunnelNextUpStreamPayload(t, pair->download, intro);
        }
        else
        {
            pair->intro = kHalfDuplexUploadIntroSent;
            tunnelNextUpStreamPayload(t, pair->upload, buf);
        }
    }
}

void halfduplexclientSchedulePump(halfduplexclient_pair_t *pair)
{
    // Quiescence can cancel/refuse a wake. Stop still owns every pair.
    if (! wloopDeferPending(&pair->wake))
        discard wloopDefer(getCurrentWorkerLoop(), &pair->wake, pump, pair);
}

void halfduplexclientTunnelUpStreamPayload(tunnel_t *t, line_t *main, sbuf_t *buf)
{
    halfduplexclient_pair_t *pair = halfduplexclientGetPair(t, main);
    if (pair->ending || pair->upload == NULL)
    {
        lineReuseBuffer(main, buf);
        return;
    }
    if (pair->source_pause_sent || pair->upload_paused || pair->download_paused ||
        bufferqueueGetEntryCount(&pair->pending) != 0)
    {
        size_t length = sbufGetLength(buf);
        if (UNLIKELY(length > kHalfDuplexClientMaxPendingBytes ||
                     bufferqueueGetLength(&pair->pending) > kHalfDuplexClientMaxPendingBytes - length ||
                     bufferqueueGetCharge(&pair->pending) > kHalfDuplexClientMaxPendingCharge ||
                     sbufGetQueueCharge(buf) >
                         kHalfDuplexClientMaxPendingCharge - bufferqueueGetCharge(&pair->pending) ||
                     ! bufferqueueTryPushBack(&pair->pending, &buf)))
        {
            const size_t pending_bytes   = bufferqueueGetLength(&pair->pending);
            const size_t pending_charge  = bufferqueueGetCharge(&pair->pending);
            const size_t incoming_charge = sbufGetQueueCharge(buf);
            LOGW("HalfDuplexClient: closing pair: pending upstream %s "
                 "(pending_bytes=%zu, incoming_bytes=%zu, byte_limit=%u, pending_charge_bytes=%zu, "
                 "incoming_charge_bytes=%zu, charge_limit_bytes=%u)",
                 length > kHalfDuplexClientMaxPendingBytes || pending_bytes > kHalfDuplexClientMaxPendingBytes - length
                     ? "byte limit exceeded"
                 : pending_charge > kHalfDuplexClientMaxPendingCharge ||
                         incoming_charge > kHalfDuplexClientMaxPendingCharge - pending_charge
                     ? "storage charge limit exceeded"
                     : "queue admission failed",
                 pending_bytes,
                 length,
                 (unsigned) kHalfDuplexClientMaxPendingBytes,
                 pending_charge,
                 incoming_charge,
                 (unsigned) kHalfDuplexClientMaxPendingCharge);
            lineReuseBuffer(main, buf);
            halfduplexclientEndPair(pair, NULL);
            return;
        }
        return;
    }
    if (pair->intro == kHalfDuplexIntroPending)
    {
        // This admitted batch crosses lines. Both submissions queue before
        // either transport can call back. No future Est is required.
        sbuf_t *download;
        sbuf_t *upload;
        if (! frameIntro(pair->upload, buf, &upload, &download))
        {
            halfduplexclientEndPair(pair, NULL);
            return;
        }
        pair->intro = kHalfDuplexUploadIntroSent;
        tunnelNextUpStreamPayload(t, pair->download, download);
        buf = upload;
    }
    tunnelNextUpStreamPayload(t, pair->upload, buf);
}
