/*
 * Covers: halfduplexclient reentrant close; the explicit inputs, callbacks and expected results below
 * define this suite.
 * Cases: caseSynchronousSiblingCloseSurvivesReentrantMainFinish, runRuntimeCase,
 * caseUploadFinishKeepsResponse, caseRetiredUploadTail and caseRetiredUploadPressure.
 * Runtime cases use both shared and distinct branch targets.
 * CTest: waterwall.halfduplexclient_reentrant_close_unit
 */
/* Synchronous sibling close may re-entrantly finish the borrowed main line. */

#include "HalfDuplexClient/structure.h"
#include "fixtures/payload_gate.h"
#include "tunnel_flow_advanced.h"

#include "fixtures/controlled_clock.h"
#include "fixtures/managed_lines.h"
#include "fixtures/protocols/halfduplex_splice_fixture.h"
#include "wloop_internal.h"

static bool splice_inputs;
static bool split_paths;

typedef enum upload_finish_stage_e
{
    kUploadFinishAfterStartup,
    kUploadFinishDuringDownloadInit,
    kUploadFinishDuringDownloadIntro,
    kUploadFinishDuringUploadIntro
} upload_finish_stage_t;

typedef enum source_close_case_e
{
    kSourceDrain,
    kSourceDrainAfterDownloadFinish,
    kUploadClosedDuringDrain,
    kUploadDrainDeadline,
    kUploadDrainWorkerStop,
    kUploadDrainTimerRefused,
} source_close_case_t;

static bool refuse_close_timer;

wtimer_t *__real_wtimerAddDeadline(wloop_t *loop, wtimer_cb callback, uint32_t delay_ms);
wtimer_t *__wrap_wtimerAddDeadline(wloop_t *loop, wtimer_cb callback, uint32_t delay_ms);
wtimer_t *__wrap_wtimerAddDeadline(wloop_t *loop, wtimer_cb callback, uint32_t delay_ms)
{
    return refuse_close_timer ? NULL : __real_wtimerAddDeadline(loop, callback, delay_ms);
}

typedef struct runtime_fixture_s
{
    twf_payload_gate_t    gate;
    twf_worker_env_t      env;
    tunnel_chain_t       *chain;
    node_t                client_node;
    tunnel_t             *client, *prev, *next, *download_next;
    line_t               *main, *upload, *download;
    unsigned              mode, init_count, est_count;
    unsigned              upload_callbacks, download_callbacks, finishes;
    unsigned              owner_finishes, upload_finishes, download_finishes;
    unsigned              owner_aborts, upload_aborts, download_aborts;
    uint8_t               upload_bytes[2 * 1024 * 1024 + 64], pair_id[kHLFDPairIdSize];
    size_t                upload_length;
    uint8_t               response[32];
    size_t                response_length;
    bool                  owner_lost, close_upload_during_drain, inject_large_ready_upload;
    bool                  retain_main, finish_on_resume, retirement_case, delayed_pause;
    upload_finish_stage_t upload_finish_stage;
} runtime_fixture_t;
static runtime_fixture_t r;

static sbuf_t *runtimePayload(const void *data, uint32_t length)
{
    return halfduplexTestBytes(r.env.pool, data, length, splice_inputs && length <= 4096, length ? 1 : 0);
}

static void runtimeCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    discard t;
    if (reason != kLineCleanupAbort)
        return;
    if (line == r.main)
        ++r.owner_aborts;
    else if (line == r.download)
        ++r.download_aborts;
    else
    {
        twfRequire(line == r.upload, "unknown half aborted");
        ++r.upload_aborts;
    }
}

static void runtimeOwnerFinish(tunnel_t *t, line_t *l)
{
    discard t;
    twfRequire(l == r.main, "owned child Finish escaped to app owner");
    ++r.owner_finishes;
    twfRequire(lineIsAlive(l), "owner lost main before the terminal callback");
}
static void runtimeOwnerLoss(tunnel_t *t, line_t *l);

static void runtimeChildFinish(tunnel_t *t, line_t *l)
{
    twfRequire(t == (l == r.upload ? r.next : r.download_next), "Finish used the wrong branch");
    twfRequire(l == r.upload || l == r.download, "Finish reached wrong child");
    ++r.finishes;
    if (l == r.upload)
        ++r.upload_finishes;
    else
        ++r.download_finishes;
    if (r.mode == 14 && l == r.upload && lineIsAlive(r.download))
        tunnelDownstreamEst(r.download_next, r.download);
    if (r.mode == 17 && l == r.upload)
    {
        r.prev->fnEstD = runtimeOwnerLoss;
        tunnelDownstreamEst(r.prev, r.main);
    }
}
static bool uploadHeld(void)
{
    return tunnelConsumerPaused(r.prev, r.main, true);
}

static bool downloadHeld(void)
{
    return tunnelConsumerPaused(r.download_next, r.download, false);
}

static void runtimeOwnerLoss(tunnel_t *t, line_t *l)
{
    twfRequire(t == r.prev && l == r.main, "closure targeted the wrong application");
    r.owner_lost = true;
    tunnelCloseFrom(t, l);
}

static void runtimeTransportLoss(tunnel_t *t, line_t *l)
{
    twfRequire(l == r.upload || (l == r.download && r.mode == 14), "loss used the wrong child");
    if (r.upload_finish_stage == kUploadFinishDuringUploadIntro)
        twfRequire(tunnelReceiverPayloadPending(r.client, r.main, true),
                   "intro callback did not retain the paused upload");
    tunnelCloseFrom(t, l);
}

static void closeWhenReleased(void)
{
    r.prev->onRetryUpstream = runtimeOwnerLoss;
    twfRequire(tunnelWriteUpstream(r.prev, r.main) == kTunnelFlowWaiting, "expected a held upload before owner close");
}

static void runtimeEstablished(tunnel_t *t, line_t *l)
{
    discard t;
    twfRequire(l == r.main && r.init_count == 2, "Est escaped before both child Init admissions");
    ++r.est_count;
    if (r.mode == 2)
    {
        tunnelCloseFrom(t, l);
    }
    else if (r.mode != 7 && (r.mode < 10 || r.mode == 14))
    {
        tunnelNextUpstreamPayload(r.prev, l, runtimePayload("A", 1));
        if (r.mode == 8 || r.mode == 9)
        {
            tunnelHoldPressure(r.prev, l, false);
            tunnelNextUpstreamPayload(r.prev, l, runtimePayload("B", 1));
        }
    }
}
static void runtimeInitialize(tunnel_t *t, line_t *l)
{
    lineRef(l);
    ++r.init_count;
    twfRequire(t == (r.init_count == 1 ? r.next : r.download_next), "Init used the wrong branch");
    if (r.init_count == 1)
        r.upload = l;
    else
        r.download = l;
    if (r.mode == 0 && r.init_count == 1)
    {
        tunnelHoldPressure(r.prev, r.main, false);
        tunnelReleaseInput(r.prev, r.main, false);
    }
    if (r.mode == 8 || r.mode == 9)
    {
        if (r.init_count == 1 || r.mode == 9)
            tunnelHoldPressure(t, l, true);
    }
    if (r.retirement_case && r.upload_finish_stage == kUploadFinishDuringDownloadIntro)
    {
        if (r.init_count == 1)
            tunnelHoldPressure(t, l, true);
    }
    if (r.retirement_case && r.upload_finish_stage == kUploadFinishDuringDownloadInit)
    {
        if (r.init_count == 2)
            tunnelDownstreamEst(r.next, r.upload);
        return;
    }
    if (r.mode == 3 || r.mode == 4)
    {
        if (r.init_count == r.mode - 2)
            tunnelCloseFrom(t, l);
        return;
    }
    if (r.mode == 18 && l == r.download)
        twfParkPayload(&r.gate, t, l, true);
    if (r.mode != 7)
        tunnelPrevDownstreamEst(t, l);
}
static input_result_t runtimeReceive(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRequire(t == (l == r.upload ? r.next : r.download_next), "Payload used the wrong branch");
    twfRequire(r.init_count == 2, "pair intro sent before adjacent Init");
    if (r.upload_callbacks == 0 || l == r.download)
        twfRequire(! sbufIsSplice(buf), "intro output must be ordinary");
    buf             = halfduplexTestMaterialize(r.env.pool, buf);
    uint32_t length = sbufGetLength(buf);
    if (l == r.download)
    {
        ++r.download_callbacks;
        twfRequire(r.download_callbacks == 1 && length == kHLFDIntroSize &&
                       ((const uint8_t *) sbufGetRawPtr(buf))[0] == kHLFDCmdDownload,
                   "download intro duplicated or changed");
        memoryCopy(r.pair_id, (const uint8_t *) sbufGetRawPtr(buf) + kHLFDPairIdOffset, kHLFDPairIdSize);
    }
    else
    {
        twfRequire(r.download_callbacks == 1, "upload overtook its download introduction");
        twfRequire(l == r.upload && r.upload_length + length <= sizeof(r.upload_bytes), "upload capture overflow");
        ++r.upload_callbacks;
        memoryCopyLarge(r.upload_bytes + r.upload_length, sbufGetRawPtr(buf), length);
        r.upload_length += length;
    }
    lineReuseBuffer(l, buf);
    if (r.inject_large_ready_upload && l == r.upload)
    {
        r.inject_large_ready_upload = false;
        const uint32_t size         = kTunnelPayloadHandoffBytes;
        sbuf_t        *large        = bufferpoolGetBestFit(r.env.pool, size, 0);
        memset(sbufGetMutablePtr(large), 'C', size);
        sbufSetLength(large, size);
        tunnelNextUpstreamPayload(r.prev, r.main, large);
    }
    if (r.close_upload_during_drain && l == r.upload)
    {
        tunnelCloseFrom(t, l);
        return kInputReady;
    }
    if (r.delayed_pause && l == r.upload)
    {
        r.delayed_pause = false;
        for (unsigned i = 0; i < 80; ++i)
            tunnelPrevDownstreamEst(t, l);
        tunnelHoldPressure(t, l, true);
    }
    if (r.retirement_case)
    {
        if (r.upload_finish_stage == kUploadFinishDuringDownloadIntro && l == r.download)
            tunnelDownstreamEst(r.next, r.upload);
        if (r.upload_finish_stage == kUploadFinishDuringUploadIntro && l == r.upload)
        {
            tunnelHoldPressure(r.next, r.upload, true);
            tunnelNextUpstreamPayload(r.prev, r.main, runtimePayload("queued", 6));
            if (r.finish_on_resume)
                closeWhenReleased();
            tunnelDownstreamEst(r.next, r.upload);
        }
    }
    if (l == r.download)
    {
        if (r.mode == 1)
        {
            tunnelNextUpstreamPayload(r.prev, r.main, runtimePayload("B", 1));
            tunnelHoldPressure(r.next, r.upload, true);
        }
        if (r.mode == 5)
            tunnelCloseFrom(t, l);
        if (r.mode == 6)
        {
            r.prev->fnEstD = runtimeOwnerLoss;
            tunnelDownstreamEst(r.prev, r.main);
        }
    }
    return kInputReady;
}

static input_result_t runtimeResponse(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    twfRequire(l == r.main && ! r.owner_finishes, "download response missed the live application");
    buf                   = halfduplexTestMaterialize(r.env.pool, buf);
    const uint32_t length = sbufGetLength(buf);
    twfRequire(r.response_length + length <= sizeof(r.response), "download response capture overflow");
    memoryCopy(r.response + r.response_length, sbufGetRawPtr(buf), length);
    r.response_length += length;
    lineReuseBuffer(l, buf);
    return kInputReady;
}

static input_result_t startAndUpload(tunnel_t *owner, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    lineReuseBuffer(line, buf);
    tunnelNextUpstreamInit(owner, line);
    tunnelNextUpstreamPayload(owner, line, runtimePayload("A", 1));
    twfRequire(! r.init_count && ! r.download_callbacks && ! r.upload_callbacks,
               "child startup interrupted the application callback");
    return kInputReady;
}

static void runtimeSetup(void)
{
    twfWorkerEnvSetup(&r.env, 4096, 64);
    r.client_node = (node_t) {
        .type = (char *) "HalfDuplexClient", .next = (char *) "transport", .required_padding_left = kHLFDIntroSize};
    r.client      = halfduplexclientTunnelCreate(&r.client_node);
    r.prev        = tunnelCreate(NULL, 0, 0);
    r.next        = tunnelCreate(NULL, 0, 0);
    twfRequire(r.prev != NULL && r.client != NULL && r.next != NULL, "missing client endpoint");
    tunnelBind(r.prev, r.client);
    r.download_next = split_paths ? tunnelCreate(NULL, 0, 0) : r.next;
    twfRequire(r.download_next != NULL, "missing download endpoint");
    tunnelBind(r.client, r.download_next);
    tunnelBindDown(r.client, r.next);
    halfduplexclient_tstate_t *ts = tunnelGetState(r.client);
    ts->upload_tunnel             = r.next;
    ts->download_tunnel           = r.download_next;
    r.prev->onLineCleanup = r.next->onLineCleanup = r.download_next->onLineCleanup = runtimeCleanup;

    r.prev->fnFinishD             = runtimeOwnerFinish;
    r.prev->fnPayloadD            = runtimeResponse;
    r.prev->fnEstD                = runtimeEstablished;
    r.next->fnEstD                = runtimeTransportLoss;
    r.download_next->fnEstD       = runtimeTransportLoss;
    r.next->fnInitU               = runtimeInitialize;
    r.download_next->fnInitU      = runtimeInitialize;
    r.next->fnFinishU             = runtimeChildFinish;
    r.download_next->fnFinishU    = runtimeChildFinish;
    r.next->fnPayloadU            = runtimeReceive;
    r.download_next->fnPayloadU   = runtimeReceive;
    tunnel_t *path[]              = {r.prev, r.client, r.download_next, r.next};
    r.chain                       = twfChainCreate(path, split_paths ? 4 : 3, false);
    r.main                        = twfObservedLine(r.prev);
    if (r.retain_main)
        lineRef(r.main);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(r.main), IP_PROTO_TCP);
    if (r.mode == 18)
    {
        r.prev->fnPayloadU = startAndUpload;
        tunnelUpstreamPayload(r.prev, r.main, runtimePayload("start", 5));
    }
    else
        tunnelNextUpstreamInit(r.prev, r.main);
}

static void runtimeTurn(void)
{
    discard wloopProcessEvents(r.env.loop, 0);
}

static void runtimeTeardown(void)
{
    halfduplexclient_tstate_t *ts = tunnelGetState(r.client);
    twfRequire(ts->pairs[0] == NULL && ! r.main->close_item && ! r.upload->close_item && ! r.download->close_item,
               "client retained pair or timer after close");
    twfReleaseObservedLine(r.main);
    twfReleaseObservedLine(r.upload);
    twfReleaseObservedLine(r.download);
    twfRequireNoLeakedBuffers();
    twfChainDestroy(r.chain);
    if (r.download_next != r.next)
        tunnelDestroy(r.download_next);
    tunnelDestroy(r.next);
    tunnelDestroy(r.prev);
    tunnelDestroy(r.client);
    twfWorkerEnvTeardown(&r.env);
}

enum
{
    kLargeUpload = 2 * kTunnelPayloadHandoffBytes + 1
};

static sbuf_t *parkedUpload(bool empty)
{
    const uint32_t length = empty ? 0 : kLargeUpload;
    sbuf_t        *buf    = twfTrackAcquired(sbufCreateWithPadding(empty ? 8 * 1024 * 1024 : length, 64));
    memset(sbufGetMutablePtr(buf), 'x', length);
    sbufSetLength(buf, length);
    return buf;
}

/* Both transports run on separate lines. Their handoffs queue until the
 * source operation returns, so a late hold can stop an in-flight write. */
static void submitAndHoldTransport(sbuf_t *input, bool download)
{
    wloopEnterOperation();
    tunnelNextUpstreamPayload(r.prev, r.main, input);
    if (lineIsAlive(r.main))
    {
        tunnel_t *receiver = download ? r.download_next : r.next;
        line_t   *child    = download ? r.download : r.upload;
        twfRequire(tunnelReceiverPayloadPending(receiver, child, true), "missing in-flight transport handoff");
        twfParkPayload(&r.gate, receiver, child, true);
    }
    wloopLeaveOperation(r.env.loop);
}

static void runRuntimeCase(unsigned mode)
{
    twfSetCase("HalfDuplex exact pair Init/Est publication, FIFO and terminal ownership");
    memoryZero(&r, sizeof(r));
    r.mode = mode;
    runtimeSetup();
    if (mode >= 10 && mode <= 13)
    {
        if (mode == 11 || mode == 13)
        {
            if (mode == 13)
                twfRequire(lineTryRebindBudget(r.prev, r.main, true, NULL, 0), "failed to install the test ceiling");
            const size_t length = mode == 11 ? 8U * 1024U * 1024U : 0;
            sbuf_t      *over   = twfTrackAcquired(sbufCreateWithPadding(length, 64));
            sbufSetLength(over, length);
            submitAndHoldTransport(over, true);
            twfRequire(! lineIsAlive(r.main) && r.owner_aborts && ! r.owner_finishes,
                       "oversized first upload failed to abort its application");
        }
        else
        {
            submitAndHoldTransport(parkedUpload(mode >= 12), true);
            twfRequire(lineIsAlive(r.main) && tunnelInputHasItem(r.client, r.main, true),
                       "WW lost the blocked first delivery");
            twfReleasePayload(&r.gate);
            if (mode == 10)
            {
                twfRequire(r.upload_length == kHLFDIntroSize + kTunnelPayloadHandoffBytes && uploadHeld(),
                           "large retained intro did not yield with the unsent suffix held");
                runtimeTurn();
                runtimeTurn();
            }
        }
    }
    if (mode == 15)
    {
        // A live delivery grant cannot commit after WW refuses retention.
        const size_t length = 8U * 1024U * 1024U;
        sbuf_t      *input  = twfTrackAcquired(sbufCreateWithPadding(length, 64));
        sbufSetLength(input, length);
        tunnelNextUpstreamPayload(r.prev, r.main, input);
    }
    bool closes = (mode >= 2 && mode <= 6) || mode == 11 || mode == 13 || mode == 15;
    if (closes)
    {
        if (mode == 6)
        {
            runtimeTurn();
            twfRequire(lineIsAlive(r.download) && r.upload_length == kHLFDIntroSize + 1 &&
                           r.upload_bytes[kHLFDIntroSize] == 'A',
                       "reentrant source Finish lost the upload intro or its accepted body");
            tunnelCloseFrom(r.download_next, r.download);
        }
        twfRequire(! lineIsAlive(r.main) && ! lineIsAlive(r.upload) &&
                       (r.download == NULL || ! lineIsAlive(r.download)),
                   "Init/intro Finish leaked an owned line");
        if (mode == 3 || mode == 4)
            twfRequire(r.est_count == 0, "closed Init emitted mapped Est");
        twfRequire(r.upload_length == (mode == 6 ? kHLFDIntroSize + 1 : 0),
                   "terminal callback changed the already admitted intro batch");
    }
    else
    {
        if (mode == 1)
        {
            twfRequire(r.download_callbacks == 1 && ! r.upload_callbacks && uploadHeld() &&
                           tunnelReceiverPayloadPending(r.client, r.main, true),
                       "download reaction failed to hold both the unsent intro and nested input");
            tunnelReleaseInput(r.next, r.upload, true);
            runtimeTurn();
        }
        if (mode == 0)
        {
            twfRequire(! downloadHeld(), "transient hold survived Init");
            tunnelHoldPressure(r.prev, r.main, false);
            tunnelHoldPressure(r.prev, r.main, false);
            twfRequire(downloadHeld() && ! tunnelConsumerPaused(r.next, r.upload, false),
                       "application reply pressure was mapped to the wrong transport");
            tunnelReleaseInput(r.prev, r.main, false);
            twfRequire(! downloadHeld(), "repeated hold required two releases");
        }
        if (mode == 7)
        {
            twfRequire(r.est_count == 0, "pair fabricated Est");
            tunnelNextUpstreamPayload(r.prev, r.main, runtimePayload("A", 1));
        }
        if (mode == 8 || mode == 9)
        {
            twfRequire(r.upload_length == 0 && r.est_count == 1 && downloadHeld(),
                       "Init backlog drained through hold or lost pending read hold");
            tunnelReleaseInput(r.next, r.upload, true);
            if (mode == 9)
            {
                twfRequire(r.upload_length == 0 && uploadHeld(), "one child release cleared sibling pressure");
                tunnelReleaseInput(r.download_next, r.download, true);
            }
            runtimeTurn();
        }
        tunnelPrevDownstreamEst(r.next, r.upload);
        tunnelPrevDownstreamEst(r.download_next, r.download);
        twfRequire(r.est_count == 1, "repeated child Est reached the application more than once");
        twfRequire(r.download_callbacks == 1 && r.upload_length >= kHLFDIntroSize &&
                       r.upload_bytes[0] == kHLFDCmdUpload &&
                       memoryEqual(r.upload_bytes + kHLFDPairIdOffset, r.pair_id, kHLFDPairIdSize),
                   "pair IDs changed");
        if (mode < 10 || mode == 14)
        {
            const char *body = mode == 1 || mode == 8 || mode == 9 ? "AB" : "A";
            twfRequire(r.upload_length == kHLFDIntroSize + strlen(body) &&
                           memoryEqual(r.upload_bytes + kHLFDIntroSize, body, strlen(body)),
                       "intro reentry lost FIFO");
        }
        if (mode == 10)
            twfRequire(r.upload_length == kLargeUpload + kHLFDIntroSize && r.upload_bytes[r.upload_length - 1] == 'x',
                       "three-piece upload truncated input");
        if (mode == 1)
            twfRequire(! tunnelInputHasItem(r.client, r.main, true), "first-intro nested batch stranded behind hold");
        if (mode == 12)
            twfRequire(r.upload_callbacks == 1, "compaction lost an empty first delivery");
        tunnelCloseFrom(r.prev, r.main);
        runtimeTurn();
        if (lineIsAlive(r.download))
            tunnelCloseFrom(r.download_next, r.download);
    }
    runtimeTeardown();
}

static void caseSourceFinishDrainsUpload(source_close_case_t scenario)
{
    twfSetCase(
        "HalfDuplexClient source Finish preserves paused AB through valid intros and independent download close");
    memoryZero(&r, sizeof(r));
    r.mode = 16;
    runtimeSetup();
    tunnelHoldPressure(r.prev, r.main, false);
    twfRequire(downloadHeld(), "application did not hold downloads");
    submitAndHoldTransport(runtimePayload("AB", 2), true);
    tunnelHoldPressure(r.next, r.upload, true);
    twfReleasePayload(&r.gate);
    twfRequire(! r.upload_length && r.download_callbacks == 1, "upload escaped pressure during download setup");
    halfduplexclient_tstate_t *ts = tunnelGetState(r.client);

    refuse_close_timer = scenario == kUploadDrainTimerRefused;
    tunnelCloseFrom(r.prev, r.main);
    refuse_close_timer = false;
    runtimeTurn();
    twfRequire((! lineIsAlive(r.download) || ! downloadHeld()) && r.download_callbacks == 1,
               "source Finish left an obsolete download hold or skipped its intro");
    if (scenario != kUploadDrainTimerRefused)
    {
        twfRequire(lineIsAlive(r.upload) && lineIsAlive(r.download) && r.upload_finishes == 0 && ts->pairs[0] != NULL &&
                       ts->pairs[0]->deadline.timer != NULL,
                   "source Finish retired a child before its paused body drained");
        const uint64_t deadline = ts->pairs[0]->deadline.deadline_ms;
        tunnelHoldPressure(r.next, r.upload, true);
        twfRequire(ts->pairs[0]->deadline.deadline_ms == deadline, "repeat hold restarted the upload drain deadline");
    }
    if (scenario == kSourceDrainAfterDownloadFinish)
    {
        tunnelCloseFrom(r.download_next, r.download);
        twfRequire(lineIsAlive(r.upload), "early download Finish truncated the outstanding upload");
    }
    if (scenario == kUploadDrainDeadline)
    {
        close_drain_t *drain = &ts->pairs[0]->deadline;
        drain->deadline_ms   = getHRTimeUs() / 1000U;
        twfRequire(wtimerReset(drain->timer, 1), "failed to advance upload deadline timer");
        r.env.loop->status = WLOOP_STATUS_RUNNING;
        for (unsigned i = 0; i < 4 && lineIsAlive(r.upload); ++i)
            discard wloopProcessEvents(r.env.loop, 10);
    }
    else if (scenario == kUploadDrainWorkerStop)
    {
        halfduplexclientQuiesceDrains(r.client, 0, NULL);
        halfduplexclientStopDrains(r.client, 0, NULL);
    }
    else if (scenario < kUploadDrainDeadline)
    {
        r.close_upload_during_drain = scenario == kUploadClosedDuringDrain;
        tunnelReleaseInput(r.next, r.upload, true);
        runtimeTurn();
    }

    const size_t body_length   = scenario <= kUploadClosedDuringDrain ? 2 : 0;
    const size_t upload_length = body_length == 0 ? 0 : kHLFDIntroSize + body_length;
    twfRequire(! lineIsAlive(r.upload) && r.upload_finishes == (scenario < kUploadClosedDuringDrain) &&
                   r.download_aborts == (scenario >= kUploadDrainDeadline) && r.owner_finishes == 0 &&
                   r.upload_length == upload_length,
               "upload drain misdelivered application bytes or Finish");
    if (body_length != 0)
        twfRequire(r.upload_bytes[0] == kHLFDCmdUpload &&
                       memoryEqual(r.upload_bytes + kHLFDPairIdOffset, r.pair_id, kHLFDPairIdSize) &&
                       memoryEqual(r.upload_bytes + kHLFDIntroSize, "AB", body_length),
                   "upload drain delivered invalid intro or reordered body bytes");
    if (scenario == kSourceDrain || scenario == kUploadClosedDuringDrain)
    {
        twfRequire(lineIsAlive(r.download), "upload settlement retired the download before the peer");
        tunnelCloseFrom(r.download_next, r.download);
    }
    twfRequire(! lineIsAlive(r.download) && ! r.download->close_item && ts->pairs[0] == NULL,
               "upload drain leaked association, download or timer");
    runtimeTeardown();
}

static void deferDownloadFinish(tunnel_t *t, line_t *line)
{
    if (line == r.download)
        tunnelDeferFinish(t, line);
    else
        runtimeChildFinish(t, line);
}

static void caseDownloadEOFDuringDrain(bool partial)
{
    twfSetCase("HalfDuplexClient drains upload while the download endpoint finishes its intro write");
    memoryZero(&r, sizeof(r));
    r.mode = 16;
    runtimeSetup();
    r.download_next->fnFinishU = deferDownloadFinish;

    // Stop before the upload intro under hold, or after the first piece at the handoff limit.
    submitAndHoldTransport(partial ? parkedUpload(false) : runtimePayload("AB", 2), true);
    if (! partial)
        tunnelHoldPressure(r.next, r.upload, true);
    twfReleasePayload(&r.gate);
    twfRequire(r.download_callbacks == 1 &&
                   r.upload_length == (partial ? kHLFDIntroSize + kTunnelPayloadHandoffBytes : 0),
               "expected a delivered download intro and a retained upload");

    tunnelCloseFrom(r.prev, r.main);
    tunnelCloseAfterInput(r.download_next, r.download, true);
    twfRequire(! lineIsAlive(r.main) && tunnelFinishIsDeferred(r.download_next, r.download),
               "expected detached application and unfinished download EOF");
    if (! partial)
        tunnelReleaseInput(r.next, r.upload, true);
    runtimeTurn();
    runtimeTurn();

    const size_t body = partial ? kLargeUpload : 2;
    twfRequire(r.upload_length == kHLFDIntroSize + body && r.upload_finishes == 1 && ! r.upload_aborts &&
                   r.upload_bytes[0] == kHLFDCmdUpload &&
                   memoryEqual(r.upload_bytes + kHLFDPairIdOffset, r.pair_id, kHLFDPairIdSize) &&
                   memoryEqual(r.upload_bytes + r.upload_length - 2, partial ? "xx" : "AB", 2),
               "download EOF interrupted the detached upload");
    twfRequire(tunnelFinishIsDeferred(r.download_next, r.download) && ! r.download_aborts,
               "upload completion canceled the download writer");
    tunnelCompleteFinish(r.download_next, r.download);
    runtimeTeardown();
}

static void caseUploadFinishKeepsResponse(upload_finish_stage_t stage, bool hold_download, bool finish_on_resume,
                                          bool retain_main)
{
    twfSetCase(stage == kUploadFinishDuringDownloadInit    ? "HalfDuplex upload Finish during download Init"
               : stage == kUploadFinishDuringDownloadIntro ? "HalfDuplex upload Finish before upload intro"
               : stage == kUploadFinishDuringUploadIntro   ? "HalfDuplex upload Finish during upload intro"
               : finish_on_resume                          ? "HalfDuplex upload retirement release closes application"
               : hold_download                             ? "HalfDuplex upload retirement preserves download hold"
               : retain_main                               ? "HalfDuplex response tail with borrowed main retained"
                                                           : "HalfDuplex upload-first Finish preserves response tail");
    memoryZero(&r, sizeof(r));
    r.mode                = 16; // Establish both children without injecting application input.
    r.retirement_case     = true;
    r.upload_finish_stage = stage;
    r.finish_on_resume    = finish_on_resume && stage != kUploadFinishAfterStartup;
    r.retain_main         = retain_main;
    runtimeSetup();

    static const uint8_t prefix[]   = {'p', 0, 'r', 'e'};
    static const uint8_t tail[]     = {'t', 'a', 0, 'i', 'l'};
    static const uint8_t expected[] = {'p', 0, 'r', 'e', 't', 'a', 0, 'i', 'l'};
    if (stage != kUploadFinishDuringDownloadInit)
        tunnelNextUpstreamPayload(r.prev, r.main, runtimePayload("A", 1));

    if (stage == kUploadFinishDuringDownloadIntro)
    {
        tunnelReleaseInput(r.next, r.upload, true);
        runtimeTurn();
    }
    if (stage == kUploadFinishDuringDownloadInit || stage == kUploadFinishDuringDownloadIntro)
    {
        twfRequire(! lineIsAlive(r.main) && ! lineIsAlive(r.upload) && ! lineIsAlive(r.download),
                   "upload loss before publication left an incomplete pair alive");
        twfRequireEqualU32(r.init_count, 2, "startup upload loss skipped adjacent download Init");
        twfRequireEqualU32(r.upload_callbacks, 0, "startup sent an intro after upload Finish");
        twfRequireEqualU32(r.download_callbacks,
                           stage == kUploadFinishDuringDownloadIntro ? 1 : 0,
                           "startup upload loss emitted unexpected download output");
        if (stage == kUploadFinishDuringDownloadInit)
            twfRequireEqualU32(r.est_count, 0, "startup upload loss emitted application Est");
        const bool lost_body = stage == kUploadFinishDuringDownloadIntro;
        twfRequire(r.owner_finishes == ! lost_body && r.owner_aborts == lost_body,
                   "startup upload loss completed an undeliverable application");
        twfRequire(r.download_finishes == ! lost_body && r.download_aborts == lost_body,
                   "startup upload loss did not settle the download exactly once");
    }
    else
    {
        if (stage == kUploadFinishAfterStartup)
        {
            twfRequire(! uploadHeld(), "initial handoff lost pressure settlement");
            r.finish_on_resume             = finish_on_resume;
            tunnelPrevDownstreamPayload(r.download_next, r.download, runtimePayload(prefix, sizeof(prefix)));
            tunnelHoldPressure(r.next, r.upload, true);
            if (hold_download)
                tunnelHoldPressure(r.download_next, r.download, true);
            twfRequire(uploadHeld(), "child hold did not reach the application");
            if (finish_on_resume)
                closeWhenReleased();
            tunnelCloseFrom(r.next, r.upload);
        }
        runtimeTurn();
        twfRequire(! lineIsAlive(r.upload), "upload Finish retained its owned transport");
        if (! finish_on_resume)
            twfRequire(lineIsAlive(r.main) && lineIsAlive(r.download),
                       "upload Finish closed download before the response tail arrived");
        if (! finish_on_resume)
            twfRequire(uploadHeld() == hold_download, "retirement lost the surviving child's pressure");
        if (finish_on_resume)
        {
            twfRequire(! lineIsAlive(r.main) && ! lineIsAlive(r.download),
                       "application Finish during retirement release retained the pair");
            twfRequireEqualU32(r.owner_finishes, 0, "retirement reflected Finish toward the closing application");
            twfRequireEqualU32(r.download_finishes, 1, "reentrant application Finish did not close download once");
        }
        else
        {
            twfRequireEqualU32(r.owner_finishes, 0, "upload Finish prematurely finished the application");
            twfRequireEqualU32(r.download_finishes, 0, "upload Finish prematurely closed download");
            halfduplexclient_pair_t *pair = halfduplexclientGetPair(r.client, r.main);
            twfRequire(pair->upload == NULL, "retired upload remained attached to main");
            twfRequire(! tunnelInputHasItem(r.client, r.main, true),
                       "upload retirement retained queued application input");
            const unsigned upload_callbacks = r.upload_callbacks;
            tunnelNextUpstreamPayload(r.prev, r.main, runtimePayload("late", 4));
            twfRequireEqualU32(r.upload_callbacks, upload_callbacks, "late application payload reached retired upload");
            twfRequire(! tunnelInputHasItem(r.client, r.main, true),
                       "late application payload was queued after upload retirement");
            tunnelHoldPressure(r.prev, r.main, false);
            twfRequire(downloadHeld(), "application pressure lost the surviving download mapping");
            tunnelReleaseInput(r.prev, r.main, false);
            twfRequire(! downloadHeld(), "held download did not restart");
            if (hold_download)
            {
                tunnelReleaseInput(r.download_next, r.download, true);
                runtimeTurn();
                twfRequire(! uploadHeld(), "download release stranded main after upload retirement");
            }
            if (stage == kUploadFinishDuringUploadIntro)
                tunnelPrevDownstreamPayload(r.download_next, r.download, runtimePayload(prefix, sizeof(prefix)));
            tunnelPrevDownstreamPayload(r.download_next, r.download, runtimePayload(tail, sizeof(tail)));
            twfRequire(r.response_length == sizeof(expected) && memoryEqual(r.response, expected, sizeof(expected)),
                       "upload-first Finish truncated or changed the exact response bytes");
            tunnelCloseFrom(r.download_next, r.download);
            twfRequireEqualU32(r.owner_finishes, 1, "download Finish did not finish main exactly once");
            twfRequireEqualU32(r.download_finishes, 0, "download Finish was reflected toward its sender");
            twfRequire(! lineIsAlive(r.main), "download Finish retained the borrowed main participant");
            if (retain_main)
            {
                twfRequireLineStateZeroed(r.main, r.client, "download Finish retained borrowed main state");
                lineUnref(r.main);
            }
        }
    }
    twfRequireEqualU32(r.upload_finishes, 0, "upload Finish was reflected toward its sender");
    twfRequireEqualU32(twfLineRefCount(r.main), 1, "upload retirement leaked a main reference");
    twfRequireEqualU32(twfLineRefCount(r.upload), 1, "upload retirement leaked an upload reference");
    twfRequireEqualU32(twfLineRefCount(r.download), 1, "upload retirement leaked a download reference");
    runtimeTeardown();
}

static void startEstablishedPair(void)
{
    memoryZero(&r, sizeof(r));
    r.mode = 16;
    runtimeSetup();
    tunnelNextUpstreamPayload(r.prev, r.main, runtimePayload("A", 1));
    twfRequire(r.upload_callbacks == 1 && r.download_callbacks == 1 && r.upload_length == kHLFDIntroSize + 1 &&
                   r.upload_bytes[kHLFDIntroSize] == 'A' && ! uploadHeld(),
               "both introductions and A must settle before upload retirement");
}

static void parkApplicationInput(unsigned count)
{
    tunnelHoldPressure(r.next, r.upload, true);
    for (unsigned i = 0; i < count; ++i)
        tunnelNextUpstreamPayload(r.prev, r.main, runtimePayload("X", 1));
    twfRequire(uploadHeld() && lineQueuedPayloadCount(r.main, true) == count &&
                   ! tunnelPayloadPending(r.upload, true) && r.upload_callbacks == 1,
               "input was not parked at the client on the main line");
}

static void caseRetiredUploadTail(bool blocked, bool same_turn)
{
    twfSetCase("HalfDuplexClient keeps the last reply through upload retirement");
    startEstablishedPair();
    parkApplicationInput(1);
    if (blocked)
        tunnelHoldDownstreamInput(r.prev, r.main);
    if (same_turn)
    {
        // Withdraw hold explicitly so both Finishes can enter before the main line's discard action.
        wloopEnterOperation();
        tunnelReleaseInput(r.next, r.upload, true);
    }
    tunnelCloseFrom(r.next, r.upload);
    tunnelPrevDownstreamPayload(r.download_next, r.download, runtimePayload("tail", 4));
    tunnelCloseFrom(r.download_next, r.download);
    if (same_turn)
    {
        twfRequire(! lineIsAlive(r.upload) && ! lineIsAlive(r.download) && lineQueuedPayloadCount(r.main, true) == 1,
                   "did not cross download Finish with the pending discard");
        wloopLeaveOperation(r.env.loop);
    }
    if (blocked)
    {
        twfRequire(lineIsAlive(r.main) && ! r.owner_finishes && ! r.response_length &&
                       tunnelReceiverPayloadPending(r.prev, r.main, false),
                   "download Finish lost or passed the blocked reply");
        tunnelReleaseDownstreamInput(r.prev, r.main);
    }
    twfRequire(r.response_length == 4 && memoryEqual(r.response, "tail", 4) && r.owner_finishes == 1 &&
                   ! r.owner_aborts && r.upload_callbacks == 1,
               "the application did not receive tail followed by one orderly Finish");
    runtimeTeardown();
}

static input_result_t lateApplicationInput(tunnel_t *owner, line_t *main, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    // Reversing direction queues the whole in-flight batch even with the upload gate open.
    lineReuseBuffer(main, buf);
    for (unsigned i = 0; i < 160; ++i)
        tunnelNextUpstreamPayload(owner, main, runtimePayload("Y", 1));
    return kInputReady;
}

static void caseRetiredUploadPressure(bool late)
{
    twfSetCase("HalfDuplexClient settles obsolete input through a second transport hold");
    startEstablishedPair();
    parkApplicationInput(late ? 1 : 160);
    tunnelCloseFrom(r.next, r.upload);
    twfRequire(! lineIsAlive(r.upload) && lineIsAlive(r.main) && lineIsAlive(r.download),
               "upload retirement closed the response path");
    if (late)
    {
        r.prev->fnPayloadD = lateApplicationInput;
        tunnelPrevDownstreamPayload(r.download_next, r.download, runtimePayload("R", 1));
        runtimeTurn();
        twfRequire(lineIsAlive(r.main), "late input ended the response path");
        twfRequire(tunnelReceiverPayloadPending(r.client, r.main, true) && ! tunnelInputHeld(r.client, r.main, true),
                   "late input did not cross a yield through the obsolete upload");
    }
    tunnelHoldPressure(r.download_next, r.download, true);
    runtimeTurn();
    twfRequire(lineIsAlive(r.main) && uploadHeld() && ! tunnelInputGated(r.client, r.main, true),
               "download pressure released the producer or blocked obsolete input");
    tunnelReleaseInput(r.download_next, r.download, true);
    for (unsigned i = 0; i < 10; ++i)
        runtimeTurn();
    twfRequire(lineIsAlive(r.main) && lineIsAlive(r.download), "repeated pressure ended the response path");
    const halfduplexclient_pair_t *pair = halfduplexclientGetPair(r.client, r.main);
    twfRequire(! uploadHeld() && r.upload_callbacks == 1 && ! lineQueuedPayloadCount(r.main, true) &&
                   ! tunnelNotifyPending(r.client, r.download, true, kNotifyDelivery | kNotifyWritable) &&
                   ! tunnelWakePending(&pair->wake) && ! tunnelInputReleasing(r.client, r.main, true),
               "obsolete input stranded the producer or caused duplicate release");
    tunnelCloseFrom(r.download_next, r.download);
    runtimeTeardown();
}

static void caseRequiredUploadLost(bool at_transport)
{
    twfSetCase("HalfDuplexClient still aborts when download closes with an upload outstanding");
    startEstablishedPair();
    if (at_transport)
    {
        submitAndHoldTransport(runtimePayload("X", 1), false);
        twfRequire(tunnelReceiverPayloadPending(r.next, r.upload, true), "upload did not reach the transport queue");
    }
    else
        parkApplicationInput(1);
    tunnelCloseFrom(r.download_next, r.download);
    twfRequire(r.owner_aborts == 1 && ! r.owner_finishes && r.upload_aborts == 1,
               "required upload was treated as obsolete application input");
    runtimeTeardown();
}

static void caseLargeReadyReentry(void)
{
    twfSetCase("HalfDuplexClient streams a large ready upload with a nested first piece");
    memoryZero(&r, sizeof(r));
    r.mode = 16;
    runtimeSetup();
    tunnelNextUpstreamPayload(r.prev, r.main, runtimePayload("A", 1));
    r.inject_large_ready_upload = true;
    tunnelNextUpstreamPayload(r.prev, r.main, runtimePayload("B", 1));
    // Continue the producer after the first queued handoff has settled.
    r.inject_large_ready_upload = true;
    tunnelNextUpstreamPayload(r.prev, r.main, runtimePayload("C", 1));
    twfRequire(r.upload_length == kHLFDIntroSize + 3 + 2 * kTunnelPayloadHandoffBytes &&
                   memoryEqual(r.upload_bytes + kHLFDIntroSize, "ABC", 3) && r.upload_bytes[r.upload_length - 1] == 'C',
               "ready upload reentry encountered the startup queue limit");
    tunnelCloseFrom(r.download_next, r.download);
    runtimeTeardown();
}

static void caseSynchronousSiblingCloseSurvivesReentrantMainFinish(void)
{
    twfSetCase("HalfDuplexClient worker Stop loses the main slot during sibling close");
    memoryZero(&r, sizeof(r));
    r.mode = 17;
    runtimeSetup();
    halfduplexclientEndPair(halfduplexclientGetPair(r.client, r.main), NULL);
    twfRequire(r.owner_finishes == 0 && r.upload_finishes == 1 && r.download_finishes == 1 && r.owner_lost,
               "group teardown reflected or duplicated sibling close");
    runtimeTeardown();

    memoryZero(&r, sizeof(r));
    r.mode = 17;
    runtimeSetup();
    halfduplexclientQuiesceDrains(r.client, 0, NULL);
    halfduplexclientStopDrains(r.client, 0, NULL);
    twfRequire(r.owner_aborts == 1 && r.upload_aborts == 1 && r.download_aborts == 1 && ! r.owner_lost,
               "forced worker stop emitted ordinary callbacks or failed to clean up siblings");
    runtimeTeardown();
}

static bool   download_was_held;
static size_t reader_length;

static input_result_t countingReader(tunnel_t *t, line_t *l, input_t *input)
{
    discard t;
    sbuf_t *buf = inputTake(input);
    reader_length += sbufGetLength(buf);
    download_was_held |= downloadHeld();
    lineReuseBuffer(l, buf);
    return kInputReady;
}

enum
{
    kReplyPiece  = 256 * 1024,
    kReplyPieces = 8
};

/* An upload callback bars other lines, so every reply waits for a turn. */
static input_result_t queueReplies(tunnel_t *t, line_t *l, input_t *input)
{
    discard  t;
    uint8_t *bytes = memoryAllocateZero(kReplyPiece);
    lineReuseBuffer(l, inputTake(input));
    // Earlier replies already wait on the application line.
    for (unsigned i = 0; i < kReplyPieces; ++i)
        tunnelPrevDownstreamPayload(r.client, r.main, runtimePayload(bytes, kReplyPiece));
    tunnelPrevDownstreamPayload(r.download_next, r.download, runtimePayload(bytes, kReplyPiece));
    twfRequire(! downloadHeld() && ! reader_length, "the backlog drained before its worker turn");
    memoryFree(bytes);
    return kInputReady;
}

/* The application's own queue fills while it waits for worker turns. Its gate
 * stays open, so only the backlog can tell the download line to stop. */
static void caseReplyBacklogHoldsDownload(void)
{
    twfSetCase("HalfDuplexClient holds the download while the application is behind");
    startEstablishedPair();
    r.prev->fnPayloadD = countingReader;
    download_was_held  = false;
    reader_length      = 0;
    r.next->fnPayloadU = queueReplies;
    tunnelNextUpstreamPayload(r.prev, r.main, runtimePayload("B", 1));
    for (unsigned i = 0; i < 4; ++i)
        runtimeTurn();
    twfRequire(reader_length == (size_t) (kReplyPieces + 1) * kReplyPiece, "the application lost a reply");
    twfRequire(download_was_held, "the download never saw the application's backlog");
    twfRequire(! downloadHeld(), "the drained application left the download held");
    tunnelCloseFrom(r.download_next, r.download);
    runtimeTeardown();
}

static bool             reader_retains;
static unsigned         progress_calls;
static TunnelProgressFn client_progress;

static void countProgress(tunnel_t *t, line_t *l)
{
    ++progress_calls;
    client_progress(t, l);
}

// A record parser or a parked spare keeps drainable bytes in its cursor.
static input_result_t retainingReader(tunnel_t *t, line_t *l, input_t *input)
{
    if (reader_retains)
        discard inputStream(input);
    else
        while (inputHasItem(input))
            inputDrop(input);
    tunnelSetInputDrainable(t, l, false, reader_retains);
    return kInputReady;
}

/* A cursor counts as backlog although no event is queued. The download has to
 * wait for room there. Waiting for delivery would run again on every turn. */
static void caseRetainingReaderHoldsDownload(void)
{
    twfSetCase("HalfDuplexClient waits without polling while the application keeps its input");
    startEstablishedPair();
    client_progress              = r.client->onProtocolProgress;
    r.client->onProtocolProgress = countProgress;
    r.prev->fnPayloadD           = retainingReader;
    reader_retains               = true;
    const uint32_t length        = kTunnelPayloadHandoffBytes;
    uint8_t       *bytes         = memoryAllocateZero(length);
    for (unsigned i = 0; i < 6 && ! downloadHeld(); ++i)
    {
        tunnelPrevDownstreamPayload(r.download_next, r.download, runtimePayload(bytes, length));
        runtimeTurn();
    }
    twfRequire(downloadHeld() && ! lineQueuedPayloadCount(r.main, false),
               "the download never saw what the application keeps");
    progress_calls = 0;
    for (unsigned i = 0; i < 10; ++i)
        runtimeTurn();
    twfRequire(! progress_calls, "the client polled an application that keeps its input");
    // Bytes in flight still cross. The reader takes everything with them.
    reader_retains = false;
    tunnelPrevDownstreamPayload(r.download_next, r.download, runtimePayload(bytes, 1));
    runtimeTurn();
    runtimeTurn();
    twfRequire(! downloadHeld() && ! tunnelInputBytes(r.prev, r.main, false),
               "the drained application left the download held");
    memoryFree(bytes);
    tunnelCloseFrom(r.download_next, r.download);
    runtimeTeardown();
}

static void caseDelayedPressure(bool stop)
{
    twfSetCase("HalfDuplexClient last upload waits for feedback across dispatcher yield");
    memoryZero(&r, sizeof(r));
    r.mode = 16;
    runtimeSetup();
    tunnelHoldPressure(r.next, r.upload, true);
    tunnelNextUpstreamPayload(r.prev, r.main, runtimePayload("A", 1));
    r.delayed_pause = true;
    tunnelReleaseInput(r.next, r.upload, true);
    if (stop)
    {
        halfduplexclientQuiesceDrains(r.client, 0, NULL);
        halfduplexclientStopDrains(r.client, 0, NULL);
        runtimeTurn();
        twfRequire(! r.upload_callbacks && ! lineIsAlive(r.main), "worker Stop allowed a late replay");
    }
    else
    {
        runtimeTurn();
        twfRequire(r.upload_callbacks == 1 && uploadHeld() && lineRunnableEventCount(r.upload) != 0,
                   "source resumed before all transport feedback");
        runtimeTurn();
        twfRequire(uploadHeld(), "late hold failed to protect the producer");
        tunnelReleaseInput(r.next, r.upload, true);
        runtimeTurn();
        twfRequire(! uploadHeld(), "final producer release missing or repeated");
        tunnelCloseFrom(r.download_next, r.download);
    }
    runtimeTeardown();
}

static void caseSourceDeadline(bool expired)
{
    twfSetCase("HalfDuplexClient upload wake respects the linked application deadline");
    memoryZero(&r, sizeof(r));
    r.mode = 1; // The download intro keeps A paused while B waits at the application input.
    runtimeSetup();
    GSTATE.line_close_timeout_ms = 25;
    twfSetTimeMS(twfRealTimeMS());
    tunnelCloseFrom(r.prev, r.main);
    twfRequire(! r.upload_callbacks && r.main->close_deadline_ms &&
                   tunnelReceiverPayloadPending(r.client, r.main, true),
               "expected a parked application Finish");

    // The writable notification can run before the release returns.
    twfSetTimeMS(r.main->close_deadline_ms - (expired ? 0 : 1));
    tunnelReleaseInput(r.next, r.upload, true);
    runtimeTurn();
    runtimeTurn();
    if (expired)
        twfRequire(! r.upload_callbacks && ! r.finishes && r.upload_aborts == 1 && r.download_aborts == 1,
                   "expired application started an upload or finished gracefully");
    else
    {
        twfRequire(r.upload_length == kHLFDIntroSize + 2 && memoryEqual(r.upload_bytes + kHLFDIntroSize, "AB", 2) &&
                       r.upload_finishes == 1,
                   "eligible application lost its final upload");
        tunnelCloseFrom(r.download_next, r.download);
    }
    runtimeTeardown();
    twfSetTimeMS(0);
}

static void caseHoldClearsBeforeRetry(void)
{
    twfSetCase("HalfDuplexClient retries a private upload after a hold clears in the same turn");
    memoryZero(&r, sizeof(r));
    r.mode = 16;
    runtimeSetup();
    // An admitted payload can observe a hold before either transport
    // decision runs. Its retry must use the level it just observed.
    wloopEnterOperation();
    tunnelHoldPressure(r.next, r.upload, true);
    tunnelNextUpstreamPayload(r.prev, r.main, runtimePayload("A", 1));
    twfRequire(uploadHeld() && ! r.upload_callbacks && tunnelInputHasItem(r.client, r.main, true),
               "the in-flight upload did not wait for the paused transport");
    tunnelReleaseUpstreamInput(r.next, r.upload);
    wloopLeaveOperation(r.env.loop);
    runtimeTurn();
    twfRequire(! uploadHeld() && r.upload_callbacks == 1 && r.upload_length == kHLFDIntroSize + 1 &&
                   r.upload_bytes[kHLFDIntroSize] == 'A',
               "the release stranded or duplicated the private upload");
    tunnelCloseFrom(r.download_next, r.download);
    runtimeTeardown();
}

static void caseParkedDelivery(void)
{
    twfSetCase("HalfDuplexClient waits for a parked upload before releasing its source");
    startEstablishedPair();
    // Oversized backing routes B through the bounded upload pump.
    sbuf_t *buf = twfTrackAcquired(sbufCreateWithPadding(2U * kTunnelPayloadHandoffBytes, 64));
    sbufAppendBytesInPlace(buf, "B", 1);
    submitAndHoldTransport(buf, false);
    tunnelNextUpstreamPayload(r.prev, r.main, runtimePayload("C", 1));
    runtimeTurn();
    runtimeTurn();
    halfduplexclient_pair_t *pair = halfduplexclientGetPair(r.client, r.main);
    twfRequire(r.upload_callbacks == 1 && uploadHeld() && ! tunnelWakePending(&pair->wake) &&
                   tunnelPayloadPending(r.upload, true) && tunnelReceiverPayloadPending(r.client, r.main, true) &&
                   tunnelNotifyPending(r.client, r.upload, true, kNotifyDelivery) &&
                   ! tunnelInputHasItem(r.client, r.main, true),
               "parked upload advanced the queue, polled or released pressure");
    twfReleasePayload(&r.gate);
    // The transport pressure change schedules a turn to release the source.
    runtimeTurn();
    twfRequire(r.upload_length == kHLFDIntroSize + 3 && ! uploadHeld() &&
                   memoryEqual(r.upload_bytes + kHLFDIntroSize, "ABC", 3),
               "unblock failed to deliver the upload in order");
    tunnelCloseFrom(r.download_next, r.download);
    runtimeTeardown();
}

static void caseParkedDownloadIntro(bool charge, bool overflow)
{
    twfSetCase(charge ? "HalfDuplexClient keeps upload storage charged during a blocked download intro"
                      : "HalfDuplexClient keeps upload bytes charged during a blocked download intro");
    memoryZero(&r, sizeof(r));
    r.mode = 16;
    runtimeSetup();
    submitAndHoldTransport(parkedUpload(charge), true);
    runtimeTurn();
    halfduplexclient_pair_t *pair = halfduplexclientGetPair(r.client, r.main);
    twfRequire(tunnelPayloadPending(r.download, true) && ! tunnelWakePending(&pair->wake) && ! r.download_callbacks &&
                   ! r.upload_callbacks && uploadHeld(),
               "blocked download intro advanced upload, polled or released the source");
    if (overflow)
    {
        tunnelNextUpstreamPayload(r.prev, r.main, runtimePayload("x", 1));
        twfRequire(tunnelReceiverPayloadPending(r.client, r.main, true) && tunnelInputHasItem(r.client, r.main, true),
                   "late input bypassed the full upload gate");
        tunnelDiscardInput(r.download_next, r.download, true);
        twfRequire(! lineIsAlive(r.main) && ! lineIsAlive(r.upload) && ! lineIsAlive(r.download) &&
                       ! r.download_callbacks && ! r.upload_callbacks,
                   "canceling the introduction left its upload alive");
    }
    else
    {
        twfReleasePayload(&r.gate);
        twfRequire(r.download_callbacks == 1 && r.upload_callbacks == 1 && r.upload_bytes[0] == kHLFDCmdUpload &&
                       memoryEqual(r.upload_bytes + kHLFDPairIdOffset, r.pair_id, kHLFDPairIdSize),
                   "download settlement did not release a matching upload intro");
        if (! charge)
        {
            twfRequire(r.upload_length == kHLFDIntroSize + kTunnelPayloadHandoffBytes && uploadHeld(),
                       "large upload failed to yield after the first piece");
            runtimeTurn();
            runtimeTurn();
        }
        twfRequire(r.upload_length == kHLFDIntroSize + (charge ? 0 : kLargeUpload) && ! uploadHeld(),
                   "a held upload failed to drain");
        tunnelCloseFrom(r.download_next, r.download);
    }
    runtimeTeardown();
}

static void caseQueuedInitAndBody(bool cancel)
{
    twfSetCase("HalfDuplex first body and Init in one traversal wait for a writable download");
    memoryZero(&r, sizeof(r));
    r.mode = 18;
    runtimeSetup();
    // The Init hold is visible before the client submits its introduction.
    // caseParkedDownloadIntro covers cancellation after submission.
    twfRequire(r.init_count == 2 && ! r.download_callbacks && ! r.upload_callbacks &&
                   ! tunnelPayloadPending(r.download, true) && tunnelInputBytes(r.client, r.main, true) == 1 &&
                   uploadHeld(),
               "the client sent an introduction through a download hold or lost the first upload");
    if (cancel)
    {
        tunnelCloseFrom(r.download_next, r.download);
        twfRequire(! r.download_callbacks && ! r.upload_callbacks && ! r.owner_finishes && r.owner_aborts,
                   "canceled introduction published the upload");
    }
    else
    {
        twfReleasePayload(&r.gate);
        runtimeTurn();
        twfRequire(r.download_callbacks == 1 && r.upload_callbacks == 1 && r.upload_length == kHLFDIntroSize + 1 &&
                       r.upload_bytes[kHLFDIntroSize] == 'A' &&
                       memoryEqual(r.upload_bytes + kHLFDPairIdOffset, r.pair_id, kHLFDPairIdSize),
                   "unblocked introductions used different routes, IDs or first bytes");
        tunnelCloseFrom(r.download_next, r.download);
    }
    runtimeTeardown();
}

static void runUploadFinishCases(void)
{
    caseRetiredUploadTail(false, false);
    caseRetiredUploadTail(true, false);
    caseRetiredUploadTail(false, true);
    caseRetiredUploadTail(true, true);
    caseRetiredUploadPressure(false);
    caseRetiredUploadPressure(true);
    caseRequiredUploadLost(false);
    caseRequiredUploadLost(true);
    caseUploadFinishKeepsResponse(kUploadFinishAfterStartup, false, false, false);
    caseUploadFinishKeepsResponse(kUploadFinishAfterStartup, false, false, true);
    caseUploadFinishKeepsResponse(kUploadFinishAfterStartup, true, false, false);
    caseUploadFinishKeepsResponse(kUploadFinishAfterStartup, false, true, false);
    caseUploadFinishKeepsResponse(kUploadFinishDuringDownloadInit, false, false, false);
    caseUploadFinishKeepsResponse(kUploadFinishDuringDownloadIntro, false, false, false);
    caseUploadFinishKeepsResponse(kUploadFinishDuringUploadIntro, false, false, false);
    caseUploadFinishKeepsResponse(kUploadFinishDuringUploadIntro, false, true, false);
}

int main(void)
{
    twfRequire(globalstateInitializeSecureRandom(), "secure random provider initialization failed");
    twfRequire(frandGlobalInit(), "fast random global initialization failed");
    frandInit();
    for (unsigned paths = 0; paths < 2; ++paths)
    {
        split_paths   = paths != 0;
        splice_inputs = false;
        caseParkedDownloadIntro(false, true);
        caseParkedDownloadIntro(true, true);
        caseParkedDownloadIntro(false, false);
        caseParkedDownloadIntro(true, false);
        caseParkedDelivery();
        caseHoldClearsBeforeRetry();
        caseSourceDeadline(false);
        caseSourceDeadline(true);
        caseDownloadEOFDuringDrain(false);
        caseDownloadEOFDuringDrain(true);
        caseQueuedInitAndBody(false);
        caseQueuedInitAndBody(true);
        for (unsigned mode = 0; mode < 16; ++mode)
            runRuntimeCase(mode);
        runUploadFinishCases();
        caseLargeReadyReentry();
        caseSynchronousSiblingCloseSurvivesReentrantMainFinish();
        caseDelayedPressure(false);
        caseDelayedPressure(true);
        caseReplyBacklogHoldsDownload();
        caseRetainingReaderHoldsDownload();
        for (source_close_case_t scenario = kSourceDrain; scenario <= kUploadDrainTimerRefused; ++scenario)
            caseSourceFinishDrainsUpload(scenario);
#if WW_HAVE_SPLICE
        splice_inputs = true;
        for (unsigned mode = 0; mode < 16; ++mode)
            runRuntimeCase(mode);
        runUploadFinishCases();
        caseLargeReadyReentry();
        caseSynchronousSiblingCloseSurvivesReentrantMainFinish();
        caseDelayedPressure(false);
        caseDelayedPressure(true);
        caseReplyBacklogHoldsDownload();
        caseRetainingReaderHoldsDownload();
        for (source_close_case_t scenario = kSourceDrain; scenario <= kUploadDrainTimerRefused; ++scenario)
            caseSourceFinishDrainsUpload(scenario);
#endif
    }
    frandThreadCleanup();
    frandGlobalCleanup();
    globalstateDestroySecureRandom();
    puts("halfduplexclient_reentrant_close_test: all cases passed");
    return 0;
}
