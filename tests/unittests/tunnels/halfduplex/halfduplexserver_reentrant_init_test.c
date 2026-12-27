/*
 * Covers: halfduplexserver reentrant init; the explicit inputs, callbacks and expected results below
 * define this suite.
 * Cases: caseFragmentedIntroPairsAndStripsCompletePrefix, caseSecondHalfOfPairIdParticipatesInMatching,
 * caseInvalidAndDuplicateRolesCloseLocally, caseSimultaneousOppositeRolesCannotBothMiss,
 * caseWaitingBoundary, caseSpliceFragments, caseSetupClosureAndRefusal, casePairingOrder; the driver
 * lists the remaining cases. Every scenario repeats for shared ingress and for
 * each role arriving through a paired secondary; callback destinations are checked.
 * Early download pressure and nested Init pressure retain the primary application path.
 * Transport close cases cover a paired receiver's route back to the closing upload transform, real
 * queue delivery and refusal, independent peer Finish, and worker-stop settlement.
 * CTest: waterwall.halfduplexserver_no_splice_unit; waterwall.halfduplexserver_reentrant_init_unit
 * Pair registration, matching and queued Init/Finish use indexed participants and pooled lines.
 * The barrier race case uses bare records only for the isolated map transaction.
 */
#include "HalfDuplexServer/structure.h"

#include "fixtures/controlled_clock.h"
#include "fixtures/managed_lines.h"
#include "fixtures/protocols/halfduplex_splice_fixture.h"
#include "tunnel_dispatch.h"

static bool fail_queue;
bool        __real_bufferqueueTryPushBack(buffer_queue_t *queue, sbuf_t **buf);
bool        __wrap_bufferqueueTryPushBack(buffer_queue_t *queue, sbuf_t **buf);
bool        __wrap_bufferqueueTryPushBack(buffer_queue_t *queue, sbuf_t **buf)
{
    if (fail_queue)
    {
        fail_queue = false;
        return false;
    }
    return __real_bufferqueueTryPushBack(queue, buf);
}

static bool splice_inputs;
// 0: primary ingress; 1: upload through peer; 2: download through peer; 3: both through peer.
static unsigned ingress_mode;
#include "wthread.h"

enum
{
    kTestLargeBufferSize = 4096
};

typedef enum transport_close_case_e
{
    kTransportCloseDelivered,
    kTransportCloseRefused,
    kTransportCloseSuperseded,
    kTransportCloseCanceled,
} transport_close_case_t;

typedef struct halfduplexserver_fixture_s
{
    twf_worker_env_t       env;
    twf_trace_t            trace;
    tunnel_chain_t        *chain;
    tunnel_t              *prev;
    tunnel_t              *halfduplex;
    tunnel_t              *next;
    tunnel_t              *peer;
    tunnel_t              *peer_prev;
    tunnel_t              *upload_tunnel;
    tunnel_t              *download_tunnel;
    line_t                *main_line;
    line_t                *upload_line;
    line_t                *download_line;
    line_t                *replacement_line;
    buffer_pool_t         *unavailable_pool_shortcut[1];
    uint32_t               scheduled_closes;
    bool                   buffer_shortcut_hidden;
    transport_close_case_t close_case;
    bool                   in_service_finish;
} halfduplexserver_fixture_t;

static halfduplexserver_fixture_t *g_fixture = NULL;

typedef struct pending_rendezvous_probe_s
{
    atomic_uint miss_count;
    atomic_bool first_miss_entered;
    atomic_bool release_first_miss;
    atomic_bool second_before_lock;
} pending_rendezvous_probe_t;

typedef struct pending_claim_thread_s
{
    halfduplexserver_tstate_t          *ts;
    halfduplexserver_lstate_t          *ls;
    halfduplex_pair_id_t                pair_id;
    bool                                is_upload;
    halfduplexserver_pending_decision_t decision;
} pending_claim_thread_t;

static pending_rendezvous_probe_t *g_pending_rendezvous_probe;

static void waitForPendingRendezvousFlag(const atomic_bool *flag, const char *message)
{
    const uint64_t deadline_us = getHRTimeUs() + UINT64_C(2000000);
    while (! atomicLoadExplicit((atomic_bool *) flag, memory_order_acquire))
    {
        twfRequire(getHRTimeUs() < deadline_us, message);
        YIELD_THREAD();
    }
}

void halfduplexserverPendingBeforeLockTestSeam(bool is_upload)
{
    pending_rendezvous_probe_t *probe = g_pending_rendezvous_probe;
    if (probe != NULL && ! is_upload)
    {
        atomicStoreExplicit(&probe->second_before_lock, true, memory_order_release);
    }
}

void halfduplexserverPendingMissTestSeam(bool is_upload)
{
    discard                     is_upload;
    pending_rendezvous_probe_t *probe = g_pending_rendezvous_probe;
    if (probe == NULL)
    {
        return;
    }

    const unsigned int previous = atomicAddExplicit(&probe->miss_count, 1U, memory_order_acq_rel);
    if (previous == 0U)
    {
        atomicStoreExplicit(&probe->first_miss_entered, true, memory_order_release);
        while (! atomicLoadExplicit(&probe->release_first_miss, memory_order_acquire))
        {
            YIELD_THREAD();
        }
    }
}

static WTHREAD_ROUTINE(pendingClaimThreadMain)
{
    pending_claim_thread_t *claim = userdata;
    claim->decision = halfduplexserverTestPendingClaim(claim->ts, claim->ls, claim->pair_id, claim->is_upload, NULL);
    return 0;
}

bool    __wrap_wloopDefer(wloop_t *loop, wloop_deferred_t *item, WLoopDeferredFn run, void *userdata);
bool    __real_wloopDefer(wloop_t *loop, wloop_deferred_t *item, WLoopDeferredFn run, void *userdata);
sbuf_t *__real_sbufAppendMerge(buffer_pool_t *pool, sbuf_t *restrict b1, sbuf_t *restrict b2);
sbuf_t *__wrap_sbufAppendMerge(buffer_pool_t *pool, sbuf_t *restrict b1, sbuf_t *restrict b2);

sbuf_t *__wrap_sbufAppendMerge(buffer_pool_t *pool, sbuf_t *restrict b1, sbuf_t *restrict b2)
{
    sbuf_t *merged = __real_sbufAppendMerge(pool, b1, b2);

    /* The merge recycles b2 inside ww's LTO unit, beyond the ordinary
     * bufferpoolReuseBuffer linker wrapper. Mirror that ownership settlement
     * in this test-only ledger. */
    twfLedgerForget(g_twf_buffers.live, &g_twf_buffers.live_count, b2);
    twfLedgerRemember(g_twf_buffers.recycled, &g_twf_buffers.recycled_count, b2, "too many merged buffers to track");
    if (merged != b1)
    {
        twfLedgerForget(g_twf_buffers.live, &g_twf_buffers.live_count, b1);
        twfLedgerRemember(
            g_twf_buffers.live, &g_twf_buffers.live_count, merged, "too many grown merged buffers to track");
    }
    return merged;
}

static bool refuse_next_defer;

bool __wrap_wloopDefer(wloop_t *loop, wloop_deferred_t *item, WLoopDeferredFn run, void *userdata)
{
    if (refuse_next_defer)
    {
        refuse_next_defer = false;
        return false;
    }
    if (g_fixture != NULL)
    {
        halfduplexserver_fixture_t *fixture = g_fixture;
        halfduplexserver_lstate_t  *ls      = lineGetState(fixture->upload_line, fixture->upload_tunnel);
        if (userdata != ls || item != &ls->close_deferred)
            return __real_wloopDefer(loop, item, run, userdata);
        twfRequire(ls->state == kCsTransportFinishPending && ls->ingress_tunnel == fixture->upload_tunnel,
                   "scheduled the wrong upload ingress");
        twfRequire(twfLineRefCount(fixture->upload_line) >= 3, "upload not held while its close was published");
        ++fixture->scheduled_closes;
        if (fixture->close_case == kTransportCloseRefused)
            return false;
    }
    return __real_wloopDefer(loop, item, run, userdata);
}

static void transportOwnerDownstreamFinish(tunnel_t *prev, line_t *line)
{
    halfduplexserver_fixture_t *fixture = g_fixture;
    twfRequire(fixture != NULL, "the transport owner ran outside the active fixture");
    tunnel_t *ingress = line == fixture->upload_line ? fixture->upload_tunnel : fixture->download_tunnel;
    twfRequire(prev == ingress->prev, "the wrong previous tunnel received the transport Finish");
    twfRequire(line == fixture->download_line || line == fixture->upload_line,
               "HalfDuplexServer finished an untracked transport synchronously");
    twfRequire(! fixture->in_service_finish && ! lineIsAlive(fixture->main_line),
               "a transport close interrupted the service's Init or Finish");
    ++fixture->trace.prev_finish;
    twfRecord(&fixture->trace, 'f');
    if (line == fixture->upload_line)
        return;

    fixture->replacement_line = twfObservedLine(prev);
    twfRequire(fixture->replacement_line != line,
               "the download allocation was released and reused while main Init was still active");

    /*
     * Any cleanup that resolves the pool through either transport after Init
     * returns will now fail. The pending buffer can only be recycled through
     * the pool pointer captured before the nested callback.
     */
    GSTATE.shortcut_buffer_pools    = fixture->unavailable_pool_shortcut;
    fixture->buffer_shortcut_hidden = true;
}

static void rejectMainLineInit(tunnel_t *next, line_t *main_line)
{
    halfduplexserver_fixture_t *fixture = g_fixture;
    twfRequire(fixture != NULL, "the rejecting tunnel ran outside the active fixture");
    twfRequire(next == fixture->next, "the wrong next tunnel received main Init");

    ++fixture->trace.next_init;
    twfRecord(&fixture->trace, 'I');

    halfduplexserver_lstate_t *main_ls = lineGetState(main_line, fixture->halfduplex);
    twfRequire(main_ls->upload_line == fixture->upload_line, "main Init referenced the wrong upload transport");
    twfRequire(main_ls->download_line == fixture->download_line, "main Init referenced the wrong download transport");
    twfRequireEqualU32(
        twfLineRefCount(fixture->upload_line), 2, "the upload transport reference was not held before main Init");
    twfRequireEqualU32(
        twfLineRefCount(fixture->download_line), 2, "the download transport reference was not held before main Init");

    lineRef(main_line);
    fixture->main_line         = main_line;
    fixture->in_service_finish = true;
    tunnelCloseFrom(next, main_line);
    twfRequire(lineIsAlive(main_line) && ! lineCanStartWork(main_line, next) && fixture->trace.prev_finish == 0,
               "rejected service retired another line inside Init");
    fixture->in_service_finish = false;
}

static tunnel_t *makeServer(tunnel_t *owner)
{
    tunnel_t *t = tunnelCreate(NULL, kTunnelStateSize + sizeof(halfduplexserver_worker_t), kLineStateSize);
    twfRequire(t != NULL, "failed to construct HalfDuplexServer");
    halfduplexserver_tstate_t *ts = tunnelGetState(t);
    ts->owner                     = owner != NULL ? owner : t;
    if (owner == NULL)
    {
        mutexInit(&ts->pending_line_maps_mutex);
        ts->pending_line_maps_mutex_initialized = true;
        ts->upload_line_map                     = hmap_cons_t_with_capacity(kHmapCap);
        ts->download_line_map                   = hmap_cons_t_with_capacity(kHmapCap);
    }
    t->onLineCleanup = halfduplexserverCleanup;
    t->fnInitU    = halfduplexserverTunnelUpstreamInit;
    t->fnPauseU   = halfduplexserverTunnelUpstreamPause;
    t->fnResumeU  = halfduplexserverTunnelUpstreamResume;
    t->fnPayloadU = halfduplexserverTunnelUpstreamPayload;
    t->fnFinishU  = halfduplexserverTunnelUpstreamFinish;
    t->fnEstD     = halfduplexserverTunnelDownstreamEst;
    t->fnPauseD   = halfduplexserverTunnelDownstreamPause;
    t->fnResumeD  = halfduplexserverTunnelDownstreamResume;
    t->fnPayloadD = halfduplexserverTunnelDownstreamPayload;
    t->fnFinishD  = halfduplexserverTunnelDownstreamFinish;
    return t;
}

static void fixtureSetup(halfduplexserver_fixture_t *fixture)
{
    memoryZero(fixture, sizeof(*fixture));
    twfWorkerEnvSetup(&fixture->env, kTestLargeBufferSize, 0);

    fixture->prev       = twfCreatePrevTunnel(&fixture->trace);
    fixture->halfduplex = makeServer(NULL);
    fixture->next       = twfCreateNextTunnel(&fixture->trace);
    tunnelBind(fixture->prev, fixture->halfduplex);
    tunnelBind(fixture->halfduplex, fixture->next);
    fixture->prev->fnFinishD = transportOwnerDownstreamFinish;
    fixture->next->fnInitU = rejectMainLineInit;

    fixture->upload_tunnel = fixture->download_tunnel = fixture->halfduplex;
    if (ingress_mode != 0)
    {
        fixture->peer      = makeServer(fixture->halfduplex);
        fixture->peer_prev = twfCreatePrevTunnel(&fixture->trace);
        tunnelBind(fixture->peer_prev, fixture->peer);
        fixture->peer_prev->fnFinishD = transportOwnerDownstreamFinish;
        if (ingress_mode == 1 || ingress_mode == 3)
            fixture->upload_tunnel = fixture->peer;
        if (ingress_mode == 2 || ingress_mode == 3)
            fixture->download_tunnel = fixture->peer;
    }
    tunnel_t *path[] = {fixture->prev, fixture->halfduplex, fixture->next, fixture->peer_prev, fixture->peer};
    fixture->chain   = twfChainCreate(path, fixture->peer ? 5 : 3, false);

    g_fixture = fixture;
}

static line_t *createTransportLine(halfduplexserver_fixture_t *fixture, bool upload)
{
    tunnel_t *ingress = upload ? fixture->upload_tunnel : fixture->download_tunnel;
    line_t   *line    = twfObservedLine(ingress->prev);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(line), IP_PROTO_TCP);
    tunnelNextUpstreamInit(ingress->prev, line);
    return line;
}

static sbuf_t *createIntroBuffer(halfduplexserver_fixture_t *fixture, bool upload)
{
    uint8_t intro[kHLFDIntroSize]                 = {0};
    intro[kHLFDCommandOffset]                     = upload ? kHLFDCmdUpload : kHLFDCmdDownload;
    static const uint8_t pair_id[kHLFDPairIdSize] = {
        0x25,
        0x11,
        0x42,
        0x73,
        0x19,
        0xA4,
        0xC8,
        0x5E,
        0x91,
        0x6B,
        0xD4,
        0x08,
        0x32,
        0xE7,
        0x5A,
        0xCC,
    };
    memoryCopy(intro + kHLFDPairIdOffset, pair_id, sizeof(pair_id));

    return halfduplexTestBytes(fixture->env.pool, intro, sizeof(intro), splice_inputs, 3);
}

static void sendIntro(halfduplexserver_fixture_t *fixture, line_t *line, bool upload)
{
    tunnelUpstreamPayload(
        upload ? fixture->upload_tunnel : fixture->download_tunnel, line, createIntroBuffer(fixture, upload));
}

static void fixtureTeardown(halfduplexserver_fixture_t *fixture)
{
    if (fixture->buffer_shortcut_hidden)
    {
        GSTATE.shortcut_buffer_pools    = fixture->env.pool_shortcut;
        fixture->buffer_shortcut_hidden = false;
    }

    twfReleaseObservedLine(fixture->upload_line);
    twfReleaseObservedLine(fixture->download_line);
    twfReleaseObservedLine(fixture->main_line);
    tunnelCloseFrom(fixture->replacement_line->creator, fixture->replacement_line);
    twfReleaseObservedLine(fixture->replacement_line);

    twfRequireNoLeakedBuffers();
    twfChainDestroy(fixture->chain);
    tunnelDestroy(fixture->next);
    halfduplexserverTunnelDestroy(fixture->halfduplex, wwLifecycleStartupRollback());
    tunnelDestroy(fixture->prev);
    if (fixture->peer != NULL)
    {
        halfduplexserverTunnelDestroy(fixture->peer, wwLifecycleStartupRollback());
        tunnelDestroy(fixture->peer_prev);
    }
    g_fixture = NULL;
}

static void runRejectedPairingCase(bool upload_first, transport_close_case_t close_case)
{
    twfSetCase(upload_first ? "HalfDuplexServer upload-first rejected main Init"
                            : "HalfDuplexServer download-first rejected main Init");

    halfduplexserver_fixture_t fixture;
    fixtureSetup(&fixture);
    fixture.close_case = close_case;

    if (upload_first)
    {
        fixture.upload_line = createTransportLine(&fixture, true);
        sendIntro(&fixture, fixture.upload_line, true);
        fixture.download_line = createTransportLine(&fixture, false);
        sendIntro(&fixture, fixture.download_line, false);
    }
    else
    {
        fixture.download_line = createTransportLine(&fixture, false);
        sendIntro(&fixture, fixture.download_line, false);
        fixture.upload_line = createTransportLine(&fixture, true);
        sendIntro(&fixture, fixture.upload_line, true);
    }

    twfRequire(! lineIsAlive(fixture.main_line), "rejected main survived Init");
    const bool direct_download = fixture.download_tunnel == fixture.halfduplex;
    const bool refused         = close_case == kTransportCloseRefused;
    const bool fallback        = refused && fixture.upload_tunnel == fixture.halfduplex;
    twfRequireEqualU32(fixture.trace.next_init, 1, "service Init count");
    twfRequireEqualU32(fixture.trace.prev_finish,
                       (unsigned) direct_download + fallback,
                       "secondary notification ran inside another tunnel's callback");
    twfRequireEqualU32(fixture.scheduled_closes, 1, "the upload transport close was not scheduled exactly once");
    twfRequireEqualU32(twfRecycleCount(),
                       splice_inputs && WW_HAVE_SPLICE ? 4 : 2,
                       "intro buffers and materialized outputs were not recycled exactly once");
    twfRequire(lineIsAlive(fixture.upload_line) != fallback, "upload close admission order changed");
    if (! refused)
    {
        halfduplexserver_lstate_t *ls = lineGetState(fixture.upload_line, fixture.upload_tunnel);
        twfRequire(wloopDeferPending(&ls->close_deferred), "accepted close lost its continuation");
    }
    if (close_case == kTransportCloseSuperseded)
        tunnelCloseFrom(fixture.upload_tunnel->prev, fixture.upload_line);
    if (close_case == kTransportCloseCanceled)
        halfduplexserverQuiesceDrains(fixture.halfduplex, 0, NULL);
    else
        twfRequire(wloopProcessEvents(fixture.env.loop, 0) >= 0, "deferred close did not dispatch");
    halfduplexserverStopDrains(fixture.halfduplex, 0, NULL);
    twfRequire(fixture.buffer_shortcut_hidden, "the download owner did not run");
    twfRequireEqualText(fixture.trace.seq,
                        close_case == kTransportCloseSuperseded ? "eeIf" : "eeIff",
                        "upload Finish was lost or reflected");
    fixtureTeardown(&fixture);
}

typedef struct halfduplexserver_protocol_fixture_s
{
    twf_worker_env_t env;
    twf_trace_t      trace;
    tunnel_chain_t  *chain;
    tunnel_t        *prev;
    tunnel_t        *halfduplex;
    tunnel_t        *next;
    tunnel_t        *peer;
    tunnel_t        *peer_prev;
    line_t          *transport_lines[4];
    line_t          *observed[8];
    unsigned         observed_count;
    line_t          *observed_main;
    line_t          *closing_owner;
    unsigned         remote_finishes;
    tunnel_t        *transport_tunnels[4];
    line_t          *main_line;
    uint8_t          forwarded_payload[64];
    uint32_t         forwarded_length;
    uint32_t         transport_finish_count, service_aborts;
    line_t          *closing_transport;
    tunnel_t        *paired_owner;
    line_t          *paired_upload;
    line_t          *paired_download;
    uint32_t         main_init_count;
} halfduplexserver_protocol_fixture_t;

static halfduplexserver_protocol_fixture_t *g_protocol_fixture;
static uint32_t                             g_protocol_pool_size = kTestLargeBufferSize;
static bool                                 refuse_close_timer;

wtimer_t *__real_wtimerAddDeadline(wloop_t *loop, wtimer_cb callback, uint32_t delay_ms);
wtimer_t *__wrap_wtimerAddDeadline(wloop_t *loop, wtimer_cb callback, uint32_t delay_ms);
wtimer_t *__wrap_wtimerAddDeadline(wloop_t *loop, wtimer_cb callback, uint32_t delay_ms)
{
    return refuse_close_timer ? NULL : __real_wtimerAddDeadline(loop, callback, delay_ms);
}

static tunnel_t *protocolIngress(halfduplexserver_protocol_fixture_t *fixture, line_t *line)
{
    for (size_t index = 0; index < ARRAY_SIZE(fixture->transport_lines); ++index)
        if (fixture->transport_lines[index] == line)
            return fixture->transport_tunnels[index];
    twfRequire(false, "transport has no registered ingress");
    return NULL;
}

static void protocolRetireTransport(halfduplexserver_protocol_fixture_t *fixture, line_t *line)
{
    bool found = false;
    for (size_t index = 0; index < ARRAY_SIZE(fixture->transport_lines); ++index)
    {
        if (fixture->transport_lines[index] == line)
        {
            fixture->transport_lines[index] = NULL;
            found                           = true;
            break;
        }
    }
    twfRequire(found, "protocol fixture finished an unknown transport line");
    ++fixture->transport_finish_count;
}

static void protocolTransportFinish(tunnel_t *prev, line_t *line)
{
    halfduplexserver_protocol_fixture_t *fixture = g_protocol_fixture;
    twfRequire(fixture != NULL && prev == protocolIngress(fixture, line)->prev,
               "protocol fixture finished through the wrong transport predecessor");
    if (fixture->paired_owner != NULL)
    {
        return;
    }
    twfRequire(fixture->closing_transport == NULL || fixture->closing_transport == line,
               "a sibling notification ran inside the originating transport close");
    ++fixture->remote_finishes;
}

static void protocolOwnerCleanup(tunnel_t *owner, line_t *line, line_cleanup_reason_t reason)
{
    discard reason;
    twfRequire(owner == line->creator, "transport cleanup used a foreign slot");
    protocolRetireTransport(g_protocol_fixture, line);
}

static void protocolServiceCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    halfduplexserver_protocol_fixture_t *fixture = g_protocol_fixture;
    twfRequire(t == fixture->next && line == fixture->observed_main, "service cleanup lost its association");
    if (reason == kLineCleanupAbort)
        ++fixture->service_aborts;
    fixture->main_line = NULL;
}

static void pairedTransportUpstreamFinish(tunnel_t *middle, line_t *line)
{
    discard                              middle;
    halfduplexserver_protocol_fixture_t *fixture = g_protocol_fixture;
    twfRequire(fixture->closing_transport != line, "download Finish returned to the closing upload transform");
}

static void pairedOwnerDownstreamFinish(tunnel_t *t, line_t *line)
{
    halfduplexserver_protocol_fixture_t *fixture = g_protocol_fixture;
    twfRequire(t == fixture->paired_owner, "paired Finish reached the wrong owner");
    if (line == fixture->paired_upload)
    {
        // After the intros, upload Finish only retires the upload.
        fixture->paired_upload = NULL;
    }
    else
    {
        twfRequire(line == fixture->paired_download, "paired owner received an unrelated Finish");
        fixture->paired_download = NULL;
        // A download loss finishes the live upload, as HalfDuplexClient does.
        line_t *upload         = fixture->paired_upload;
        fixture->paired_upload = NULL;
        if (upload != NULL)
        {
            tunnelCloseFrom(t, upload);
        }
    }
}

static void protocolMainInit(tunnel_t *next, line_t *line)
{
    halfduplexserver_protocol_fixture_t *fixture = g_protocol_fixture;
    twfRequire(fixture != NULL && next == fixture->next, "protocol fixture initialized through the wrong target");
    twfRequire(fixture->main_line == NULL, "protocol fixture created more than one main line");
    fixture->main_line = fixture->observed_main = line;
    lineRef(line);
    ++fixture->main_init_count;
}

static void protocolMainPayload(tunnel_t *next, line_t *line, sbuf_t *buf)
{
    halfduplexserver_protocol_fixture_t *fixture = g_protocol_fixture;
    twfRequire(fixture != NULL && next == fixture->next && line == fixture->main_line,
               "protocol fixture forwarded payload on the wrong main line");
    twfRequire(sbufGetLength(buf) <= sizeof(fixture->forwarded_payload),
               "protocol fixture payload exceeded the capture buffer");

    buf = halfduplexTestMaterialize(fixture->env.pool, buf);
    twfRequire(sbufGetHeadroom(buf) >= 64, "server output lost onward padding");
    fixture->forwarded_length = sbufGetLength(buf);
    memoryCopy(fixture->forwarded_payload, sbufGetRawPtr(buf), fixture->forwarded_length);
    lineReuseBuffer(line, buf);
}

static void protocolFixtureSetupOwner(halfduplexserver_protocol_fixture_t *fixture, bool paired)
{
    memoryZero(fixture, sizeof(*fixture));
    twfWorkerEnvSetupWithBufferSizes(&fixture->env,
                                     min(g_protocol_pool_size, (uint32_t) LARGE_BUFFER_SIZE_RAM_HIGH),
                                     min(g_protocol_pool_size, (uint32_t) LARGE_BUFFER_SIZE_RAM_HIGH),
                                     64,
                                     SPLICE_PAYLOAD_LIMIT,
                                     g_protocol_pool_size);

    fixture->prev       = twfCreatePrevTunnel(&fixture->trace);
    fixture->halfduplex = makeServer(NULL);
    fixture->next       = twfCreateNextTunnel(&fixture->trace);
    tunnelBind(fixture->prev, fixture->halfduplex);
    tunnelBind(fixture->halfduplex, fixture->next);
    fixture->prev->fnFinishD  = protocolTransportFinish;
    fixture->next->onLineCleanup = protocolServiceCleanup;
    fixture->next->fnInitU    = protocolMainInit;
    fixture->next->fnPayloadU = protocolMainPayload;

    if (ingress_mode != 0)
    {
        fixture->peer      = makeServer(fixture->halfduplex);
        fixture->peer_prev = twfCreatePrevTunnel(&fixture->trace);
        tunnelBind(fixture->peer_prev, fixture->peer);
        fixture->peer_prev->fnFinishD = protocolTransportFinish;
    }
    if (paired)
    {
        fixture->paired_owner = tunnelCreate(NULL, 0, 0);
        twfRequire(fixture->paired_owner != NULL, "failed to create paired transport owner");
        fixture->paired_owner->fnFinishD = pairedOwnerDownstreamFinish;
        tunnelBind(fixture->paired_owner, fixture->prev);
        fixture->prev->fnFinishU = pairedTransportUpstreamFinish;
        if (fixture->peer_prev != NULL)
        {
            tunnelBindDown(fixture->paired_owner, fixture->peer_prev);
            fixture->peer_prev->fnFinishU = pairedTransportUpstreamFinish;
        }
    }
    if (paired)
        fixture->paired_owner->onLineCleanup = protocolOwnerCleanup;
    else
    {
        fixture->prev->onLineCleanup = protocolOwnerCleanup;
        if (fixture->peer_prev)
            fixture->peer_prev->onLineCleanup = protocolOwnerCleanup;
    }
    tunnel_t *path[] = {
        fixture->prev, fixture->halfduplex, fixture->next, fixture->peer_prev, fixture->peer, fixture->paired_owner};
    uint16_t count = fixture->peer ? 5 : 3;
    if (paired)
        path[count++] = fixture->paired_owner;
    fixture->chain = twfChainCreate(path, count, false);

    g_protocol_fixture = fixture;
}

static void protocolFixtureSetup(halfduplexserver_protocol_fixture_t *fixture)
{
    protocolFixtureSetupOwner(fixture, false);
}

static line_t *protocolCreateTransport(halfduplexserver_protocol_fixture_t *fixture)
{
    for (size_t index = 0; index < ARRAY_SIZE(fixture->transport_lines); ++index)
    {
        if (fixture->transport_lines[index] == NULL)
        {
            fixture->transport_tunnels[index] =
                ingress_mode == 3 || (ingress_mode != 0 && index % 2 == ingress_mode - 1) ? fixture->peer
                                                                                          : fixture->halfduplex;
            tunnel_t *entry                 = fixture->transport_tunnels[index]->prev;
            tunnel_t *owner                 = fixture->paired_owner != NULL ? fixture->paired_owner : entry;
            line_t   *line                  = twfObservedLine(owner);
            fixture->transport_lines[index] = line;
            twfRequire(fixture->observed_count < ARRAY_SIZE(fixture->observed), "transport observer capacity");
            fixture->observed[fixture->observed_count++] = line;
            addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(line), IP_PROTO_TCP);
            if (fixture->paired_owner != NULL)
                tunnelSelectUpstreamInit(owner, line, entry);
            else
                tunnelNextUpstreamInit(owner, line);
            return line;
        }
    }
    twfRequire(false, "protocol fixture exhausted its transport slots");
    return NULL;
}

static void protocolSendBytes(halfduplexserver_protocol_fixture_t *fixture, line_t *line, const uint8_t *bytes,
                              uint32_t length)
{
    sbuf_t *buf = halfduplexTestBytes(fixture->env.pool,
                                      bytes,
                                      length,
                                      splice_inputs && length <= 64000,
                                      (uint16_t) (length > 4096 ? length - 1000 : length / 2));
    tunnelUpstreamPayload(protocolIngress(fixture, line), line, buf);
}

static void protocolBuildIntro(uint8_t intro[kHLFDIntroSize], uint8_t command, const uint8_t pair_id[kHLFDPairIdSize])
{
    intro[kHLFDCommandOffset] = command;
    memoryCopy(intro + kHLFDPairIdOffset, pair_id, kHLFDPairIdSize);
}

static void protocolCloseMain(halfduplexserver_protocol_fixture_t *fixture)
{
    if (fixture->main_line != NULL)
    {
        line_t *main_line  = fixture->main_line;
        fixture->main_line = NULL;
        tunnelCloseFrom(fixture->next, main_line);
    }
}

static void protocolDispatchPendingTransport(halfduplexserver_protocol_fixture_t *fixture)
{
    twfRequire(wloopProcessEvents(fixture->env.loop, 0) >= 0, "pending transport Finish did not dispatch");
}

static void protocolDispatchServiceAndTransport(halfduplexserver_protocol_fixture_t *fixture)
{
    /* The upload gate can release C and Finish on the first turn. A
     * secondary hands off the service drain, then the last transport. */
    for (unsigned turn = 1; turn <= 3; ++turn)
    {
        twfRequire(wloopProcessEvents(fixture->env.loop, 0) >= 0, "deferred close work did not dispatch");
    }
}

static void protocolFixtureTeardown(halfduplexserver_protocol_fixture_t *fixture)
{
    protocolCloseMain(fixture);
    for (size_t index = 0; index < ARRAY_SIZE(fixture->transport_lines); ++index)
    {
        line_t *line = fixture->transport_lines[index];
        if (line != NULL)
        {
            tunnelCloseFrom(line->creator, line);
        }
    }

    halfduplexserverStopDrains(fixture->halfduplex, 0, NULL);
    for (unsigned i = 0; i < fixture->observed_count; ++i)
        twfReleaseObservedLine(fixture->observed[i]);
    if (fixture->observed_main != NULL)
        twfReleaseObservedLine(fixture->observed_main);
    twfRequireNoLeakedBuffers();
    twfChainDestroy(fixture->chain);
    tunnelDestroy(fixture->next);
    halfduplexserverTunnelDestroy(fixture->halfduplex, wwLifecycleStartupRollback());
    tunnelDestroy(fixture->prev);
    if (fixture->peer != NULL)
    {
        halfduplexserverTunnelDestroy(fixture->peer, wwLifecycleStartupRollback());
        tunnelDestroy(fixture->peer_prev);
    }
    g_protocol_fixture = NULL;
    twfWorkerEnvTeardown(&fixture->env);
}

static const uint8_t drain_pair_id[kHLFDPairIdSize] = {0x87};
static line_t       *last_intro_line;

static void flushLastIntro(tunnel_t *middle, line_t *line)
{
    halfduplexserver_protocol_fixture_t *f = g_protocol_fixture;
    if (line == last_intro_line)
    {
        const bool upload = line == f->paired_upload;
        uint8_t    intro[kHLFDIntroSize + 1];
        protocolBuildIntro(intro, upload ? kHLFDCmdUpload : kHLFDCmdDownload, drain_pair_id);
        intro[kHLFDIntroSize] = 'u';
        last_intro_line       = NULL;
        tunnelNextUpstreamPayload(
            middle, line, halfduplexTestBytes(f->env.pool, intro, kHLFDIntroSize + upload, splice_inputs, 3));
    }
}

static void caseLastIntroDuringWorkerDrain(bool late_upload)
{
    twfSetCase("HalfDuplexServer cannot publish a service after its last worker drain");
    halfduplexserver_protocol_fixture_t f;
    protocolFixtureSetupOwner(&f, true);
    f.paired_upload   = protocolCreateTransport(&f);
    f.paired_download = protocolCreateTransport(&f);
    line_t *first     = late_upload ? f.paired_download : f.paired_upload;
    line_t *last      = late_upload ? f.paired_upload : f.paired_download;
    uint8_t intro[kHLFDIntroSize];
    protocolBuildIntro(intro, late_upload ? kHLFDCmdDownload : kHLFDCmdUpload, drain_pair_id);
    protocolSendBytes(&f, first, intro, sizeof(intro));
    halfduplexserver_tstate_t *ts = tunnelGetState(f.halfduplex);
    twfRequire(hmap_cons_t_size(late_upload ? &ts->download_line_map : &ts->upload_line_map) == 1,
               "first half did not wait for the late intro");
    last_intro_line                         = last;
    protocolIngress(&f, last)->prev->fnFinishU = flushLastIntro;
    wloopBeginQuiesce(f.env.loop);
    tunnelDispatchQuiesce(&f.env.worker);
    halfduplexserverQuiesceDrains(f.halfduplex, 0, NULL);
    wloopQuiesceNormalWork(f.env.loop);
    atomicStoreExplicit(&f.env.worker.lifecycle, kWorkerLifecycleDrainRequested, memory_order_release);
    tunnelDispatchDrain(&f.env.worker);
    halfduplexserverStopDrains(f.halfduplex, 0, NULL);
    // A different owner's Stop must clean its line without re-entering
    // the middle protocol that would flush the last half of this pair.
    tunnelCloseFrom(f.paired_owner, last);
    twfRequire(last_intro_line == last && ! ts->workers[0].services, "late intro ran during worker drain");
    last_intro_line = NULL;
    tunnelCloseFrom(f.paired_owner, first);
    twfRequire(! f.main_init_count && ! ts->workers[0].services && ! ts->workers[0].drains &&
                   ! hmap_cons_t_size(&ts->upload_line_map) && ! hmap_cons_t_size(&ts->download_line_map),
               "late intro reopened the drained service inventory");
    twfRequire(f.transport_finish_count == 2 && ! f.remote_finishes, "worker drain reflected a transport Finish");
    protocolFixtureTeardown(&f);
    tunnelDestroy(f.paired_owner);
}

static void caseFragmentedIntroPairsAndStripsCompletePrefix(void)
{
    twfSetCase("HalfDuplexServer fragmented 17-byte intro pairs and strips the upload prefix");
    halfduplexserver_protocol_fixture_t fixture;
    protocolFixtureSetup(&fixture);

    static const uint8_t pair_id[kHLFDPairIdSize] = {
        0x10,
        0x11,
        0x12,
        0x13,
        0x14,
        0x15,
        0x16,
        0x17,
        0x80,
        0x81,
        0x82,
        0x83,
        0x84,
        0x85,
        0x86,
        0x87,
    };
    static const uint8_t payload[] = {0xDE, 0xAD, 0xBE, 0xEF};
    uint8_t              upload_intro[kHLFDIntroSize];
    uint8_t              download_intro[kHLFDIntroSize];
    protocolBuildIntro(upload_intro, kHLFDCmdUpload, pair_id);
    protocolBuildIntro(download_intro, kHLFDCmdDownload, pair_id);

    line_t *upload_line = protocolCreateTransport(&fixture);
    protocolSendBytes(&fixture, upload_line, upload_intro, 1);
    protocolSendBytes(&fixture, upload_line, upload_intro + 1, kHLFDIntroSize - 1);
    protocolSendBytes(&fixture, upload_line, payload, sizeof(payload));

    line_t *download_line = protocolCreateTransport(&fixture);
    protocolSendBytes(&fixture, download_line, download_intro, kHLFDIntroSize - 1);
    twfRequireEqualU32(fixture.main_init_count, 0, "16-byte download fragment completed the intro too early");
    protocolSendBytes(&fixture, download_line, download_intro + kHLFDIntroSize - 1, 1);

    protocolDispatchPendingTransport(&fixture);
    halfduplexserver_tstate_t *ts = tunnelGetState(fixture.halfduplex);
    twfRequireEqualU32(fixture.main_init_count, 1, "matching full IDs did not create exactly one main line");
    twfRequireEqualU32(fixture.forwarded_length, sizeof(payload), "upload intro bytes leaked into user payload");
    twfRequire(memoryEqual(fixture.forwarded_payload, payload, sizeof(payload)),
               "the forwarded first upload payload changed after intro removal");
    twfRequireEqualU32(
        (uint32_t) hmap_cons_t_size(&ts->upload_line_map), 0, "paired upload remained in the waiting map");
    twfRequireEqualU32(
        (uint32_t) hmap_cons_t_size(&ts->download_line_map), 0, "paired download remained in the waiting map");

    protocolFixtureTeardown(&fixture);
}

static void caseSecondHalfOfPairIdParticipatesInMatching(void)
{
    twfSetCase("HalfDuplexServer compares all 128 pair-ID bits");
    halfduplexserver_protocol_fixture_t fixture;
    protocolFixtureSetup(&fixture);

    uint8_t pair_id_a[kHLFDPairIdSize] = {
        0x20,
        0x21,
        0x22,
        0x23,
        0x24,
        0x25,
        0x26,
        0x27,
        0x30,
        0x31,
        0x32,
        0x33,
        0x34,
        0x35,
        0x36,
        0x37,
    };
    uint8_t pair_id_b[kHLFDPairIdSize];
    memoryCopy(pair_id_b, pair_id_a, sizeof(pair_id_b));
    pair_id_b[kHLFDPairIdSize - 1] ^= 0x01;

    uint8_t upload_intro[kHLFDIntroSize];
    uint8_t download_intro[kHLFDIntroSize];
    protocolBuildIntro(upload_intro, kHLFDCmdUpload, pair_id_a);
    protocolBuildIntro(download_intro, kHLFDCmdDownload, pair_id_b);
    protocolSendBytes(&fixture, protocolCreateTransport(&fixture), upload_intro, sizeof(upload_intro));
    protocolSendBytes(&fixture, protocolCreateTransport(&fixture), download_intro, sizeof(download_intro));

    halfduplexserver_tstate_t *ts = tunnelGetState(fixture.halfduplex);
    twfRequireEqualU32(fixture.main_init_count, 0, "IDs differing only in the second 64-bit half cross-paired");
    twfRequireEqualU32(
        (uint32_t) hmap_cons_t_size(&ts->upload_line_map), 1, "unmatched upload was not retained independently");
    twfRequireEqualU32(
        (uint32_t) hmap_cons_t_size(&ts->download_line_map), 1, "unmatched download was not retained independently");

    protocolFixtureTeardown(&fixture);
}

static void caseInvalidAndDuplicateRolesCloseLocally(void)
{
    twfSetCase("HalfDuplexServer rejects invalid and duplicate exact roles");
    halfduplexserver_protocol_fixture_t fixture;
    protocolFixtureSetup(&fixture);

    static const uint8_t pair_id[kHLFDPairIdSize] = {
        0x40,
        0x41,
        0x42,
        0x43,
        0x44,
        0x45,
        0x46,
        0x47,
        0x50,
        0x51,
        0x52,
        0x53,
        0x54,
        0x55,
        0x56,
        0x57,
    };
    uint8_t intro[kHLFDIntroSize];

    protocolBuildIntro(intro, 0x7E, pair_id);
    protocolSendBytes(&fixture, protocolCreateTransport(&fixture), intro, sizeof(intro));

    halfduplexserver_tstate_t *ts = tunnelGetState(fixture.halfduplex);
    twfRequireEqualU32(fixture.transport_finish_count, 1, "invalid role did not close its transport exactly once");
    twfRequireEqualU32((uint32_t) hmap_cons_t_size(&ts->upload_line_map), 0, "invalid role entered the upload map");
    twfRequireEqualU32((uint32_t) hmap_cons_t_size(&ts->download_line_map), 0, "invalid role entered the download map");

    protocolBuildIntro(intro, kHLFDCmdUpload, pair_id);
    protocolSendBytes(&fixture, protocolCreateTransport(&fixture), intro, sizeof(intro));
    protocolSendBytes(&fixture, protocolCreateTransport(&fixture), intro, sizeof(intro));
    twfRequireEqualU32(
        fixture.transport_finish_count, 2, "duplicate same-role intro did not close only the duplicate transport");
    twfRequireEqualU32((uint32_t) hmap_cons_t_size(&ts->upload_line_map),
                       1,
                       "duplicate same-role handling changed the original waiting entry");
    twfRequireEqualU32(
        (uint32_t) hmap_cons_t_size(&ts->download_line_map), 0, "duplicate upload entered the download map");

    protocolFixtureTeardown(&fixture);
}

static void caseSimultaneousOppositeRolesCannotBothMiss(void)
{
    twfSetCase("HalfDuplexServer lock-linearizes simultaneous opposite-role rendezvous");

    halfduplexserver_tstate_t ts;
    memoryZero(&ts, sizeof(ts));
    mutexInit(&ts.pending_line_maps_mutex);
    ts.pending_line_maps_mutex_initialized = true;
    ts.upload_line_map                     = hmap_cons_t_with_capacity(kHmapCap);
    ts.download_line_map                   = hmap_cons_t_with_capacity(kHmapCap);

    line_t                    upload_line   = {.wid = 0};
    line_t                    download_line = {.wid = 1};
    halfduplexserver_lstate_t upload_ls;
    halfduplexserver_lstate_t download_ls;
    memoryZero(&upload_ls, sizeof(upload_ls));
    memoryZero(&download_ls, sizeof(download_ls));
    upload_ls.upload_line     = &upload_line;
    download_ls.download_line = &download_line;

    const halfduplex_pair_id_t pair_id = {.bytes = {
                                              0x61,
                                              0x62,
                                              0x63,
                                              0x64,
                                              0x65,
                                              0x66,
                                              0x67,
                                              0x68,
                                              0x71,
                                              0x72,
                                              0x73,
                                              0x74,
                                              0x75,
                                              0x76,
                                              0x77,
                                              0x78,
                                          }};

    pending_rendezvous_probe_t probe;
    memoryZero(&probe, sizeof(probe));
    atomic_init(&probe.miss_count, 0);
    atomic_init(&probe.first_miss_entered, false);
    atomic_init(&probe.release_first_miss, false);
    atomic_init(&probe.second_before_lock, false);
    g_pending_rendezvous_probe = &probe;

    pending_claim_thread_t upload_claim   = {.ts = &ts, .ls = &upload_ls, .pair_id = pair_id, .is_upload = true};
    pending_claim_thread_t download_claim = {.ts = &ts, .ls = &download_ls, .pair_id = pair_id, .is_upload = false};
    wthread_t              upload_thread;
    wthread_t              download_thread;

    twfRequire(threadCreate(&upload_thread, pendingClaimThreadMain, &upload_claim) == kWThreadErrorNone,
               "failed to start the upload rendezvous thread");
    waitForPendingRendezvousFlag(&probe.first_miss_entered,
                                 "the upload rendezvous did not pause after its opposite-role miss");

    twfRequire(! mutexTryLock(&ts.pending_line_maps_mutex),
               "the opposite-role miss seam did not retain the pending-map transaction lock");

    twfRequire(threadCreate(&download_thread, pendingClaimThreadMain, &download_claim) == kWThreadErrorNone,
               "failed to start the download rendezvous thread");
    waitForPendingRendezvousFlag(&probe.second_before_lock,
                                 "the download rendezvous did not reach the shared transaction lock");

    atomicStoreExplicit(&probe.release_first_miss, true, memory_order_release);
    twfRequire(threadJoin(upload_thread) == 0, "failed to join the upload rendezvous thread");
    twfRequire(threadJoin(download_thread) == 0, "failed to join the download rendezvous thread");
    g_pending_rendezvous_probe = NULL;

    twfRequireEqualU32((uint32_t) atomicLoadExplicit(&probe.miss_count, memory_order_acquire),
                       1,
                       "simultaneous opposite roles both observed a missing peer");
    twfRequire(upload_claim.decision.result == kHalfDuplexServerPendingInserted,
               "the first opposite-role arrival was not published while holding the transaction lock");
    twfRequire(download_claim.decision.result == kHalfDuplexServerPendingMatchedRemote &&
                   download_claim.decision.target_wid == 0,
               "the concurrent opposite-role arrival did not select the pending peer's worker");
    twfRequire(download_claim.decision.peer == NULL,
               "the cross-WID decision exposed a borrowed peer line-state pointer");
    twfRequireEqualU32((uint32_t) hmap_cons_t_size(&ts.upload_line_map),
                       1,
                       "the cross-WID decision removed its peer before piping completed");
    twfRequireEqualU32(
        (uint32_t) hmap_cons_t_size(&ts.download_line_map), 0, "the paired download entered the pending map");

    hmap_cons_t_iter remote_pending = hmap_cons_t_find(&ts.upload_line_map, pair_id);
    twfRequire(remote_pending.ref != hmap_cons_t_end(&ts.upload_line_map).ref,
               "the cross-WID pending peer disappeared before test cleanup");
    hmap_cons_t_erase_at(&ts.upload_line_map, remote_pending);

    hmap_cons_t_drop(&ts.download_line_map);
    hmap_cons_t_drop(&ts.upload_line_map);
    mutexDestroy(&ts.pending_line_maps_mutex);
}

static uint32_t waiting_expected;
static void     waitingPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    discard t;
    twfRequire(! sbufIsSplice(buf) && sbufGetHeadroom(buf) >= 64, "waiting replay representation/padding changed");
    const uint32_t length = sbufGetLength(buf);
    twfRequire(length <= kTunnelPayloadHandoffBytes &&
                   length <= waiting_expected - g_protocol_fixture->forwarded_length,
               "waiting HalfDuplex body exceeded its handoff or remaining length");
    for (uint32_t i = 0; i < length; ++i)
        twfRequire(sbufGetMutablePtr(buf)[i] == 0x71, "waiting HalfDuplex body bytes changed");
    g_protocol_fixture->forwarded_length += length;
    lineReuseBuffer(l, buf);
}
static void caseWaitingBoundary(uint32_t large, uint32_t total, bool append, bool available)
{
    g_protocol_pool_size = large;
    halfduplexserver_protocol_fixture_t fixture;
    protocolFixtureSetup(&fixture);
    fixture.next->fnPayloadU = waitingPayload;
    line_t        *upload    = protocolCreateTransport(&fixture);
    const uint64_t limit     = halfduplexserverWaitingLimit(upload);
    uint8_t       *data      = memoryAllocate(total);
    memorySet(data, 0x71, total);
    uint8_t id[kHLFDPairIdSize] = {7};
    protocolBuildIntro(data, kHLFDCmdUpload, id);
    waiting_expected = total - kHLFDIntroSize;
    if (available)
    {
        uint8_t intro[kHLFDIntroSize];
        protocolBuildIntro(intro, kHLFDCmdDownload, id);
        protocolSendBytes(&fixture, protocolCreateTransport(&fixture), intro, sizeof(intro));
    }
    if (append)
    {
        protocolSendBytes(&fixture, upload, data, kHLFDIntroSize);
        protocolSendBytes(&fixture, upload, data + kHLFDIntroSize, total - kHLFDIntroSize);
    }
    else
        protocolSendBytes(&fixture, upload, data, total);
    for (uint32_t offset = 0; offset <= waiting_expected; offset += kTunnelPayloadHandoffBytes)
        protocolDispatchPendingTransport(&fixture);
    if (available)
        twfRequire(fixture.forwarded_length == waiting_expected, "available peer was limited as waiting input");
    else if (total >= limit)
        twfRequire(fixture.transport_finish_count == 1, "HalfDuplex waiting overflow survived");
    else
    {
        twfRequire(fixture.transport_finish_count == 0, "HalfDuplex valid waiting data closed");
        waiting_expected = total - kHLFDIntroSize;
        uint8_t intro[kHLFDIntroSize];
        protocolBuildIntro(intro, kHLFDCmdDownload, id);
        protocolSendBytes(&fixture, protocolCreateTransport(&fixture), intro, sizeof(intro));
        for (uint32_t offset = 0; offset <= waiting_expected; offset += kTunnelPayloadHandoffBytes)
            protocolDispatchPendingTransport(&fixture);
        twfRequire(fixture.forwarded_length == waiting_expected, "HalfDuplex waiting data did not pair");
    }
    memoryFree(data);
    protocolFixtureTeardown(&fixture);
    g_protocol_pool_size = kTestLargeBufferSize;
}

static sbuf_t *expected_direct;
static void    protocolDirect(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    halfduplexserver_protocol_fixture_t *fixture = g_protocol_fixture;
    twfRequire(t == (line == fixture->main_line ? fixture->next : protocolIngress(fixture, line)->prev),
               "direct payload targeted wrong branch");
    twfRequire(buf == expected_direct && sbufIsSplice(buf), "server direct path replaced splice wrapper");
    buf = halfduplexTestMaterialize(lineGetBufferPool(line), buf);
    twfRequire(sbufGetLength(buf) == 5 && memoryEqual(sbufGetRawPtr(buf), "later", 5), "direct body changed");
    lineReuseBuffer(line, buf);
}

static void caseSpliceFragments(void)
{
    for (unsigned split = 0; split <= kHLFDIntroSize; ++split)
        for (unsigned download_first = 0; download_first < 2; ++download_first)
        {
            halfduplexserver_protocol_fixture_t fixture;
            protocolFixtureSetup(&fixture);
            uint8_t id[16] = {4}, upload[21], download[17];
            protocolBuildIntro(upload, kHLFDCmdUpload, id);
            memoryCopy(upload + 17, "body", 4);
            protocolBuildIntro(download, kHLFDCmdDownload, id);
            line_t *up   = protocolCreateTransport(&fixture);
            line_t *down = protocolCreateTransport(&fixture);
            if (download_first)
                protocolSendBytes(&fixture, down, download, 17);
            tunnelUpstreamPayload(protocolIngress(&fixture, up),
                                  up,
                                  halfduplexTestBytes(fixture.env.pool, upload, split, split % 2 == 0, split / 2));
            halfduplexserver_lstate_t *ls = lineGetState(up, protocolIngress(&fixture, up));
            twfRequire(ls->buffering == NULL || ! sbufIsSplice(ls->buffering), "partial intro retained splice");
            protocolSendBytes(&fixture, up, upload + split, sizeof(upload) - split);
            if (! download_first)
            {
                twfRequire(ls->buffering && ! sbufIsSplice(ls->buffering), "waiting upload retained splice");
                protocolSendBytes(&fixture, up, (const uint8_t *) "tail", 4);
                protocolSendBytes(&fixture, down, download, 17);
            }
            protocolDispatchPendingTransport(&fixture);
            twfRequire(fixture.forwarded_length == (download_first ? 4 : 8) &&
                           memoryEqual(fixture.forwarded_payload,
                                       download_first ? "body" : "bodytail",
                                       fixture.forwarded_length),
                       "fragmented splice replay changed");
#if WW_HAVE_SPLICE
            fixture.next->fnPayloadU = protocolDirect;
            fixture.prev->fnPayloadD = protocolDirect;
            if (fixture.peer_prev != NULL)
                fixture.peer_prev->fnPayloadD = protocolDirect;
            expected_direct = halfduplexTestBytes(fixture.env.pool, "later", 5, true, 2);
            tunnelUpstreamPayload(protocolIngress(&fixture, up), up, expected_direct);
            expected_direct = halfduplexTestBytes(fixture.env.pool, "later", 5, true, 2);
            tunnelDownstreamPayload(fixture.halfduplex, fixture.main_line, expected_direct);
            tunnelUpstreamPayload(
                protocolIngress(&fixture, down), down, halfduplexTestBytes(fixture.env.pool, "ignored", 7, true, 0));
#endif
            protocolFixtureTeardown(&fixture);
        }
}

static void caseSetupClosureAndRefusal(void)
{
    for (unsigned waiting = 0; waiting < 2; ++waiting)
        for (unsigned failure = 0; failure < 2; ++failure)
        {
            halfduplexserver_protocol_fixture_t fixture;
            protocolFixtureSetup(&fixture);
            line_t *up = protocolCreateTransport(&fixture);
            uint8_t data[64000];
            memorySet(data, 0x71, sizeof(data));
            uint8_t id[16] = {7};
            protocolBuildIntro(data, kHLFDCmdUpload, id);
            protocolSendBytes(&fixture, up, data, waiting ? 17 : 3);
            if (failure != 0)
            {
                sbuf_t *buf = halfduplexTestBytes(fixture.env.pool, data, sizeof(data), true, 63000);
                // The combined setup length must fail geometry validation
                // before any access to this synthetic body length.
                buf      = halfduplexTestMaterialize(fixture.env.pool, buf);
                buf->len = UINT32_MAX;
                tunnelUpstreamPayload(protocolIngress(&fixture, up), up, buf);
                twfRequire(fixture.transport_finish_count == 1, "setup refusal did not close borrowed input");
                halfduplexserver_tstate_t *ts = tunnelGetState(fixture.halfduplex);
                twfRequire(hmap_cons_t_size(&ts->upload_line_map) == 0, "setup refusal left waiting entry");
            }
            protocolFixtureTeardown(&fixture);
        }
}

typedef struct startup_order_test_s
{
    line_t  *upload, *download;
    bool     in_init, replayed, tail_seen, empty, fragmented, upload_closed, one_tail;
    unsigned mode, callbacks, pauses, resumes, next_finishes;
    unsigned close_stage, close_side;
    sbuf_t  *direct;
} startup_order_test_t;
static startup_order_test_t order;

/* A receiver can discover its own loss in a callback. Trigger each
 * independent loss through that receiver so a sibling cannot run on the
 * same stack. Est and Resume here belong to synthetic endpoints only. */
static void transportLost(tunnel_t *owner, line_t *line)
{
    halfduplexserver_protocol_fixture_t *f = g_protocol_fixture;
    twfRequire(f->closing_owner == line, "wrong transport entered the loss probe");
    f->closing_owner = NULL;
    tunnelCloseFrom(owner, line);
}

static void serviceLost(tunnel_t *next, line_t *line)
{
    twfRequire(g_protocol_fixture->next == next && g_protocol_fixture->main_line == line,
               "wrong service entered the loss probe");
    protocolCloseMain(g_protocol_fixture);
}

static void orderClose(unsigned side)
{
    halfduplexserver_protocol_fixture_t *f = g_protocol_fixture;
    if (side == 0)
    {
        f->next->fnResumeU = serviceLost;
        tunnelUpstreamResume(f->next, f->main_line);
        return;
    }
    line_t *half = side == 1 ? order.upload : order.download;
    if (side == 1)
        order.upload_closed = true;
    f->closing_owner             = half;
    half->creator->fnEstD        = transportLost;
    tunnelDownstreamEst(half->creator, half);
}
static void orderNextFinish(tunnel_t *t, line_t *line)
{
    discard t;
    twfRequire(g_protocol_fixture->main_line == line, "next Finish used wrong main");
    g_protocol_fixture->main_line = NULL;
    ++order.next_finishes;
}
static void orderSend(const char *data)
{
    protocolSendBytes(g_protocol_fixture, order.upload, (const uint8_t *) data, (uint32_t) strlen(data));
}
static void orderPause(tunnel_t *t, line_t *line)
{
    twfRequire(t == protocolIngress(g_protocol_fixture, line)->prev, "source Pause targeted wrong ingress");
    twfRequire(line == order.upload, "source Pause targeted wrong half");
    ++order.pauses;
    if (order.close_stage == 4)
        orderClose(order.close_side);
}
static void orderResume(tunnel_t *t, line_t *line)
{
    twfRequire(t == protocolIngress(g_protocol_fixture, line)->prev, "source Resume targeted wrong ingress");
    twfRequire(line == order.upload && ! order.in_init, "source Resume escaped Init barrier");
    if (! tunnelCanSend(t, line, true))
        return; // Local withdrawal on the closing source edge.
    halfduplexserver_protocol_fixture_t *f = g_protocol_fixture;
    twfRequire(! ((halfduplexserver_lstate_t *) lineGetState(f->main_line, f->halfduplex))->startup_active,
               "source Resume escaped before older startup bytes");
    ++order.resumes;
    if (order.mode == 0 || order.mode == 1 || (order.mode == 3 && order.empty))
        return;
    if (order.close_stage == 3)
        orderClose(order.close_side);
    else
    {
        order.direct = halfduplexTestBytes(f->env.pool, order.resumes == 2 ? "F" : "E", 1, true, 0);
        tunnelUpstreamPayload(protocolIngress(f, order.upload), order.upload, order.direct);
        if (order.mode == 5 && order.resumes == 1)
        {
            tunnelDownstreamPause(f->halfduplex, f->main_line);
            tunnelDownstreamResume(f->halfduplex, f->main_line);
        }
    }
}
static void orderPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    discard t;
    twfRequire(! order.in_init, "upload Payload entered next before Init returned");
    halfduplexserver_protocol_fixture_t *f = g_protocol_fixture;
    if (buf == order.direct)
    {
        twfRequire(sbufIsSplice(buf) == (bool) WW_HAVE_SPLICE, "ready input lost representation");
        order.direct = NULL;
    }
    else if (order.callbacks < (order.empty ? 1U : 2U))
        // Later arrivals wait at the WW gate. Only the retained prefix
        // and the first body from Init are startup storage.
        twfRequire(! sbufIsSplice(buf), "startup retention was not ordinary");
    ++order.callbacks;
    uint32_t length = sbufGetLength(buf);
    buf             = halfduplexTestMaterialize(f->env.pool, buf);
    twfRequire(f->forwarded_length + length <= sizeof(f->forwarded_payload), "order capture overflow");
    memoryCopy(f->forwarded_payload + f->forwarded_length, sbufGetRawPtr(buf), length);
    f->forwarded_length += length;
    lineReuseBuffer(line, buf);
    if (order.close_stage == 2)
    {
        order.close_stage = 0;
        orderClose(order.close_side);
        return;
    }
    if (! order.upload_closed && order.mode != 0 && ! order.empty && ! order.replayed)
    {
        order.replayed = true;
        orderSend("D");
        if (order.mode == 3)
            tunnelDownstreamPause(f->halfduplex, line);
    }
    else if (order.mode == 1 && ! order.tail_seen)
    {
        order.tail_seen = true;
        order.direct    = halfduplexTestBytes(f->env.pool, "E", 1, true, 0);
        tunnelUpstreamPayload(protocolIngress(f, order.upload), order.upload, order.direct);
    }
}
static void orderInit(tunnel_t *t, line_t *line)
{
    protocolMainInit(t, line);
    order.in_init = true;
    if (order.mode != 6)
        orderSend(order.mode == 0 ? "NEW" : order.one_tail ? "BC" : "B");
    if (order.mode != 0 && order.mode != 6 && ! order.one_tail)
        orderSend("C");
    if (order.close_stage == 1)
        orderClose(order.close_side);
    else if (order.mode == 2 || order.mode == 4 || order.mode == 5 || order.close_stage == 4)
    {
        tunnelDownstreamPause(g_protocol_fixture->halfduplex, line);
        if (order.close_stage != 4)
            tunnelDownstreamResume(g_protocol_fixture->halfduplex, line);
        if (order.mode == 2)
            tunnelDownstreamPause(g_protocol_fixture->halfduplex, line);
    }
    order.in_init = false;
}
static void orderSetup(halfduplexserver_protocol_fixture_t *f, unsigned mode, unsigned stage, unsigned side)
{
    protocolFixtureSetup(f);
    order               = (startup_order_test_t) {.mode = mode, .close_stage = stage, .close_side = side};
    f->next->fnInitU    = orderInit;
    f->next->fnPayloadU = orderPayload;
    f->next->fnFinishU  = orderNextFinish;
    f->prev->fnPauseD   = orderPause;
    f->prev->fnResumeD  = orderResume;
    if (f->peer_prev != NULL)
    {
        f->peer_prev->fnPauseD  = orderPause;
        f->peer_prev->fnResumeD = orderResume;
    }
    order.upload   = protocolCreateTransport(f);
    order.download = protocolCreateTransport(f);
}
static void submitPair(halfduplexserver_protocol_fixture_t *f, bool download_first, bool empty, bool fragmented)
{
    order.empty    = empty;
    uint8_t id[16] = {9}, up[20], down[17];
    protocolBuildIntro(up, kHLFDCmdUpload, id);
    memoryCopy(up + 17, order.mode == 0 ? "OLD" : "A", order.mode == 0 ? 3 : 1);
    protocolBuildIntro(down, kHLFDCmdDownload, id);
    if (download_first)
        protocolSendBytes(f, order.download, down, sizeof(down));
    unsigned length = 17 + (empty ? 0 : order.mode == 0 ? 3 : 1);
    if (fragmented)
    {
        // Mix an ordinary partial intro with a potentially splice-backed tail.
        tunnelUpstreamPayload(
            protocolIngress(f, order.upload), order.upload, halfduplexTestBytes(f->env.pool, up, 7, false, 0));
        protocolSendBytes(f, order.upload, up + 7, length - 7);
    }
    else
        protocolSendBytes(f, order.upload, up, length);
    if (! download_first)
        protocolSendBytes(f, order.download, down, sizeof(down));
}
static void orderPair(halfduplexserver_protocol_fixture_t *f, bool download_first, bool empty, bool fragmented)
{
    submitPair(f, download_first, empty, fragmented);
    protocolDispatchPendingTransport(f);
}
static void casePairingOrder(void)
{
    twfSetCase("HalfDuplexServer startup FIFO and permission reentry");
    for (unsigned first = 0; first < 2; ++first)
        for (unsigned mode = 0; mode < 7; ++mode)
            for (unsigned empty = 0; empty < 2; ++empty)
            {
                if (mode == 6 && ! empty)
                    continue;
                halfduplexserver_protocol_fixture_t f;
                orderSetup(&f, mode, 0, 0);
                orderPair(&f, first, empty, true);
                if (mode == 2 || (mode == 3 && ! empty))
                {
                    twfRequire(order.resumes == 0, "source resumed with older startup obligation");
                    twfRequire(f.forwarded_length == (mode == 2 ? 0 : 1), "Pause did not hold startup backlog");
                    tunnelDownstreamResume(f.halfduplex, f.main_line);
                    protocolDispatchPendingTransport(&f);
                }
                const char *expected = mode == 6            ? ""
                                       : mode == 5          ? (empty ? "BCEF" : "ABCDEF")
                                       : mode == 0          ? (empty ? "NEW" : "OLDNEW")
                                       : mode == 1          ? (empty ? "BCE" : "ABCDE")
                                       : mode == 3 && empty ? "BC"
                                       : empty              ? "BCE"
                                                            : "ABCDE";
                twfRequire(f.forwarded_length == strlen(expected) &&
                               memoryEqual(f.forwarded_payload, expected, strlen(expected)),
                           "startup FIFO violated");
                if (mode == 6)
                    twfRequire(order.callbacks == 0, "empty startup synthesized Payload");
                if (mode == 5)
                    twfRequire(order.resumes == 2, "nested source permission was stranded");
                if (mode < 5)
                    twfRequire(order.pauses == 1 && order.resumes == 1, "startup and service holds lost or duplicated");
                twfRequire(! order.direct, "reentrant ready input lost identity");
                order.direct = halfduplexTestBytes(f.env.pool, "Z", 1, true, 0);
                tunnelUpstreamPayload(protocolIngress(&f, order.upload), order.upload, order.direct);
                twfRequire(! order.direct, "direct input lost identity");
                protocolFixtureTeardown(&f);
            }
    for (unsigned stage = 1; stage <= 4; ++stage)
        for (unsigned side = 0; side < 3; ++side)
        {
            halfduplexserver_protocol_fixture_t f;
            orderSetup(&f, 4, stage, side);
            orderPair(&f, false, false, false);
            if (side == 1 && f.main_line != NULL)
                tunnelDownstreamResume(f.halfduplex, f.main_line);
            protocolDispatchServiceAndTransport(&f);
            twfRequire(f.main_line == NULL && f.transport_finish_count == 2,
                       "close during startup callback leaked association");
            twfRequire(order.next_finishes == (side == 1 || (side == 2 && stage == 3)) &&
                           f.service_aborts == (side == 2 && stage != 3),
                       "Finish reflected toward next or missed next");
            protocolFixtureTeardown(&f);
        }
}

static void holdAfterTail(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    orderPayload(t, line, buf);
    if (order.callbacks != 2)
        return;
    for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
        tunnelPrevDownstreamResume(t, line);
    tunnelPrevDownstreamPause(t, line);
}

static void caseTailPressure(void)
{
    twfSetCase("HalfDuplexServer keeps the upload held through final service feedback");
    halfduplexserver_protocol_fixture_t f;
    orderSetup(&f, 0, 0, 0);
    f.next->fnPayloadU = holdAfterTail;
    orderPair(&f, false, false, false);
    twfRequire(f.forwarded_length == 6 && memoryEqual(f.forwarded_payload, "OLDNEW", 6) && order.callbacks == 2 &&
                   order.pauses == 1 && order.resumes == 0 && lineRunnableEventCount(f.main_line) == 1,
               "a Resume escaped before the final Pause across a yield");
    protocolDispatchPendingTransport(&f);
    twfRequire(order.pauses == 1 && order.resumes == 0 && lineRunnableEventCount(f.main_line) == 0,
               "the settled tail lost its hold or duplicated Pause");
    tunnelPrevDownstreamResume(f.next, f.main_line);
    twfRequire(order.resumes == 1 && order.callbacks == 2, "final permission stranded or duplicated the upload");
    protocolFixtureTeardown(&f);
}

static void caseParkedService(void)
{
    twfSetCase("HalfDuplexServer waits for a parked service delivery without polling");
    halfduplexserver_protocol_fixture_t f;
    orderSetup(&f, 0, 0, 0);
    submitPair(&f, false, false, false);
    tunnelBlockUpstreamPayload(f.next, f.main_line);
    protocolDispatchServiceAndTransport(&f);
    halfduplexserver_lstate_t *service = lineGetState(f.main_line, f.halfduplex);
    twfRequire(tunnelPayloadPending(f.main_line, true) && ! tunnelDispatchHasRunnableEntries(f.main_line) &&
                   ! wloopDeferPending(&service->close_deferred) && ! order.resumes && ! f.forwarded_length &&
                   bufferqueueGetEntryCount(&service->startup_pending) == 1,
               "parked service handoff advanced replay or released the upload");
    tunnelUnblockUpstreamPayload(f.next, f.main_line);
    protocolDispatchPendingTransport(&f);
    twfRequire(order.resumes == 1 && f.forwarded_length == 6 && memoryEqual(f.forwarded_payload, "OLDNEW", 6),
               "unblocked service did not continue startup");
    protocolFixtureTeardown(&f);
}

static void caseUploadFinishDrainsPausedService(bool service_closes, bool expired)
{
    twfSetCase("HalfDuplexServer upload Finish drains its paused service FIFO");
    halfduplexserver_protocol_fixture_t f;
    orderSetup(&f, 2, 0, 0);
    orderPair(&f, false, false, false);
    twfRequire(f.forwarded_length == 0, "service accepted bytes through startup Pause");
    tunnel_t *upload = protocolIngress(&f, order.upload);
    GSTATE.line_close_timeout_ms = 25;
    twfSetTimeMS(twfRealTimeMS());
    orderClose(1);
    twfRequire(f.main_line != NULL && order.next_finishes == 0 && order.upload->close_deadline_ms &&
                   tunnelReceiverPayloadPending(upload, order.upload, true),
               "upload Finish bypassed gated input or closed the paused service early");
    if (service_closes)
    {
        order.close_stage = 2;
        order.close_side  = 0;
    }
    tunnelDownstreamResume(f.halfduplex, f.main_line);
    twfSetTimeMS(order.upload->close_deadline_ms - (expired ? 0 : 1));
    protocolDispatchServiceAndTransport(&f);
    const size_t length = expired ? 0 : service_closes ? 1 : 3;
    twfRequire(f.main_line == NULL && order.next_finishes == (! service_closes && ! expired) &&
                   f.transport_finish_count == 2 && f.service_aborts == expired && f.forwarded_length == length &&
                   memoryEqual(f.forwarded_payload, "ABC", length),
               "service drain misdelivered body or reflected Finish");
    protocolFixtureTeardown(&f);
    twfSetTimeMS(0);
}

static void orderDrainPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    halfduplexserver_protocol_fixture_t *f = g_protocol_fixture;
    twfRequire(f->closing_transport == NULL, "service output ran inside the originating upload close");
    orderPayload(t, line, buf);
    tunnelDownstreamPayload(f->halfduplex, line, halfduplexTestBytes(f->env.pool, "R", 1, false, 0));
}

static void orderDrainResponse(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    twfRequire(line == order.download && g_protocol_fixture->closing_transport == NULL,
               "response did not reach the download after the upload close unwound");
    twfPrevPayload(t, line, buf);
}

static void initWithUploadBurst(tunnel_t *t, line_t *main)
{
    orderInit(t, main);
    /* OLD came with the intro. NEW and six separate writes are already
     * in flight before the transport can receive its first Pause. */
    const uint8_t burst[] = "ABCDEF";
    for (size_t i = 0; i < sizeof(burst) - 1; ++i)
        protocolSendBytes(g_protocol_fixture, order.upload, burst + i, 1);
    tunnelBlockUpstreamPayload(t, main);
    tunnelPrevDownstreamPause(t, main);
}

static void reblockService(tunnel_t *t, line_t *main, sbuf_t *buf)
{
    orderPayload(t, main, buf);
    if (order.callbacks == 3)
    {
        tunnelBlockUpstreamPayload(t, main);
        tunnelPrevDownstreamPause(t, main);
    }
}

static void caseReblockedUpload(bool finish, bool reply)
{
    twfSetCase("HalfDuplexServer reopens upload input after renewed service pressure");
    halfduplexserver_protocol_fixture_t f;
    orderSetup(&f, 0, 0, 0);
    tunnel_t *upload                                      = protocolIngress(&f, order.upload);
    f.next->fnInitU                                       = initWithUploadBurst;
    f.next->fnPayloadU                                    = reblockService;
    protocolIngress(&f, order.download)->prev->fnPayloadD = orderDrainResponse;
    orderPair(&f, false, false, false);
    if (finish)
        orderClose(1);
    tunnelUnblockUpstreamPayload(f.next, f.main_line);
    tunnelPrevDownstreamResume(f.next, f.main_line);
    protocolDispatchServiceAndTransport(&f);
    twfRequire(f.main_line && order.callbacks == 3 && tunnelReceiverPayloadPending(upload, order.upload, true) &&
                   order.pauses == 1 && ! order.resumes && ! order.next_finishes,
               "second service Pause failed to park the remaining upload");
    if (reply)
        tunnelPrevDownstreamPayload(f.next, f.main_line, halfduplexTestBytes(f.env.pool, "R", 1, false, 0));
    tunnelUnblockUpstreamPayload(f.next, f.main_line);
    tunnelPrevDownstreamResume(f.next, f.main_line);
    protocolDispatchServiceAndTransport(&f);
    twfRequire(f.forwarded_length == 12 && memoryEqual(f.forwarded_payload, "OLDNEWABCDEF", 12) &&
                   f.trace.prev_payload == reply && order.resumes == ! finish && order.next_finishes == finish &&
                   ! f.service_aborts && f.transport_finish_count == (finish ? 2U : 0U),
               "second Resume stranded an upload, lost the reply or settled the wrong endpoint");
    protocolFixtureTeardown(&f);
}

static void caseUploadDrainWaitsForOwnerTurn(unsigned mode)
{
    twfSetCase("HalfDuplexServer defers retained upload delivery until the source close has unwound");
    halfduplexserver_protocol_fixture_t f;
    orderSetup(&f, 2, 0, 0);
    // Keep the entire tail in service storage for this independent
    // drain. The previous case leaves C behind the upload's WW gate.
    order.one_tail = true;
    orderPair(&f, false, false, false);
    line_t *service = f.main_line;
    lineRef(service);
    lineRef(order.upload);
    lineRef(order.download);
    f.next->fnPayloadU                                    = orderDrainPayload;
    protocolIngress(&f, order.download)->prev->fnPayloadD = orderDrainResponse;
    f.closing_transport = order.upload;
    order.upload_closed = true;
    tunnel_t *ingress   = protocolIngress(&f, order.upload);
    orderClose(1);
    twfRequire(! lineIsAlive(order.upload) && lineIsAlive(service) && f.forwarded_length == 0,
               "upload close did not detach its retained service");
    twfRequireLineStateZeroed(order.upload, ingress, "upload retained state after Finish");

    /* Permission can change before the originating close frame has returned.
     * Record it without delivering retained output in this frame. */
    tunnelDownstreamResume(f.halfduplex, service);
    twfRequire(f.forwarded_length == 0 && order.next_finishes == 0 && lineIsAlive(service),
               "service drain escaped the owner-turn boundary");
    f.closing_transport = NULL;
    twfRequire(! lineIsAlive(order.upload), "source owner did not settle its upload");

    if (mode == 1)
    {
        protocolCloseMain(&f);
        twfRequire(! lineIsAlive(service), "service Finish waited for the pending drain timer");
    }
    if (mode == 2)
    {
        twfRequire(wloopRequestQuiesce(f.env.loop), "could not request event-loop quiescence");
        wloopBeginQuiesce(f.env.loop);
        tunnelDispatchQuiesce(&f.env.worker);
        halfduplexserverQuiesceDrains(f.halfduplex, 0, NULL);
        wloopQuiesceNormalWork(f.env.loop);
        tunnelDispatchDrain(&f.env.worker);
        halfduplexserverStopDrains(f.halfduplex, 0, NULL);
    }
    else
        protocolDispatchServiceAndTransport(&f);

    twfRequire(! lineIsAlive(service) && order.next_finishes == (mode == 0) && f.service_aborts == (mode == 2),
               "deferred service did not settle exactly once");
    if (mode == 0)
        twfRequire(f.forwarded_length == 3 && memoryEqual(f.forwarded_payload, "ABC", 3) &&
                       f.trace.prev_payload == order.callbacks && f.trace.prev_payload_bytes == order.callbacks,
                   "deferred service did not preserve its accepted bytes and responses");
    else
        twfRequire(f.forwarded_length == 0 && f.trace.prev_payload == 0, "canceled service delivered retained bytes");
    twfRequire(! lineIsAlive(order.download) && f.transport_finish_count == 2,
               "deferred drain did not settle the download");
    twfRequire(twfComponentTimers(f.env.loop) == 0 &&
                   ((halfduplexserver_tstate_t *) tunnelGetState(f.halfduplex))->workers[0].drains == NULL,
               "deferred drain retained a timer or inventory entry");
    lineUnref(order.download);
    lineUnref(order.upload);
    lineUnref(service);
    protocolFixtureTeardown(&f);
}

static void caseTransportFinishDefersSibling(unsigned side, bool shutdown)
{
    twfSetCase("HalfDuplexServer refuses an inline sibling Finish while a transport is closing");
    halfduplexserver_protocol_fixture_t f;
    orderSetup(&f, 0, 0, 0);
    orderPair(&f, false, false, false);
    line_t *service = f.main_line;
    lineRef(service);
    f.closing_transport  = side == 1 ? order.upload : order.download;
    const bool secondary = protocolIngress(&f, f.closing_transport) != f.halfduplex;
    orderClose(side);
    f.closing_transport = NULL;
    twfRequire(lineIsAlive(service) == secondary && f.transport_finish_count == 1 && order.next_finishes == ! secondary,
               "early transport Finish used the wrong owner or nested its sibling");
    lineUnref(service);
    if (shutdown)
    {
        twfRequire(wloopRequestQuiesce(f.env.loop), "could not request event-loop quiescence");
        wloopBeginQuiesce(f.env.loop);
        tunnelDispatchQuiesce(&f.env.worker);
        halfduplexserverQuiesceDrains(f.halfduplex, 0, NULL);
        wloopQuiesceNormalWork(f.env.loop);
        tunnelDispatchDrain(&f.env.worker);
        halfduplexserverStopDrains(f.halfduplex, 0, NULL);
    }
    else
        protocolDispatchServiceAndTransport(&f);
    twfRequire(f.transport_finish_count == 2 && order.next_finishes == ! (secondary && shutdown) &&
                   f.service_aborts == (secondary && shutdown),
               "pending sibling Finish was not delivered exactly once");
    protocolFixtureTeardown(&f);
}

static void caseUploadCloseReturnsBeforePairedDownloadFinish(transport_close_case_t close_case)
{
    twfSetCase("HalfDuplexServer defers download Finish that could return to the closing upload transform");
    halfduplexserver_protocol_fixture_t f;
    protocolFixtureSetupOwner(&f, true);
    order          = (startup_order_test_t) {0};
    f.next->fnFinishU = orderNextFinish;

    master_pool_t *messages = masterpoolCreateWithCapacity(16);
    workerMessagesInstallMasterPoolCallbacks(messages);
    GSTATE.masterpool_messages = messages;
    mutexInit(&f.env.worker.control_mutex);
    workerMessagesInit(&f.env.worker);
    twfRequire(workerMessagesOpenAdmission(&f.env.worker), "transport close worker admission did not open");

    order.upload   = protocolCreateTransport(&f);
    order.download = protocolCreateTransport(&f);
    orderPair(&f, false, false, false);
    f.paired_upload           = order.upload;
    f.paired_download         = order.download;
    line_t   *service         = f.main_line;
    tunnel_t *upload_middle   = protocolIngress(&f, order.upload)->prev;
    tunnel_t *download_middle = protocolIngress(&f, order.download)->prev;
    lineRef(service);
    lineRef(order.upload);
    lineRef(order.download);

    const bool secondary = protocolIngress(&f, order.upload) != f.halfduplex;
    f.closing_transport  = order.upload;
    refuse_next_defer    = close_case == kTransportCloseRefused;
    tunnelCloseFrom(upload_middle, order.upload);
    twfRequire(! refuse_next_defer, "sibling did not attempt deferral");
    f.closing_transport = NULL;
    twfRequire(! lineIsAlive(order.upload) && lineIsAlive(order.download) && f.transport_finish_count == 1,
               "the paired owner did not retire only its upload");
    twfRequire(lineIsAlive(service) == secondary && order.next_finishes == ! secondary,
               "upload close used the wrong service retirement boundary");
    if (close_case != kTransportCloseRefused)
    {
        halfduplexserver_lstate_t *pending = secondary
                                                 ? lineGetState(service, f.halfduplex)
                                                 : lineGetState(order.download, protocolIngress(&f, order.download));
        twfRequire(wloopDeferPending(&pending->close_deferred) && masterpoolGetCheckedOut(messages) == 0 &&
                       twfComponentTimers(f.env.loop) == 0,
                   "sibling work was not deferred locally without a message or timer");
    }

    if (close_case == kTransportCloseCanceled)
    {
        twfRequire(wloopRequestQuiesce(f.env.loop), "could not request event-loop quiescence");
        wloopBeginQuiesce(f.env.loop);
        tunnelDispatchQuiesce(&f.env.worker);
        workerMessagesCloseAdmission(&f.env.worker);
        workerMessagesCleanupPending(&f.env.worker);
        twfRequire(f.transport_finish_count == 1, "canceling the task called the download owner");
        halfduplexserverQuiesceDrains(f.halfduplex, 0, NULL);
        wloopQuiesceNormalWork(f.env.loop);
        tunnelDispatchDrain(&f.env.worker);
        halfduplexserverStopDrains(f.halfduplex, 0, NULL);
    }
    else if (close_case == kTransportCloseRefused)
    {
        twfRequire(twfComponentTimers(f.env.loop) == 0, "scheduler refusal armed a fallback timer");
        halfduplexserverStopDrains(f.halfduplex, 0, NULL);
    }
    else
    {
        if (close_case == kTransportCloseSuperseded)
            tunnelCloseFrom(download_middle, order.download);
        protocolDispatchServiceAndTransport(&f);
    }

    twfRequire(! lineIsAlive(service) && order.next_finishes + f.service_aborts == 1,
               "service survived transport loss");
    twfRequire(! lineIsAlive(order.download) && f.transport_finish_count == 2,
               "paired owner did not settle the download exactly once");
    twfRequire(twfComponentTimers(f.env.loop) == 0, "transport close retained a timer");
    twfRequire(((halfduplexserver_tstate_t *) tunnelGetState(f.halfduplex))->workers[0].drains == NULL,
               "transport close retained an obligation");
    lineUnref(order.download);
    lineUnref(order.upload);
    lineUnref(service);

    workerMessagesDestroy(&f.env.worker);
    mutexDestroy(&f.env.worker.control_mutex);
    twfRequire(masterpoolGetCheckedOut(messages) == 0, "transport close retained a scheduling record");
    GSTATE.masterpool_messages = NULL;
    masterpoolMakeEmpty(messages);
    masterpoolDestroy(messages);
    protocolFixtureTeardown(&f);
    tunnelDestroy(f.paired_owner);
}

static void finishDownloadDuringServiceFinish(tunnel_t *next, line_t *main)
{
    orderNextFinish(next, main);
    halfduplexserver_protocol_fixture_t *f       = g_protocol_fixture;
    tunnel_t                            *ingress = protocolIngress(f, order.download);
    tunnelUpstreamPause(ingress, order.download);
    tunnelUpstreamResume(ingress, order.download);
    protocolSendBytes(f, order.download, (const uint8_t *) "D", 1);
    orderClose(2);
}

static void caseDownloadFinishesDuringServiceFinish(void)
{
    twfSetCase("HalfDuplexServer download Finish during service Finish cancels its pending notification");
    halfduplexserver_protocol_fixture_t f;
    orderSetup(&f, 2, 0, 0);
    orderPair(&f, false, false, false);
    f.next->fnFinishU = finishDownloadDuringServiceFinish;
    orderClose(1);
    lineRef(order.download);
    tunnelDownstreamResume(f.halfduplex, f.main_line);
    protocolDispatchServiceAndTransport(&f);
    twfRequire(order.next_finishes == 1 && f.main_line == NULL && f.forwarded_length == 3 &&
                   memoryEqual(f.forwarded_payload, "ABC", 3),
               "service did not receive its final upload bytes and one Finish");
    twfRequire(! lineIsAlive(order.download) && f.transport_finish_count == 2 && f.remote_finishes == 0,
               "service Finish reflected Finish to the retired download");
    lineUnref(order.download);
    protocolFixtureTeardown(&f);
}

static void caseExpiredPairing(bool upload_first)
{
    twfSetCase("HalfDuplexServer rejects a match when the waiting half has expired");
    halfduplexserver_protocol_fixture_t f;
    protocolFixtureSetup(&f);
    line_t *first  = protocolCreateTransport(&f);
    line_t *second = protocolCreateTransport(&f);
    uint8_t intro[kHLFDIntroSize];
    protocolBuildIntro(intro, upload_first ? kHLFDCmdUpload : kHLFDCmdDownload, drain_pair_id);
    protocolSendBytes(&f, first, intro, sizeof(intro));
    tunnelBlockUpstreamPayload(protocolIngress(&f, first), first);
    protocolSendBytes(&f, first, (const uint8_t *) "x", 1);
    twfSetTimeMS(twfRealTimeMS());
    tunnelCloseFrom(first->creator, first);
    twfRequire(first->close_deadline_ms && ! tunnelDispatchHasRunnableEntries(first), "expected a parked Finish");
    twfSetTimeMS(first->close_deadline_ms);
    protocolBuildIntro(intro, upload_first ? kHLFDCmdDownload : kHLFDCmdUpload, drain_pair_id);
    protocolSendBytes(&f, second, intro, sizeof(intro));
    twfRequire(! f.main_init_count && ! lineIsAlive(first) && ! lineIsAlive(second) && first->aborting,
               "late pairing opened a service or retained an expired half");
    protocolFixtureTeardown(&f);
    twfSetTimeMS(0);
}

static void caseUploadEofBeforeDownload(unsigned mode)
{
    twfSetCase("HalfDuplexServer retains validated upload after EOF until independent download intro");
    halfduplexserver_protocol_fixture_t f;
    protocolFixtureSetup(&f);
    order          = (startup_order_test_t) {0};
    f.next->fnFinishU = orderNextFinish;
    order.upload   = protocolCreateTransport(&f);
    order.download = protocolCreateTransport(&f);
    uint8_t id[16] = {9}, up[20], down[17];
    protocolBuildIntro(up, kHLFDCmdUpload, id);
    memoryCopy(up + kHLFDIntroSize, "ABC", 3);
    protocolBuildIntro(down, kHLFDCmdDownload, id);
    protocolSendBytes(&f, order.upload, up, sizeof(up));
    refuse_close_timer = mode == 2;
    orderClose(1);
    refuse_close_timer            = false;
    halfduplexserver_tstate_t *ts = tunnelGetState(f.halfduplex);
    if (mode == 2)
    {
        twfRequire(ts->detached_count == 0 && ts->detached_charge == 0 && twfComponentTimers(f.env.loop) == 0,
                   "timer refusal stranded an unmatched upload");
        protocolFixtureTeardown(&f);
        return;
    }
    twfRequire(ts->detached_count == 1 && f.main_init_count == 0 && twfComponentTimers(f.env.loop) == 1,
               "upload EOF did not retain a bounded rendezvous item");
    if (mode == 1)
    {
        twfSetTimeMS(twfRealTimeMS() + kCloseDrainTimeoutMs + 1U);
        f.env.loop->status    = WLOOP_STATUS_RUNNING;
        twfRequire(wloopProcessEvents(f.env.loop, 0) >= 0, "close deadline timer failed to dispatch");
        twfSetTimeMS(0);
        twfRequire(ts->detached_count == 0 && ts->detached_charge == 0 && twfComponentTimers(f.env.loop) == 0,
                   "unmatched upload survived its 30-second deadline");
        protocolSendBytes(&f, order.download, down, sizeof(down));
        twfRequire(f.main_init_count == 0 && f.forwarded_length == 0, "expired upload matched a late download");
        protocolFixtureTeardown(&f);
        return;
    }
    protocolSendBytes(&f, order.download, down, sizeof(down));
    protocolDispatchServiceAndTransport(&f);
    twfRequire(ts->detached_count == 0 && ts->detached_charge == 0 && twfComponentTimers(f.env.loop) == 0 &&
                   f.main_init_count == 1 && order.next_finishes == 1 && f.transport_finish_count == 2 &&
                   f.forwarded_length == 3 && memoryEqual(f.forwarded_payload, "ABC", 3),
               "detached upload rendezvous lost data, terminal ordering or accounting");
    protocolFixtureTeardown(&f);
}

static unsigned budget_dimension;
static bool     budget_overflow;
static size_t   budget_delivered;
static void     budgetPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    discard t;
    twfRequire(! order.in_init && ! sbufIsSplice(buf), "budget replay bypassed Init or materialization");
    budget_delivered += sbufGetLength(buf);
    lineReuseBuffer(line, buf);
}
static void budgetInit(tunnel_t *t, line_t *line)
{
    protocolMainInit(t, line);
    order.in_init                               = true;
    halfduplexserver_protocol_fixture_t *f      = g_protocol_fixture;
    halfduplexserver_lstate_t           *ls     = lineGetState(line, f->halfduplex);
    buffer_budget_cost_t                 limits = bufferbudgetGetLimits(&ls->startup_budget);
    twfRequire(limits.bytes == 2 * 1024 * 1024 && limits.charge == 2 * 1024 * 1024, "startup policy limits changed");
    if (budget_dimension == 0)
    {
        // Isolate the configured byte limit before any admission. In production
        // an ordinary 2 MiB body necessarily hits charge first (case 3).
        limits.charge = SIZE_MAX;
        bufferbudgetInit(&ls->startup_budget, limits);
    }
    unsigned count = 1;
    for (unsigned i = 0; i < count; ++i)
    {
        uint32_t size = budget_dimension == 0 || budget_dimension == 3 ? 2 * 1024 * 1024
                        : budget_dimension == 1                        ? 2 * 1024 * 1024 - 128
                                                                       : 0;
        if (budget_overflow && budget_dimension == 0)
            ++size;
        const size_t capacity = budget_dimension == 2 ? 2 * 1024 * 1024 - 128 : size;
        sbuf_t      *buf      = twfTrackAcquired(sbufCreateWithPadding(capacity + (budget_overflow ? 64 : 0), 64));
        sbufSetLength(buf, size);
        memorySet(sbufGetMutablePtr(buf), 0x71, size);
        if (budget_dimension == 1 && ! budget_overflow)
            twfRequire(sbufGetQueueCharge(buf) == 2 * 1024 * 1024, "charge equality fixture geometry changed");
        tunnelUpstreamPayload(protocolIngress(f, order.upload), order.upload, buf);
    }
    twfRequire(bufferbudgetGetUsage(&ls->startup_budget).charge == 0 && budget_delivered == 0,
               "cross-line upload was admitted inside service Init");
    order.in_init = false;
}

static void checkBudgetBeforeReplay(halfduplexserver_protocol_fixture_t *f)
{
    halfduplexserver_lstate_t *ls     = lineGetState(f->main_line, f->halfduplex);
    const buffer_budget_cost_t used   = bufferbudgetGetUsage(&ls->startup_budget);
    const buffer_budget_cost_t limits = bufferbudgetGetLimits(&ls->startup_budget);
    twfRequire((budget_dimension == 0 ? used.bytes == limits.bytes : used.charge == limits.charge) &&
                   budget_delivered == 0,
               "queued upload did not retain the exact admission bound");
}

static void caseStartupBudget(void)
{
    twfSetCase("HalfDuplexServer independent startup byte/charge admission and refusal");
    for (budget_dimension = 0; budget_dimension < 4; ++budget_dimension)
        for (unsigned overflow = 0; overflow < 2; ++overflow)
        {
            halfduplexserver_protocol_fixture_t f;
            orderSetup(&f, 0, 0, 0);
            f.next->fnInitU    = budgetInit;
            f.next->fnPayloadU = budgetPayload;
            budget_overflow    = overflow != 0;
            budget_delivered   = 0;
            submitPair(&f, overflow != 0, false, false);
            if (budget_dimension != 3 && ! budget_overflow)
                checkBudgetBeforeReplay(&f);
            // The exact byte limit can yield both dispatch and service replay.
            protocolDispatchServiceAndTransport(&f);
            protocolDispatchServiceAndTransport(&f);
            bool refused = overflow || budget_dimension == 3;
            twfRequire((f.main_line == NULL) == refused, "startup budget acceptance/overflow changed");
            if (refused)
            {
                protocolDispatchPendingTransport(&f);
                twfRequire(f.transport_finish_count == 2 && ! order.next_finishes && f.service_aborts == 1 &&
                               budget_delivered == 0,
                           "budget refusal failed to settle initialized association");
            }
            else
                twfRequire(budget_delivered == 3 + (budget_dimension == 0   ? 2 * 1024 * 1024
                                                    : budget_dimension == 1 ? 2 * 1024 * 1024 - 128
                                                                            : 0),
                           "budget replay truncated bytes");
            protocolFixtureTeardown(&f);
        }
    for (budget_dimension = WW_HAVE_SPLICE ? 0 : 1; budget_dimension < 2; ++budget_dimension)
    {
        halfduplexserver_protocol_fixture_t f;
        orderSetup(&f, 0, 0, 0);
        f.next->fnInitU = protocolMainInit;
        submitPair(&f, false, false, false);
        sbuf_t *buf = halfduplexTestBytes(f.env.pool, "failure", 7, true, 3);
        if (budget_dimension == 0 && WW_HAVE_SPLICE)
            buf->len = UINT32_MAX; // Geometry refusal before materialization, after real Init.
        else
            fail_queue = true;
        tunnelUpstreamPayload(protocolIngress(&f, order.upload), order.upload, buf);
        protocolDispatchServiceAndTransport(&f);
        twfRequire(f.main_line == NULL && f.transport_finish_count == 2 && ! order.next_finishes &&
                       f.service_aborts == 1,
                   "startup storage refusal leaked association");
        protocolFixtureTeardown(&f);
    }
}

typedef struct transport_pressure_s
{
    line_t  *upload;
    line_t  *download;
    unsigned init_action;
    unsigned pauses;
    unsigned resumes;
    bool     in_init;
    bool     close_on_pause;
} transport_pressure_t;
static transport_pressure_t transport_pressure;

static void pressurePause(tunnel_t *t, line_t *line)
{
    halfduplexserver_protocol_fixture_t *fixture = g_protocol_fixture;
    twfRequire(t == fixture->next && line == fixture->main_line,
               "download pressure targeted the wrong application path");
    twfRequire(! transport_pressure.in_init, "download pressure escaped the main Init barrier");
    ++transport_pressure.pauses;
    if (transport_pressure.close_on_pause)
        protocolCloseMain(fixture);
}

static void pressureResume(tunnel_t *t, line_t *line)
{
    halfduplexserver_protocol_fixture_t *fixture = g_protocol_fixture;
    twfRequire(t == fixture->next && line == fixture->main_line, "download Resume targeted the wrong application path");
    twfRequire(! transport_pressure.in_init, "download Resume escaped the main Init barrier");
    ++transport_pressure.resumes;
}

static void pressureInit(tunnel_t *t, line_t *line)
{
    protocolMainInit(t, line);
    halfduplexserver_protocol_fixture_t *fixture = g_protocol_fixture;
    transport_pressure.in_init                   = true;
    tunnel_t *download                           = protocolIngress(fixture, transport_pressure.download);
    if (transport_pressure.init_action == 1 || transport_pressure.init_action == 2)
        tunnelUpstreamPause(download, transport_pressure.download);
    if (transport_pressure.init_action == 2 || transport_pressure.init_action == 3)
        tunnelUpstreamResume(download, transport_pressure.download);
    transport_pressure.in_init = false;
}

static void caseEarlyTransportPressure(void)
{
    twfSetCase("HalfDuplexServer retains download pressure across intro and reentrant main Init");
    for (unsigned first = 0; first < 2; ++first)
        for (unsigned early = 0; early < 2; ++early)
            for (unsigned action = 0; action < 4; ++action)
            {
                halfduplexserver_protocol_fixture_t fixture;
                protocolFixtureSetup(&fixture);
                transport_pressure          = (transport_pressure_t) {.init_action = action};
                transport_pressure.upload   = protocolCreateTransport(&fixture);
                transport_pressure.download = protocolCreateTransport(&fixture);
                tunnel_t *upload            = protocolIngress(&fixture, transport_pressure.upload);
                tunnel_t *download          = protocolIngress(&fixture, transport_pressure.download);
                fixture.next->fnInitU       = pressureInit;
                fixture.next->fnPauseU      = pressurePause;
                fixture.next->fnResumeU     = pressureResume;
                tunnelUpstreamPause(upload, transport_pressure.upload);
                if (early)
                    tunnelUpstreamPause(download, transport_pressure.download);
                const uint8_t id[kHLFDPairIdSize] = {0xA9};
                uint8_t       up[kHLFDIntroSize], down[kHLFDIntroSize];
                protocolBuildIntro(up, kHLFDCmdUpload, id);
                protocolBuildIntro(down, kHLFDCmdDownload, id);
                if (first)
                    protocolSendBytes(&fixture, transport_pressure.download, down, sizeof(down));
                protocolSendBytes(&fixture, transport_pressure.upload, up, sizeof(up));
                if (! first)
                    protocolSendBytes(&fixture, transport_pressure.download, down, sizeof(down));
                // Pressure generated during service Init crosses a line and
                // follows the already submitted pre-Init hold.
                unsigned expected_pauses  = early + (action == 1 || action == 2);
                unsigned expected_resumes = action == 2 || action == 3;
                tunnelPrevDownstreamEst(fixture.next, fixture.main_line);
                tunnelPrevDownstreamEst(fixture.next, fixture.main_line);
                twfRequire(fixture.trace.prev_est == 2, "repeated service Est escaped to a transport");
                twfRequire(fixture.main_init_count == 1 && transport_pressure.pauses == expected_pauses &&
                               transport_pressure.resumes == expected_resumes,
                           "pending download pressure was dropped or duplicated during Init");
                halfduplexserver_lstate_t *main = lineGetState(fixture.main_line, fixture.halfduplex);
                twfRequire(main->upload_tunnel == upload && main->download_tunnel == download,
                           "main line did not retain both ingress identities");
                tunnelUpstreamResume(upload, transport_pressure.upload);
                twfRequire(transport_pressure.resumes == expected_resumes,
                           "upload write pressure resumed the application");
                tunnelUpstreamResume(download, transport_pressure.download);
                twfRequire(transport_pressure.resumes == expected_resumes + 1,
                           "download Resume did not reach the primary application");
                transport_pressure.close_on_pause = true;
                tunnelUpstreamPause(download, transport_pressure.download);
                twfRequire(fixture.main_line == NULL &&
                               fixture.transport_finish_count == (download == fixture.halfduplex),
                           "application close must defer the surviving sibling");
                protocolDispatchPendingTransport(&fixture);
                twfRequire(fixture.main_line == NULL && fixture.transport_finish_count == 2,
                           "application close during download Pause leaked a paired half");
                protocolFixtureTeardown(&fixture);
            }
}

static void runSuite(void)
{
    splice_inputs = false;
    caseLastIntroDuringWorkerDrain(false);
    caseLastIntroDuringWorkerDrain(true);
    caseEarlyTransportPressure();
    caseParkedService();
    caseExpiredPairing(false);
    caseExpiredPairing(true);
    casePairingOrder();
    caseTailPressure();
    caseReblockedUpload(true, true);
    caseReblockedUpload(true, false);
    caseReblockedUpload(false, false);
    caseUploadFinishDrainsPausedService(false, false);
    caseUploadFinishDrainsPausedService(true, false);
    caseUploadFinishDrainsPausedService(false, true);
    for (unsigned mode = 0; mode < 3; ++mode)
        caseUploadDrainWaitsForOwnerTurn(mode);
    for (unsigned side = 1; side <= 2; ++side)
    {
        caseTransportFinishDefersSibling(side, false);
        caseTransportFinishDefersSibling(side, true);
    }
    caseDownloadFinishesDuringServiceFinish();
    for (unsigned mode = 0; mode < 3; ++mode)
        caseUploadEofBeforeDownload(mode);
    caseStartupBudget();
    const uint32_t sizes[] = {32768, 64 * 1024, SPLICE_PAYLOAD_LIMIT};
    for (unsigned i = 0; i < ARRAY_SIZE(sizes); ++i)
        for (unsigned append = 0; append < 2; ++append)
        {
            uint32_t limit = 131070 * (sizes[i] / 32768);
            caseWaitingBoundary(sizes[i], limit - 1, append, false);
            caseWaitingBoundary(sizes[i], limit, append, false);
            caseWaitingBoundary(sizes[i], limit + 1, append, false);
        }
    caseWaitingBoundary(SPLICE_PAYLOAD_LIMIT, SPLICE_PAYLOAD_LIMIT + kHLFDIntroSize, false, false);
    caseSimultaneousOppositeRolesCannotBothMiss();
    for (transport_close_case_t close_case = kTransportCloseDelivered; close_case <= kTransportCloseCanceled;
         ++close_case)
    {
        caseUploadCloseReturnsBeforePairedDownloadFinish(close_case);
        runRejectedPairingCase(true, close_case);
        runRejectedPairingCase(false, close_case);
    }
    caseFragmentedIntroPairsAndStripsCompletePrefix();
    caseSecondHalfOfPairIdParticipatesInMatching();
    caseInvalidAndDuplicateRolesCloseLocally();

    splice_inputs = true;
    caseLastIntroDuringWorkerDrain(false);
    caseLastIntroDuringWorkerDrain(true);
    caseEarlyTransportPressure();
    casePairingOrder();
    caseTailPressure();
    caseUploadFinishDrainsPausedService(false, false);
    caseUploadFinishDrainsPausedService(true, false);
    caseUploadFinishDrainsPausedService(false, true);
    for (unsigned mode = 0; mode < 3; ++mode)
        caseUploadDrainWaitsForOwnerTurn(mode);
    caseDownloadFinishesDuringServiceFinish();
    for (unsigned mode = 0; mode < 3; ++mode)
        caseUploadEofBeforeDownload(mode);
    caseStartupBudget();
    for (transport_close_case_t close_case = kTransportCloseDelivered; close_case <= kTransportCloseCanceled;
         ++close_case)
    {
        runRejectedPairingCase(true, close_case);
        runRejectedPairingCase(false, close_case);
    }
    caseSpliceFragments();
    caseSetupClosureAndRefusal();
    caseWaitingBoundary(4096, 64000, false, false);
    caseWaitingBoundary(4096, 64000, true, false);
    caseWaitingBoundary(65536, 262141, false, false);
    caseWaitingBoundary(65536, 262141, false, true);
    caseWaitingBoundary(SPLICE_PAYLOAD_LIMIT, kHalfDuplexServerStartupBytes + 18, false, true);
    caseFragmentedIntroPairsAndStripsCompletePrefix();
    caseSecondHalfOfPairIdParticipatesInMatching();
    caseInvalidAndDuplicateRolesCloseLocally();
}

int main(void)
{
    for (ingress_mode = 0; ingress_mode < 4; ++ingress_mode)
        runSuite();
    printf("halfduplexserver_reentrant_init_test: all cases passed\n");
    return 0;
}
