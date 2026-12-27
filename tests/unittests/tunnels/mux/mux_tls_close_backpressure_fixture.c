/*
 * Covers: mux tls close backpressure fixture; the explicit inputs, callbacks and expected results below
 * define this suite.
 * Setup: Auxiliary translation unit; linked into its owning suite with the same feature/seam
 * definitions. The suite driver owns initialization and teardown.
 * Checks: Exact return/byte/order and resource-count oracles in the explicit case bodies.
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network
 * or application-throughput behavior.
 * CTest: waterwall.muxclient_tlsserver_close_backpressure_unit;
 * waterwall.muxserver_tlsclient_close_backpressure_unit
 */
#include "mux_tls_close_backpressure_fixture.h"
#include "../tls/tls_peer_fixture.h"
#include "MuxCommon/credit/wire.h"
#include "MuxCommon/mux_wire.h"
#include "mux_fixture.h"

#include "test_assert.h"

static uint64_t       now_us = UINT64_C(1000123000);
static mxb_fixture_t *active_tls;

void mxbObservePlaintext(tunnel_t *tls, line_t *child, const sbuf_t *buf)
{
    mxb_fixture_t *fixture = active_tls;
    mxbRequire(fixture && tls == fixture->tls && fixture->child == child && fixture->negotiated &&
                   ! tunnelInputBlocked(tls, child, ! fixture->client),
               "plaintext entered TLS while the receiver was blocked");
    ++fixture->tls_plaintext_calls;
    fixture->tls_plaintext_bytes += sbufGetLength(buf);
}

uint64_t __wrap_getHRTimeUs(void);
uint64_t __wrap_getHRTimeUs(void)
{
    return now_us;
}

void mxbReleaseTlsRecords(mxb_fixture_t *fixture)
{
    /* Make the current 1000 ms record deadlines due. Let the actual TLS
     * timer and the wire continuation process their bounded batches. */
    now_us += 1001000;
    mxbRequire(wloopProcessEvents(fixture->env.loop, 0) >= 0, "could not run the TLS output deadline");
    mxbRunContinuations();
}

uint8_t mxbPatternByte(size_t index)
{
    return (uint8_t) (((index * 131U) + (index >> 7U) + 29U) & 0xffU);
}

void mxbSetupEnvironment(mxb_fixture_t *fixture)
{
    mxb_environment_t *env = &fixture->env;

    env->saved_flag_initialized = GSTATE.flag_initialized;
    env->saved_workers_count    = GSTATE.workers_count;
    env->saved_timeout          = GSTATE.line_close_timeout_ms;
    env->saved_workers          = GSTATE.workers;
    env->saved_buffer_pools     = GSTATE.shortcut_buffer_pools;
    env->saved_wios_pools       = GSTATE.shortcut_wios_pools;
    env->saved_loops            = GSTATE.shortcut_loops;

    env->large_master = masterpoolCreateWithCapacity(2048);
    env->small_master = masterpoolCreateWithCapacity(64);
    env->medium_master = masterpoolCreateWithCapacity(64);
    env->splice_master = masterpoolCreateWithCapacity(64);
    env->wios_master  = masterpoolCreateWithCapacity(32);
    mxbRequire(env->large_master && env->medium_master && env->small_master && env->splice_master && env->wios_master,
               "failed to create Mux/TLS test master pools");

    env->pool = bufferpoolCreate(env->large_master,
                                 env->medium_master,
                                 env->small_master,
                                 32,
                                 LARGE_BUFFER_SIZE_RAM_HIGH,
                                 MEDIUM_BUFFER_SIZE_RAM_HIGH,
                                 2048,
                                 min((uint32_t) (LARGE_BUFFER_SIZE_RAM_HIGH), (uint32_t) SPLICE_PAYLOAD_LIMIT),
                                 LARGE_BUFFER_SIZE_RAM_HIGH);
    mxbRequire(env->pool != NULL, "failed to create Mux/TLS test buffer pool");
    bufferpoolUpdateAllocationPaddings(env->pool, 64, 64, 64, 64);

    env->wios_pool = threadsafegenericpoolCreateWithDefaultAllocatorAndCapacity(env->wios_master, sizeof(wio_t), 16);
    mxbRequire(env->wios_pool != NULL, "failed to create Mux/TLS test wio pool");
    env->loop = wloopCreate(WLOOP_FLAG_AUTO_FREE, env->pool, 0);
    mxbRequire(env->loop != NULL, "failed to create Mux/TLS test event loop");

    env->buffer_pools[0] = env->pool;
    env->wios_pools[0]   = env->wios_pool;
    env->loops[0]        = env->loop;
    env->worker = (worker_t) {.wid = 0, .buffer_pool = env->pool, .wios_pool = env->wios_pool, .loop = env->loop};

    GSTATE.flag_initialized      = true;
    GSTATE.workers_count         = 1;
    GSTATE.line_close_timeout_ms = 600000;
    atomicStoreExplicit(&env->loop->status, WLOOP_STATUS_RUNNING, memory_order_release);
    GSTATE.workers               = &env->worker;
    GSTATE.shortcut_buffer_pools = env->buffer_pools;
    GSTATE.shortcut_wios_pools   = env->wios_pools;
    GSTATE.shortcut_loops        = env->loops;
    testWorkerBindWID(0);

    fixture->decrypted_capacity = kMxbPlaintextLength;
    fixture->decrypted          = memoryAllocate(fixture->decrypted_capacity);
    mxbRequire(fixture->decrypted != NULL, "failed to allocate Mux/TLS plaintext capture");
}

void mxbTeardownEnvironment(mxb_fixture_t *fixture)
{
    mxb_environment_t *env = &fixture->env;

    mxbRequire(fixture->parent == NULL && fixture->child == NULL,
               "Mux/TLS fixture retained a line at environment teardown");

    mxbRequire(fixture->chain == NULL, "composition retained a chain");
    memoryFree(fixture->decrypted);
    fixture->decrypted = NULL;
    tunnelDispatchQuiesce(&env->worker);
    tunnelDispatchDrain(&env->worker);
    wloopDestroy(&env->loop);
    threadsafegenericpoolDestroy(env->wios_pool);
    bufferpoolDestroy(env->pool);
    masterpoolMakeEmpty(env->large_master);
    masterpoolMakeEmpty(env->small_master);
    masterpoolMakeEmpty(env->medium_master);
    masterpoolMakeEmpty(env->splice_master);
    masterpoolMakeEmpty(env->wios_master);
    masterpoolDestroy(env->large_master);
    masterpoolDestroy(env->small_master);
    masterpoolDestroy(env->medium_master);
    masterpoolDestroy(env->splice_master);
    masterpoolDestroy(env->wios_master);

    testWorkerUnbindWID();
    GSTATE.flag_initialized      = env->saved_flag_initialized;
    GSTATE.workers_count         = env->saved_workers_count;
    GSTATE.line_close_timeout_ms = env->saved_timeout;
    GSTATE.workers               = env->saved_workers;
    GSTATE.shortcut_buffer_pools = env->saved_buffer_pools;
    GSTATE.shortcut_wios_pools   = env->saved_wios_pools;
    GSTATE.shortcut_loops        = env->saved_loops;
}

static void mxbWriteFrameHeader(uint8_t *out, uint32_t length, uint8_t flag, uint32_t cid)
{
    out[0] = (uint8_t) (length >> 16U);
    out[1] = (uint8_t) (length >> 8U);
    out[2] = (uint8_t) length;
    out[3] = flag;
    out[4] = (uint8_t) (cid >> 24U);
    out[5] = (uint8_t) (cid >> 16U);
    out[6] = (uint8_t) (cid >> 8U);
    out[7] = (uint8_t) cid;
}

sbuf_t *mxbMakeParentBatch(mxb_fixture_t *fixture, uint32_t cid, bool include_close)
{
    const uint32_t data_frames = (kMxbPlaintextLength + kMxbMuxDataLength - 1U) / kMxbMuxDataLength;
    const uint32_t frame_count = data_frames + (include_close ? 1U : 0U);
    const uint32_t batch_size  = kMxbPlaintextLength + (frame_count * kMxbMuxFrameLength);

    fixture->expected_mux_data_frames = data_frames;
    sbuf_t *batch                     = bufferpoolGetLargeBuffer(fixture->env.pool);
    batch                             = sbufReserveSpace(batch, batch_size);
    mxbRequire(batch != NULL, "failed to reserve the Mux/TLS parent batch");
    sbufSetLength(batch, batch_size);

    uint8_t *raw       = sbufGetMutablePtr(batch);
    uint32_t offset    = 0;
    size_t   plaintext = 0;
    for (uint32_t frame = 0; frame < data_frames; ++frame)
    {
        const uint32_t length = (uint32_t) min((size_t) kMxbMuxDataLength, kMxbPlaintextLength - plaintext);
        mxbWriteFrameHeader(raw + offset, length, kMxbMuxFlagData, cid);
        offset += kMxbMuxFrameLength;
        for (uint32_t i = 0; i < length; ++i)
        {
            raw[offset + i] = mxbPatternByte(plaintext + i);
        }
        offset += length;
        plaintext += length;
    }
    if (include_close)
    {
        mxbWriteFrameHeader(raw + offset, 0, kMxbMuxFlagClose, cid);
        offset += kMxbMuxFrameLength;
    }

    mxbRequire(offset == batch_size && plaintext == kMxbPlaintextLength,
               "Mux/TLS parent batch construction lost bytes");
    return batch;
}

bool mxbLineStateIsZero(const line_t *line, const tunnel_t *tunnel)
{
    const uint8_t *state = lineGetState((line_t *) (uintptr_t) line, (tunnel_t *) (uintptr_t) tunnel);
    for (uint32_t i = 0; i < tunnel->lstate_size; ++i)
    {
        if (state[i] != 0)
        {
            return false;
        }
    }
    return true;
}

void mxbRequirePlaintext(const mxb_fixture_t *fixture)
{
    mxbRequire(fixture->decrypted_length == kMxbPlaintextLength, "the TLS peer received the wrong plaintext length");
    for (size_t i = 0; i < fixture->decrypted_length; ++i)
    {
        if (fixture->decrypted[i] != mxbPatternByte(i))
        {
            mxbRequire(false, "the TLS peer received reordered or corrupted plaintext");
        }
    }
}

/* Credit Mux must see an actual Open. Capture the line allocated by Mux during
 * Init. Both TLS roles complete their handshakes through the wire peer. */
static void mxbCaptureParent(tunnel_t *peer, line_t *parent)
{
    mxb_fixture_t *fixture = *(mxb_fixture_t **) tunnelGetState(peer);
    mxbRequire(fixture->parent == NULL, "MuxClient unexpectedly replaced the parent");
    fixture->parent = parent;
    lineRef(parent);
}

static void mxbCaptureChild(tunnel_t *wire, line_t *child)
{
    mxb_fixture_t *fixture = *(mxb_fixture_t **) tunnelGetState(wire);
    mxbRequire(! fixture->client && ! fixture->child, "MuxServer created a second child");
    fixture->child = child;
    lineRef(child);
}

static void drainPeer(mxb_fixture_t *fixture)
{
    SSL *ssl = fixture->peer->ssl;
    for (;;)
    {
        const size_t room = fixture->decrypted_capacity - fixture->decrypted_length;
        uint8_t      extra;
        int n = SSL_read(ssl, room ? fixture->decrypted + fixture->decrypted_length : &extra, room ? (int) room : 1);
        if (n <= 0)
        {
            const int error = SSL_get_error(ssl, n);
            mxbRequire(error == SSL_ERROR_WANT_READ || error == SSL_ERROR_ZERO_RETURN,
                       "TLS peer could not decrypt the child output");
            return;
        }
        mxbRequire(room, "TLS peer received duplicate plaintext");
        fixture->decrypted_length += n;
    }
}

static void wirePayload(tunnel_t *wire, line_t *child, sbuf_t *buf)
{
    mxb_fixture_t *fixture = *(mxb_fixture_t **) tunnelGetState(wire);
    mxbRequire(child == fixture->child && ! fixture->wire_finish_calls, "unexpected TLS wire delivery");
    tlsPeerAccept(fixture->peer, sbufGetRawPtr(buf), sbufGetLength(buf));
    if (fixture->negotiated)
    {
        ++fixture->wire_payload_calls;
        fixture->wire_payload_bytes += sbufGetLength(buf);
        drainPeer(fixture);
    }
    lineReuseBuffer(child, buf);
}

static void wireFinish(tunnel_t *wire, line_t *child)
{
    mxb_fixture_t *fixture = *(mxb_fixture_t **) tunnelGetState(wire);
    mxbRequire(child == fixture->child && lineIsAlive(child), "child retired before the terminal TLS delivery");
    drainPeer(fixture);
    ++fixture->wire_finish_calls;
    fixture->decrypted_at_finish = fixture->decrypted_length;
    if (fixture->client)
        ++fixture->child_owner_finish_calls;
}

static void wirePressure(tunnel_t *wire, line_t *child)
{
    mxb_fixture_t *fixture = *(mxb_fixture_t **) tunnelGetState(wire);
    mxbRequire(fixture->child == child && ! fixture->wire_finish_calls, "pressure on a retired TLS child");
}

void mxbTlsCreate(mxb_fixture_t *fixture, bool outbound, tunnel_t *(*create)(node_t *) )
{
    mxbRequire(! active_tls, "previous TLS fixture was not destroyed");
    active_tls      = fixture;
    fixture->client = ! outbound;
    fixture->peer   = memoryAllocateZero(sizeof(*fixture->peer));
    tlsPeerCreate(fixture->peer, outbound, create, kTlsPeerDelayed);
    fixture->tls  = fixture->peer->tls;
    fixture->wire = tunnelCreate(NULL, sizeof(mxb_fixture_t *), 0);
    mxbRequire(fixture->wire, "wire creation");
    *(mxb_fixture_t **) tunnelGetState(fixture->wire) = fixture;
    if (outbound)
    {
        fixture->wire->fnInitU    = mxbCaptureChild;
        fixture->wire->fnPayloadU = wirePayload;
        fixture->wire->fnFinishU  = wireFinish;
        fixture->wire->fnPauseU = fixture->wire->fnResumeU = wirePressure;
        tunnelBind(fixture->tls, fixture->wire);
    }
    else
    {
        fixture->wire->fnPayloadD = wirePayload;
        fixture->wire->fnFinishD  = wireFinish;
        fixture->wire->fnPauseD = fixture->wire->fnResumeD = wirePressure;
        fixture->wire->fnEstD                              = wirePressure;
        tunnelBind(fixture->wire, fixture->tls);
    }
}

void mxbTlsDestroy(mxb_fixture_t *fixture)
{
    mxbRequire(! fixture->child && active_tls == fixture, "TLS endpoint retained a child");
    active_tls = NULL;
    tlsPeerDestroy(fixture->peer);
    memoryFree(fixture->peer);
    tunnelDestroy(fixture->wire);
    fixture->peer = NULL;
    fixture->tls = fixture->wire = NULL;
}

static void handshake(mxb_fixture_t *fixture)
{
    mxbRequire(fixture->child && ! fixture->negotiated, "TLS started on the wrong child");
    for (unsigned round = 0; ! fixture->negotiated; ++round)
    {
        mxbRequire(round < 8 && lineIsAlive(fixture->child), "TLS handshake stalled");
        const bool ready = tlsPeerHandshake(fixture->peer);
        tlsPeerSubmit(fixture->peer, fixture->wire, fixture->child);
        mxbRunContinuations();
        fixture->negotiated = ready;
    }
    drainPeer(fixture);
    mxbRequire(! fixture->decrypted_length && lineCanStartWork(fixture->child, fixture->tls) &&
                   ! tunnelInputBlocked(fixture->tls, fixture->child, ! fixture->client),
               "TLS did not complete startup and release plaintext");
}

static void mxbObserveEst(tunnel_t *receiver, line_t *l)
{
    discard receiver;
    mxbRequire(lineIsAlive(l), "Est reached a retired line");
}

static void mxbFeedPeer(mxb_fixture_t *fixture, sbuf_t *buf)
{
    if (fixture->client)
        tunnelPrevDownstreamPayload(fixture->parent_peer, fixture->parent, buf);
    else
        tunnelNextUpstreamPayload(fixture->parent_peer, fixture->parent, buf);
}

void mxbStart(mxb_fixture_t *fixture)
{
    const bool client = fixture->client;
    if (client)
    {
        fixture->parent_peer->fnInitU = mxbCaptureParent;
        tunnelBind(fixture->tls, fixture->mux);
    }
    else
    {
        fixture->parent_peer->fnEstD = mxbObserveEst;
        tunnelBind(fixture->mux, fixture->tls);
    }
    fixture->chain =
        twfChainCreate((tunnel_t *[]) {fixture->wire, fixture->tls, fixture->mux, fixture->parent_peer}, 4, false);
    if (client)
    {
        fixture->child = twfObservedLine(fixture->wire);
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(fixture->child), IP_PROTO_TCP);
        tunnelNextUpstreamInit(fixture->wire, fixture->child);
        mxbRunContinuations();
        mxbRequire(! fixture->parent && ! lineTunnelIsAttached(fixture->child, fixture->mux),
                   "TlsServer started MuxClient before successful negotiation");
        handshake(fixture);
        mxbRequire(fixture->parent && fixture->parent_control_payloads == (unsigned) fixture->credit,
                   "MuxClient emitted the wrong preface before child traffic");
    }
    else
    {
        fixture->parent = twfObservedLine(fixture->parent_peer);
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(fixture->parent), IP_PROTO_TCP);
        tunnelNextUpstreamInit(fixture->parent_peer, fixture->parent);
        mxbRequire(fixture->parent_control_payloads == 0, "MuxServer sent a preface before the client");
    }
    if (fixture->credit || ! client)
    {
        sbuf_t *preface = bufferpoolGetSmallBuffer(fixture->env.pool);
        if (fixture->credit)
        {
            const mux_credit_params_t offer = {.slots = 16, .floor = 16384, .child = 16U << 20, .parent = 64U << 20};
            muxEncodeCreditPreface(sbufAppendSpaceInPlace(preface, kMuxCreditPrefaceLength), &offer);
        }
        if (! client)
            mxbWriteFrameHeader(sbufAppendSpaceInPlace(preface, kMuxFrameLength), 0, kMuxFlagOpen, 1);
        mxbFeedPeer(fixture, preface);
        mxbRunContinuations();
    }
    if (! client)
        handshake(fixture);
    mxbRequire(fixture->child && lineCanStartWork(fixture->child, fixture->mux) &&
                   fixture->wire_pauses == fixture->wire_resumes && ! fixture->saw_close &&
                   fixture->parent_control_payloads == (unsigned) fixture->credit + 2 * fixture->wire_pauses,
               "Mux startup did not establish the child and settle its handshake pressure");
    if (client)
    {
        mxbRequire(SSL_write(fixture->peer->ssl, "x", 1) == 1, "TLS request failed");
        tlsPeerSubmit(fixture->peer, fixture->wire, fixture->child);
        mxbRunContinuations();
        mxbRequire(fixture->parent_control_payloads > (unsigned) fixture->credit, "MuxClient did not open its child");
    }
}

void mxbObserveParent(mxb_fixture_t *fixture, line_t *parent, sbuf_t *buf)
{
    ++fixture->parent_control_payloads;
    const uint8_t *raw    = sbufGetRawPtr(buf);
    size_t         length = sbufGetLength(buf);
    if (fixture->credit && fixture->parent_control_payloads == 1)
    {
        mxbRequire(length == kMuxCreditPrefaceLength && memcmp(raw, "WWMUX2\r\n", 8) == 0,
                   "expected Credit Mux preface before mux controls");
        length = 0;
    }
    while (length)
    {
        mux_frame_t frame;
        mxbRequire(! fixture->saw_done && length >= kMuxFrameLength, "invalid frame after DONE or short header");
        muxDecodeFrameHeader(raw, &frame);
        raw += kMuxFrameLength;
        length -= kMuxFrameLength;
        mxbRequire(frame.cid == 1 && frame.length <= length &&
                       (fixture->credit ? muxCreditFrameValid(&frame) : frame.flags <= kMuxFlagData),
                   "invalid Mux output");
        if (frame.flags == kMuxFlagFlowPause)
        {
            mxbRequire(fixture->wire_pauses == fixture->wire_resumes, "duplicate FlowPause");
            ++fixture->wire_pauses;
        }
        if (frame.flags == kMuxFlagFlowResume)
        {
            mxbRequire(fixture->wire_pauses == fixture->wire_resumes + 1, "unmatched FlowResume");
            ++fixture->wire_resumes;
        }
        mxbRequire(frame.flags != kMuxFlagReset, "unexpected RESET during TLS drain");
        if (frame.flags == kMuxFlagRelease)
        {
            uint64_t released = 0;
            for (size_t i = 0; i < kMuxReleaseLength; ++i)
                released = (released << 8U) | raw[i];
            mxbRequire(released >= fixture->released && released <= fixture->tls_plaintext_bytes,
                       "published TLS credit before handoff or decreased the release offset");
            fixture->released = released;
        }
        if (frame.flags == kMuxFlagClose)
        {
            mxbRequire(! fixture->saw_close, "duplicate Credit Mux terminal marker");
            fixture->saw_close = true;
        }
        if (frame.flags == kMuxFlagDone)
        {
            mxbRequire(fixture->saw_close && fixture->released == kMxbPlaintextLength,
                       "DONE preceded Close or the final TLS handoff");
            fixture->saw_done = true;
        }
        raw += frame.length;
        length -= frame.length;
    }
    lineReuseBuffer(parent, buf);
}

/* Packing can turn this batch into more blocks than one mux turn may
 * deliver. Run only ready continuations without waiting out any TLS delay. */
void mxbRunContinuations(void)
{
    muxTestSettle();
}

void mxbFinishCredit(mxb_fixture_t *fixture)
{
    if (fixture->parent == NULL || mxbLineStateIsZero(fixture->parent, fixture->mux))
    {
        mxbRequire(! fixture->saw_done && ! fixture->saw_close && ! fixture->released,
                   "detached drain emitted feedback");
        return;
    }
    mxbRequire(fixture->saw_done, "TLS drain did not settle Credit Mux release and terminal feedback");
    sbuf_t *done = bufferpoolGetSmallBuffer(fixture->env.pool);
    mxbWriteFrameHeader(sbufAppendSpaceInPlace(done, kMuxFrameLength), 0, kMuxFlagDone, 1);
    mxbFeedPeer(fixture, done);
    mxbRunContinuations();
}
