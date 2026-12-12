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
#include "MuxCommon/credit/wire.h"
#include "MuxCommon/mux_wire.h"

#include "test_assert.h"

uint8_t mxbPatternByte(size_t index)
{
    return (uint8_t) (((index * 131U) + (index >> 7U) + 29U) & 0xffU);
}

void mxbSetupEnvironment(mxb_fixture_t *fixture, uint32_t combined_lstate_size)
{
    mxb_environment_t *env = &fixture->env;

    env->saved_flag_initialized = GSTATE.flag_initialized;
    env->saved_workers_count    = GSTATE.workers_count;
    env->saved_workers          = GSTATE.workers;
    env->saved_buffer_pools     = GSTATE.shortcut_buffer_pools;
    env->saved_wios_pools       = GSTATE.shortcut_wios_pools;
    env->saved_loops            = GSTATE.shortcut_loops;

    env->large_master = masterpoolCreateWithCapacity(2048);
    env->small_master = masterpoolCreateWithCapacity(64);
    env->medium_master = masterpoolCreateWithCapacity(64);
    env->splice_master = masterpoolCreateWithCapacity(64);
    env->wios_master  = masterpoolCreateWithCapacity(32);
    env->line_master  = masterpoolCreateWithCapacity(32);
    mxbRequire(env->large_master != NULL && env->small_master != NULL && env->wios_master != NULL &&
                   env->line_master != NULL,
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

    env->line_pools[0] = genericpoolCreateWithDefaultCacheAlignedAllocatorAndCapacity(
        env->line_master, sizeof(line_t) + combined_lstate_size, 8);
    mxbRequire(env->line_pools[0] != NULL, "failed to create Mux/TLS test line pool");

    env->buffer_pools[0] = env->pool;
    env->wios_pools[0]   = env->wios_pool;
    env->loops[0]        = env->loop;
    env->worker = (worker_t) {.wid = 0, .buffer_pool = env->pool, .wios_pool = env->wios_pool, .loop = env->loop};

    GSTATE.flag_initialized      = true;
    GSTATE.workers_count         = 1;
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

    if (fixture->chain != NULL)
        tunnelchainDestroy(fixture->chain);
    memoryFree(fixture->decrypted);
    fixture->decrypted = NULL;
    genericpoolDestroy(env->line_pools[0]);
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
    masterpoolDestroy(env->line_master);

    testWorkerUnbindWID();
    GSTATE.flag_initialized      = env->saved_flag_initialized;
    GSTATE.workers_count         = env->saved_workers_count;
    GSTATE.workers               = env->saved_workers;
    GSTATE.shortcut_buffer_pools = env->saved_buffer_pools;
    GSTATE.shortcut_wios_pools   = env->saved_wios_pools;
    GSTATE.shortcut_loops        = env->saved_loops;
}

line_t *mxbCreateLine(mxb_fixture_t *fixture)
{
    line_t *line = lineCreateForWorker(0, fixture->env.line_pools, 0);
    mxbRequire(line != NULL, "failed to create a Mux/TLS test line");
    return line;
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
 * Init, leaving only the opposite peer and the TLS handshake synthetic. */
static void mxbCaptureParent(tunnel_t *peer, line_t *parent)
{
    mxb_fixture_t *fixture = *(mxb_fixture_t **) tunnelGetState(peer);
    mxbRequire(fixture->parent == NULL, "MuxClient unexpectedly replaced the parent");
    fixture->parent = parent;
    lineRef(parent);
}

static void mxbCaptureChild(tunnel_t *tls, line_t *child)
{
    mxb_fixture_t *fixture = *(mxb_fixture_t **) tunnelGetState(tls->next);
    mxbRequire(fixture->child == NULL, "MuxServer created a second child");
    fixture->child = child;
    lineRef(child);
    fixture->start_tls(fixture);
}

static void mxbObserveEst(tunnel_t *receiver, line_t *l)
{
    discard receiver;
    mxbRequire(lineIsAlive(l), "Est reached a retired line");
}

static void mxbFeedCreditPeer(mxb_fixture_t *fixture, sbuf_t *buf)
{
    if (fixture->client)
        tunnelPrevDownStreamPayload(fixture->parent_peer, fixture->parent, buf);
    else
        tunnelNextUpStreamPayload(fixture->parent_peer, fixture->parent, buf);
}

void mxbStartCredit(mxb_fixture_t *fixture, bool client, void (*start_tls)(mxb_fixture_t *))
{
    fixture->start_tls                  = start_tls;
    fixture->client                     = client;
    fixture->chain                      = tunnelchainCreate(1);
    fixture->chain->sum_line_state_size = fixture->tls->lstate_size + fixture->mux->lstate_size;
    fixture->chain->sum_padding_left    = 64;
    tunnelchainFinalize(fixture->chain);
    fixture->mux->chain                     = fixture->chain;
    fixture->mux_node.required_padding_left = client ? 16 : 8;
    fixture->mux->node                      = &fixture->mux_node;

    if (client)
    {
        fixture->tls->fnEstD          = mxbObserveEst;
        fixture->parent_peer->fnInitU = mxbCaptureParent;
        fixture->child                = mxbCreateLine(fixture);
        lineRef(fixture->child);
        start_tls(fixture);
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(fixture->child), IP_PROTO_TCP);
        tunnelNextUpStreamInit(fixture->tls, fixture->child);
        mxbRequire(fixture->parent != NULL && fixture->parent_control_payloads == 1,
                   "MuxClient failed to send its preface before child traffic");
    }
    else
    {
        fixture->tls->fnInitU        = mxbCaptureChild;
        fixture->parent_peer->fnEstD = mxbObserveEst;
        fixture->parent              = mxbCreateLine(fixture);
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(fixture->parent), IP_PROTO_TCP);
        tunnelNextUpStreamInit(fixture->parent_peer, fixture->parent);
        mxbRequire(fixture->parent_control_payloads == 0, "MuxServer sent a preface before the client");
    }

    sbuf_t                   *preface = bufferpoolGetSmallBuffer(fixture->env.pool);
    const mux_credit_params_t offer   = {.slots = 16, .floor = 16384, .child = 16U << 20, .parent = 64U << 20};
    muxEncodeCreditPreface(sbufAppendSpaceInPlace(preface, kMuxCreditPrefaceLength), &offer);
    if (! client)
        mxbWriteFrameHeader(sbufAppendSpaceInPlace(preface, kMuxFrameLength), 0, kMuxFlagOpen, 1);
    mxbFeedCreditPeer(fixture, preface);
    mxbRequire(fixture->child != NULL && lineIsAlive(fixture->child) && fixture->parent_control_payloads == 1,
               "Credit Mux negotiation failed to establish one child");

    if (client)
    {
        sbuf_t *request = bufferpoolGetSmallBuffer(fixture->env.pool);
        sbufAppendBytesInPlace(request, "x", 1);
        tunnelNextUpStreamPayload(fixture->tls, fixture->child, request);
        mxbRequire(fixture->parent_control_payloads > 1, "MuxClient did not open its child");
    }
}

void mxbObserveParent(mxb_fixture_t *fixture, line_t *parent, sbuf_t *buf)
{
    ++fixture->parent_control_payloads;
    if (fixture->credit)
    {
        const uint8_t *raw    = sbufGetRawPtr(buf);
        size_t         length = sbufGetLength(buf);
        if (fixture->parent_control_payloads == 1)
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
            mxbRequire(frame.cid == 1 && muxCreditFrameValid(&frame) && frame.length <= length,
                       "invalid Credit Mux output");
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
    }
    lineReuseBuffer(parent, buf);
}

/* Packing can turn this batch into more blocks than one mux turn may
 * deliver. Run only ready continuations without waiting out any TLS delay. */
void mxbRunCreditContinuations(mxb_fixture_t *fixture)
{
    if (! fixture->credit)
        return;
    for (unsigned i = 0; i < 32; ++i)
    {
        const int n = wloopProcessEvents(fixture->env.loop, 0);
        mxbRequire(n >= 0, "could not run the mux continuation");
        if (! n)
            return;
    }
    mxbRequire(false, "blocked TLS peer kept mux busy");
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
    mxbFeedCreditPeer(fixture, done);
}
