/*
 * Covers: the Credit Mux preface, frame grammar and cumulative RELEASE values.
 * Setup: muxcommon_wire_test.c owns the pool and splice inventory. Each case
 * destroys its own eight-byte-header stream, including incomplete input.
 * CTest: waterwall.muxcommon_wire_unit. Session order and credit are checked
 * separately by the parent state machine and ledger tests.
 */
#pragma once

#include "MuxCommon/credit/wire.h"
#include "mux_capture.h"

static void testCreditPreface(buffer_pool_t *pool)
{
    const mux_credit_params_t local = {.slots = 0x1234, .floor = 0x4000, .child = 0x07000000, .parent = 0x18000000};
    const uint8_t             expected[] = {'W', 'W', 'M',  'U', 'X', '2', '\r', '\n', 0,    0, 0x12, 0x34,
                                            0,   0,   0x40, 0,   7,   0,   0,    0,    0x18, 0, 0,    0};
    uint8_t                   bytes[1 + kMuxCreditPrefaceLength + kMuxFrameLength];
    uint8_t                  *wire = bytes + 1;
    muxEncodeCreditPreface(wire, &local);
    require(kMuxCreditPrefaceLength == sizeof(expected) && memoryEqual(wire, expected, sizeof(expected)),
            "unaligned Credit Mux preface changed field order, magic or endianness");
    const uint8_t open[] = {0, 0, 0, 0, 0, 0, 0, 9};
    memoryCopy(wire + kMuxCreditPrefaceLength, open, sizeof(open));

    for (uint32_t split = 0; split < kMuxCreditPrefaceLength; ++split)
    {
        splice_stream_t    *stream = splicestreamCreate(pool, kMuxFrameLength);
        mux_credit_params_t peer   = {0};
        pushBytes(pool, stream, wire, split);
        require(capturedPreface(stream, &peer) == kMuxPeekNeedMore && splicestreamLength(stream) == split &&
                    peer.slots == 0,
                "incomplete preface consumed bytes or published parameters");
        pushBytes(pool, stream, wire + split, kMuxCreditPrefaceLength + kMuxFrameLength - split);
        mux_frame_t frame;
        require(muxInspectHeader(splicestreamPeekHeader(stream), &frame) == kMuxPeekInvalidLength,
                "Credit Mux magic was accepted by the Reactive Mux length check");
        require(capturedPreface(stream, &peer) == kMuxPeekReady && peer.slots == local.slots &&
                    peer.floor == local.floor && peer.child == local.child && peer.parent == local.parent,
                "fragmented preface changed receive limits");
        require(muxInspectHeader(splicestreamPeekHeader(stream), &frame) == kMuxPeekReady &&
                    frame.flags == kMuxFlagOpen && frame.cid == 9 && splicestreamLength(stream) == kMuxFrameLength,
                "preface consumed a coalesced frame");
        splicestreamDestroy(stream);
    }

    for (unsigned i = 0; i < kMuxFrameLength; ++i)
    {
        splice_stream_t    *stream = splicestreamCreate(pool, kMuxFrameLength);
        mux_credit_params_t peer   = {0};
        wire[i] ^= 1;
        pushBytes(pool, stream, wire, kMuxFrameLength);
        wire[i] ^= 1;
        require(capturedPreface(stream, &peer) == kMuxPeekInvalidMagic &&
                    splicestreamLength(stream) == kMuxFrameLength && peer.slots == 0,
                "wrong magic waited for parameters or consumed bytes");
        splicestreamDestroy(stream);
    }
}

static void testCreditGrammar(void)
{
    require(kMuxFlagRelease == 7 && kMuxFlagReset == 8 && kMuxFlagDone == 9 && kMuxReleaseLength == 8,
            "Credit Mux control values changed");
    const uint32_t lengths[] = {0, 1, 7, 8, 9, kMuxMaxDataFrameLength, kMuxMaxDataFrameLength + 1};
    const uint32_t ids[]     = {0, 1, UINT32_MAX};
    for (unsigned type = 0; type <= UINT8_MAX; ++type)
        for (size_t i = 0; i < ARRAY_SIZE(lengths); ++i)
            for (size_t j = 0; j < ARRAY_SIZE(ids); ++j)
            {
                mux_frame_t frame        = {.flags = (uint8_t) type, .length = lengths[i], .cid = ids[j]};
                const bool  valid_length = type == 4   ? frame.length <= kMuxMaxDataFrameLength
                                           : type == 7 ? frame.length == 8
                                                       : frame.length == 0;
                const bool  valid_cid    = frame.cid != 0 || type == 5 || type == 6;
                require(muxCreditFrameValid(&frame) == (valid_length && valid_cid && type <= 9),
                        "wrong Credit Mux type, length or CID acceptance");
            }
}

static void testCreditRelease(buffer_pool_t *pool)
{
    const uint8_t  header[]  = {0, 0, 8, 7, 0x12, 0x34, 0x56, 0x78};
    const uint8_t  done[]    = {0, 0, 0, 9, 0x12, 0x34, 0x56, 0x78};
    const uint64_t offsets[] = {0, UINT64_C(0x8123456789abcdef), UINT64_MAX};
    for (size_t i = 0; i < ARRAY_SIZE(offsets); ++i)
    {
        uint8_t  unaligned[1 + kMuxReleaseLength + kMuxFrameLength];
        uint8_t *body = unaligned + 1;
        muxEncodeRelease(body, offsets[i]);
        for (unsigned byte = 0; byte < kMuxReleaseLength; ++byte)
            require(body[byte] == (uint8_t) (offsets[i] >> ((7U - byte) * 8U)), "RELEASE body is not big-endian");
        memoryCopy(body + kMuxReleaseLength, done, sizeof(done));
        splice_stream_t *stream = splicestreamCreate(pool, kMuxFrameLength);
        pushBytes(pool, stream, header, sizeof(header));
        mux_frame_t frame;
        require(muxInspectHeader(splicestreamPeekHeader(stream), &frame) == kMuxPeekReady &&
                    muxCreditFrameValid(&frame) && frame.flags == kMuxFlagRelease && frame.cid == kTestCid,
                "invalid RELEASE header");
        uint64_t released = 42;
        for (unsigned n = 0; n < kMuxReleaseLength; ++n)
        {
            require(! capturedControl(stream, &frame, &released) && released == 42 &&
                        splicestreamLength(stream) == kMuxFrameLength + n,
                    "incomplete RELEASE was consumed or applied");
            pushBytes(pool, stream, body + n, n == kMuxReleaseLength - 1 ? 1 + kMuxFrameLength : 1);
        }
        require(capturedControl(stream, &frame, &released) && released == offsets[i],
                "fragmented RELEASE lost precision or changed byte order");
        require(muxInspectHeader(splicestreamPeekHeader(stream), &frame) == kMuxPeekReady &&
                    muxCreditFrameValid(&frame) && frame.flags == kMuxFlagDone &&
                    capturedControl(stream, &frame, &released) && splicestreamLength(stream) == 0 &&
                    splicestreamCharge(stream) == 0,
                "coalesced DONE was not consumed exactly once");
        splicestreamDestroy(stream);
    }

#if WW_HAVE_SPLICE
    // Let the first three RELEASE bytes come from the resident prefix and the rest from the pipe.
    splice_stream_t *stream = splicestreamCreate(pool, kMuxFrameLength);
    sbuf_t          *pipe   = makeSplicePattern(pool, 5);
    memoryCopy(sbufShiftLeft(pipe, 3), "ABC", 3);
    memoryCopy(sbufShiftLeft(pipe, sizeof(header)), header, sizeof(header));
    require(splicestreamPush(stream, pipe), "could not admit pipe-backed RELEASE");
    mux_frame_t frame;
    uint64_t    released = 0;
    uint64_t    expected = 0x414243;
    for (uint32_t byte = 0; byte < 5; ++byte)
        expected = (expected << 8) | patternByte(byte);
    require(muxInspectHeader(splicestreamPeekHeader(stream), &frame) == kMuxPeekReady && muxCreditFrameValid(&frame) &&
                capturedControl(stream, &frame, &released) && released == expected && splicestreamLength(stream) == 0 &&
                splicestreamCharge(stream) == 0,
            "mixed prefix and pipe RELEASE decoding did not consume the whole body");
    splicestreamDestroy(stream);
#endif
}
