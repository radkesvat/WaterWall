/*
 * Covers: the Credit Mux preface, frame grammar and cumulative RELEASE values.
 * Codec checks use unaligned wire bytes. muxcommon_credit_parent_test.c
 * exercises fragmented offers and RELEASE through the carrier input.
 * CTest: waterwall.muxcommon_wire_unit. Session order and credit are checked
 * separately by the parent state machine and ledger tests.
 */
#pragma once

#include "MuxCommon/credit/wire.h"

static void testCreditPreface(void)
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

    mux_credit_params_t peer = {0};
    for (size_t split = 0; split < kMuxCreditPrefaceLength; ++split)
        require(muxInspectCreditPreface(wire, split, &peer) == kMuxPeekNeedMore && ! peer.slots && ! peer.floor &&
                    ! peer.child && ! peer.parent,
                "incomplete preface published parameters");

    mux_frame_t frame;
    require(muxInspectHeader(wire, &frame) == kMuxPeekInvalidLength,
            "Credit Mux magic was accepted by the Reactive Mux length check");
    require(muxInspectCreditPreface(wire, kMuxCreditPrefaceLength + sizeof(open), &peer) == kMuxPeekReady &&
                peer.slots == local.slots && peer.floor == local.floor && peer.child == local.child &&
                peer.parent == local.parent,
            "coalesced preface changed receive limits");
    require(muxInspectHeader(wire + kMuxCreditPrefaceLength, &frame) == kMuxPeekReady && frame.flags == kMuxFlagOpen &&
                frame.cid == 9,
            "invalid Open after the preface");

    for (unsigned i = 0; i < kMuxFrameLength; ++i)
    {
        peer = (mux_credit_params_t) {0};
        wire[i] ^= 1;
        require(muxInspectCreditPreface(wire, kMuxFrameLength, &peer) == kMuxPeekInvalidMagic && ! peer.slots &&
                    ! peer.floor && ! peer.child && ! peer.parent,
                "wrong magic waited for parameters or published receive limits");
        wire[i] ^= 1;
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

static void testCreditRelease(void)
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
        mux_frame_t frame;
        require(muxInspectHeader(header, &frame) == kMuxPeekReady && muxCreditFrameValid(&frame) &&
                    frame.flags == kMuxFlagRelease && frame.cid == kTestCid,
                "invalid RELEASE header");
        require(muxDecodeRelease(body) == offsets[i], "unaligned RELEASE lost precision or changed byte order");
        require(muxInspectHeader(body + frame.length, &frame) == kMuxPeekReady && muxCreditFrameValid(&frame) &&
                    frame.flags == kMuxFlagDone && frame.cid == kTestCid,
                "wrong DONE offset after RELEASE");
    }
}
