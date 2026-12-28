#include "HttpCommon/websocket_decoder.h"
#include "HttpCommon/buffers.h"

static bool httpWebSocketOpcodeIsSupported(uint8_t opcode)
{
    return opcode == 0 || opcode == 1 || opcode == 2 || opcode == 8 || opcode == 9 || opcode == 10;
}

static void consumeDecoded(http_websocket_input_t input, size_t n)
{
    sbuf_t *buf = *input.decoded;
    if (sbufGetLength(buf) == n)
    {
        bufferpoolReuseBuffer(input.pool, buf);
        *input.decoded = NULL;
    }
    else
        sbufShiftRight(buf, n);
}

static sbuf_t *takeBody(http_websocket_input_t input, size_t n)
{
    if (input.wire)
        return streamTakeBytes(input.wire, n);
    sbuf_t *buf = *input.decoded;
    if (sbufGetLength(buf) == n)
    {
        *input.decoded = NULL;
        return buf;
    }
    sbuf_t *piece = httpDataBuffer(input.pool, n);
    sbufAppendBytesInPlace(piece, sbufGetRawPtr(buf), n);
    consumeDecoded(input, n);
    return piece;
}

http_websocket_result_t httpWebSocketDecoderStep(http_websocket_decoder_t *state, http_websocket_input_t input,
                                                 bool expect_masked, bool allow_data, unsigned *steps_left,
                                                 sbuf_t **out)
{
    assert(state && steps_left && out && ((input.wire != NULL) != (input.decoded != NULL)));
    *out = NULL;

    for (;;)
    {
        size_t available = input.wire       ? streamAvailable(input.wire)
                           : *input.decoded ? sbufGetLength(*input.decoded)
                                            : 0;
        if (! state->active)
        {
            if (available < 2)
                return kHttpWebSocketNeedMore;

            const uint8_t *head =
                input.wire ? streamPeek(input.wire, min(available, (size_t) 14)) : sbufGetRawPtr(*input.decoded);
            if (! head)
                return kHttpWebSocketError;
            const bool    fin    = (head[0] & 0x80U) != 0;
            const uint8_t opcode = head[0] & 0x0FU;
            const bool    masked = (head[1] & 0x80U) != 0;
            uint64_t      length = head[1] & 0x7FU;
            size_t        header = 2;

            if (masked != expect_masked || ! httpWebSocketOpcodeIsSupported(opcode) || ((opcode & 0x08U) != 0 && ! fin))
                return kHttpWebSocketError;

            if (length == 126)
            {
                if (available < 4)
                    return kHttpWebSocketNeedMore;
                length = ((uint64_t) head[2] << 8) | head[3];
                header = 4;
            }
            else if (length == 127)
            {
                if (available < 10)
                    return kHttpWebSocketNeedMore;
                length = 0;
                for (size_t i = 2; i < 10; ++i)
                    length = (length << 8) | head[i];
                header = 10;
            }

            if (length > UINT32_MAX || ((opcode & 0x08U) != 0 && length > 125))
                return kHttpWebSocketError;
            if (available < header + (masked ? 4U : 0U))
                return kHttpWebSocketNeedMore;

            *state = (http_websocket_decoder_t) {
                .remaining = (uint32_t) length, .opcode = opcode, .active = true, .masked = masked};
            if (masked)
            {
                memoryCopy(state->mask_key, head + header, 4);
                header += 4;
            }
            if (input.wire)
                streamConsume(input.wire, header);
            else
                consumeDecoded(input, header);
            available -= header;
        }

        const bool control = (state->opcode & 0x08U) != 0;
        if (control && available < state->remaining)
            return kHttpWebSocketNeedMore;
        if (! control && state->remaining != 0 && available == 0)
            return kHttpWebSocketNeedMore;

        const uint32_t take =
            control ? state->remaining
                    : (uint32_t) min((size_t) min(state->remaining, kHttpWebSocketBodySliceBytes), available);
        if (! *steps_left || (take && ! control && ! allow_data))
            return kHttpWebSocketYield;
        --*steps_left;
        if (take > 0)
        {
            *out = takeBody(input, take);
            if (! *out)
                return kHttpWebSocketError;
            if (state->masked)
            {
                uint8_t *data = sbufGetMutablePtr(*out);
                for (uint32_t i = 0; i < take; ++i)
                    data[i] ^= state->mask_key[(state->mask_offset + i) & 3U];
                state->mask_offset = (uint8_t) ((state->mask_offset + take) & 3U);
            }
            state->remaining -= take;
        }

        const uint8_t opcode = state->opcode;
        if (state->remaining == 0)
            *state = (http_websocket_decoder_t) {0};

        if (opcode == 8)
            return kHttpWebSocketClose;
        if (opcode == 9)
            return kHttpWebSocketPing;
        if (opcode == 10)
            return kHttpWebSocketPong;
        if (take > 0)
            return kHttpWebSocketData;
        /* Empty data frames carry no application bytes. Continue to the next
         * header so they cannot leave already-buffered following frames idle. */
    }
}
