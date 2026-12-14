#include "codec.h"
#include "wendian.h"

#include <brotli/decode.h>
#include <brotli/encode.h>

enum
{
    kBrotliQuality        = 4,
    kBrotliWindowBits     = 18,
    kBrotliWorkspaceBytes = 8U * 1024U * 1024U,
    kOriginalLengthBytes  = 4,
    kLengthOffset         = 1 + kAuthenticationCorrelationIdSize,
    kFrameHeader          = kAuthenticationRequestHeaderSize
};

static_assert(kAuthenticationResponseHeaderSize == kAuthenticationRequestHeaderSize, "authentication frame geometry");

bool authenticationCodecReadSettings(const cJSON *settings, bool *enabled, uint32_t *minimum)
{
    if (! jsonObjectFieldStringsAreExact(settings, "compression") ||
        ! jsonObjectFieldStringsAreExact(settings, "compression-min-bytes"))
        return false;
    const cJSON *mode = cJSON_GetObjectItemCaseSensitive(settings, "compression");
    if (mode != NULL && (! cJSON_IsString(mode) ||
                         (strcmp(mode->valuestring, "brotli") != 0 && strcmp(mode->valuestring, "none") != 0)))
        return false;

    int64_t threshold = kAuthenticationBrotliDefaultMinimum;
    if (jsonGetObjectIntegerInRange(settings, "compression-min-bytes", 0, kAuthenticationBrotliMaxBytes, &threshold) ==
        kJsonValueInvalid)
        return false;

    *enabled = mode == NULL || strcmp(mode->valuestring, "brotli") == 0;
    *minimum = (uint32_t) threshold;
    return true;
}

/* The codec can retain copies of credential-bearing user rows. Use a separate,
 * bounded workspace for every operation and wipe it on every exit. */
typedef union codec_allocation_u {
    ww_max_align_t alignment;
    size_t         bytes;
} codec_allocation_t;

static void *codecAllocate(void *context, size_t bytes)
{
    size_t *remaining = context;
    if (*remaining < sizeof(codec_allocation_t) || bytes > *remaining - sizeof(codec_allocation_t))
        return NULL;
    const size_t        total = sizeof(codec_allocation_t) + bytes;
    codec_allocation_t *block = memoryAllocate(total);
    *remaining -= total;
    block->bytes = total;
    return block + 1;
}

static void codecFree(void *context, void *ptr)
{
    if (ptr == NULL)
        return;
    size_t             *remaining = context;
    codec_allocation_t *block     = (codec_allocation_t *) ptr - 1;
    *remaining += block->bytes;
    memorySecureZero(block, block->bytes);
    memoryFree(block);
}

static bool codecAllowed(uint8_t type, bool request)
{
    if (request)
        return type == kAuthenticationRequestTypePushUserStats || type == kAuthenticationRequestTypeLive;
    return type == kAuthenticationResponseTypeUsers || type == kAuthenticationResponseTypePolicy ||
           type == kAuthenticationResponseTypeOk;
}

void authenticationCodecEncode(sbuf_t *message, uint32_t envelope_size, uint32_t minimum)
{
    assert(envelope_size == kAuthenticationRequestEnvelopeHeaderSize ||
           envelope_size == kAuthenticationResponseEnvelopeHeaderSize);
    const size_t length = sbufGetLength(message);
    if (length <= envelope_size + kFrameHeader + kOriginalLengthBytes)
        return;

    uint8_t       *wire  = sbufGetMutablePtr(message);
    uint8_t       *frame = wire + envelope_size;
    const uint32_t body  = GET_BE32(frame + kLengthOffset);
    if (body < minimum || body > kAuthenticationBrotliMaxBytes || length != envelope_size + kFrameHeader + body ||
        ! codecAllowed(frame[0], envelope_size == kAuthenticationRequestEnvelopeHeaderSize))
        return;

    size_t              workspace = kBrotliWorkspaceBytes;
    BrotliEncoderState *encoder   = BrotliEncoderCreateInstance(codecAllocate, codecFree, &workspace);
    if (encoder == NULL)
        return;

    uint8_t       *encoded      = memoryAllocate(body);
    uint8_t       *output       = encoded;
    const uint8_t *input        = frame + kFrameHeader;
    size_t         available_in = body, available_out = body - kOriginalLengthBytes;
    const bool     success = BrotliEncoderSetParameter(encoder, BROTLI_PARAM_QUALITY, kBrotliQuality) &&
                         BrotliEncoderSetParameter(encoder, BROTLI_PARAM_LGWIN, kBrotliWindowBits) &&
                         BrotliEncoderSetParameter(encoder, BROTLI_PARAM_SIZE_HINT, body) &&
                         BrotliEncoderCompressStream(
                             encoder, BROTLI_OPERATION_FINISH, &available_in, &input, &available_out, &output, NULL) &&
                         BrotliEncoderIsFinished(encoder) && available_in == 0 && available_out != 0;
    BrotliEncoderDestroyInstance(encoder);
    assert(workspace == kBrotliWorkspaceBytes);
    if (success)
    {
        const uint32_t data_len = body - (uint32_t) available_out;
        const uint32_t wire_len = envelope_size + kFrameHeader + data_len;
        frame[0] |= kAuthenticationBrotliFlag;
        PUT_BE32(frame + kLengthOffset, data_len);
        PUT_BE32(frame + kFrameHeader, body);
        memoryCopy(frame + kFrameHeader + kOriginalLengthBytes, encoded, data_len - kOriginalLengthBytes);
        memorySecureZero(wire + wire_len, length - wire_len);
        PUT_BE32(wire, wire_len - kAuthenticationMessageHeaderSize);
        sbufSetLength(message, wire_len);
    }
    memorySecureZero(encoded, body);
    memoryFree(encoded);
}

bool authenticationCodecDecode(buffer_pool_t *pool, sbuf_t **payload, bool request)
{
    const size_t length = sbufGetLength(*payload);
    if (length <= kFrameHeader + kOriginalLengthBytes || length > kFrameHeader + kAuthenticationBrotliMaxBytes)
        return false;
    const uint8_t *frame    = sbufGetRawPtr(*payload);
    const uint8_t  type     = frame[0] & ~kAuthenticationBrotliFlag;
    const uint32_t body     = GET_BE32(frame + kLengthOffset);
    const uint32_t original = GET_BE32(frame + kFrameHeader);
    if (! authenticationCodecFlagged(frame[0]) || ! codecAllowed(type, request) || body != length - kFrameHeader ||
        body >= original || original > kAuthenticationBrotliMaxBytes)
        return false;

    const uint8_t *input = frame + kFrameHeader + kOriginalLengthBytes;
    /* RFC 7932 WBITS uses least-significant bits first. An odd prefix
     * followed by n=1..7 encodes 17+n. Other standard windows are <=17.
     * The decoder's large-window extension remains disabled. */
    if ((input[0] & 1U) != 0 && 17U + ((input[0] >> 1) & 7U) > kBrotliWindowBits)
        return false;

    size_t              workspace = kBrotliWorkspaceBytes;
    BrotliDecoderState *decoder   = BrotliDecoderCreateInstance(codecAllocate, codecFree, &workspace);
    if (decoder == NULL)
        return false;
    sbuf_t                   *decoded      = bufferpoolGetBestFit(pool, kFrameHeader + original, 0);
    uint8_t                  *raw          = sbufGetMutablePtr(decoded);
    uint8_t                  *output       = raw + kFrameHeader;
    size_t                    available_in = body - kOriginalLengthBytes, available_out = original;
    const BrotliDecoderResult result =
        BrotliDecoderDecompressStream(decoder, &available_in, &input, &available_out, &output, NULL);
    BrotliDecoderDestroyInstance(decoder);
    assert(workspace == kBrotliWorkspaceBytes);
    if (result != BROTLI_DECODER_RESULT_SUCCESS || available_in != 0 || available_out != 0)
    {
        memorySecureZero(raw + kFrameHeader, original);
        bufferpoolReuseBuffer(pool, decoded);
        return false;
    }
    raw[0] = type;
    memoryCopy(raw + 1, frame + 1, kAuthenticationCorrelationIdSize);
    PUT_BE32(raw + kLengthOffset, original);
    sbufSetLength(decoded, kFrameHeader + original);
    memorySecureZero(sbufGetMutablePtr(*payload), length);
    bufferpoolReuseBuffer(pool, *payload);
    *payload = decoded;
    return true;
}
