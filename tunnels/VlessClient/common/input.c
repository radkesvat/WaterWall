#include "internal.h"
#include "loggers/network_logger.h"

/* Never consume a byte of TCP body or
 * the first UDP frame as response metadata, including coalesced pipe input. */
vless_header_result_t vlessclientReadResponse(vlessclient_lstate_t *ls, stream_input_t *stream)
{
    const size_t available = streamAvailable(stream);
    if (available < kVlessResponseLen)
        return kVlessHeaderIncomplete;
    const uint8_t *header = streamPeek(stream, kVlessResponseLen);
    if (! header)
        return kVlessHeaderInvalid;
    if (UNLIKELY(header[0] != kVlessVersion))
    {
        LOGE("VlessClient: invalid response header version=%u", (unsigned) header[0]);
        return kVlessHeaderInvalid;
    }
    const size_t length = kVlessResponseLen + header[1];
    if (available < length)
        return kVlessHeaderIncomplete;
    if (header[1])
        LOGW("VlessClient: accepting response header with non-empty addons (len=%u)", (unsigned) header[1]);
    streamConsume(stream, length);
    ls->response_complete = true;
    return kVlessHeaderReady;
}
