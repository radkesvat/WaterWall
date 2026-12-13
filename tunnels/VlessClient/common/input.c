#include "internal.h"
#include "loggers/network_logger.h"

/* Never consume a byte of TCP body or
 * the first UDP frame as response metadata, including coalesced pipe input. */
vless_header_result_t vlessclientReadResponse(vlessclient_lstate_t *ls)
{
    if (! bufferreaderGather(&ls->reader, kVlessResponseLen))
        return kVlessHeaderIncomplete;
    if (UNLIKELY(ls->header[0] != kVlessVersion))
    {
        LOGE("VlessClient: invalid response header version=%u", (unsigned) ls->header[0]);
        return kVlessHeaderInvalid;
    }
    if (! bufferreaderGather(&ls->reader, kVlessResponseLen + ls->header[1]))
        return kVlessHeaderIncomplete;
    if (ls->header[1] != 0)
        LOGW("VlessClient: accepting response header with non-empty addons (len=%u)", (unsigned) ls->header[1]);
    bufferreaderConsumeHeader(&ls->reader);
    ls->response_complete = true;
    return kVlessHeaderReady;
}
