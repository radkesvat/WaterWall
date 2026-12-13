#include "internal.h"

#include "TrojanCommon/input.h"

socks_address_result_t trojanclientReadUdpHeader(trojanclient_lstate_t *ls)
{
    if (ls->header_ready)
        return kSocksAddressComplete;

    const socks_address_result_t result = trojanReadUdpHeader(&ls->reader, &ls->body_length);
    ls->header_ready                    = result == kSocksAddressComplete;
    return result;
}

sbuf_t *trojanclientExtractUdpBody(trojanclient_lstate_t *ls)
{
    sbuf_t *result   = bufferreaderTakeBody(&ls->reader, ls->body_length);
    ls->header_ready = false;
    ls->body_length  = 0;
    return result;
}
