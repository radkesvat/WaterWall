#include "internal.h"

void vmessclientLinestateInitialize(vmessclient_lstate_t *ls, line_t *l)
{
    *ls = (vmessclient_lstate_t) {.line = l, .phase = kVmessClientPhaseIdle};
}

void vmessclientLinestateDestroy(vmessclient_lstate_t *ls)
{
    if (ls->stats_counted)
    {
        vmessclient_tstate_t *ts = tunnelGetState(ls->tunnel);
        atomicDecU64Relaxed(ls->kind == kVmessClientLineKindUdpCarrier ? &ts->stats.active_carriers
                                                                       : &ts->stats.active_applications);
    }
    firstPayloadWindowCancel(&ls->first_payload);
    addresscontextReset(&ls->target_addr);
    vmessBodyDestroy(&ls->output_crypto);
    vmessBodyDestroy(&ls->input_crypto);
    memorySecureZero(ls->response_key, sizeof(ls->response_key));
    memorySecureZero(ls->response_iv, sizeof(ls->response_iv));
    lineZeroState(ls, sizeof(*ls));
}

void vmessclientCountLine(vmessclient_lstate_t *ls)
{
    assert(! ls->stats_counted && ls->tunnel != NULL);
    vmessclient_tstate_t *ts = tunnelGetState(ls->tunnel);
    atomicIncU64Relaxed(ls->kind == kVmessClientLineKindUdpCarrier ? &ts->stats.active_carriers
                                                                   : &ts->stats.active_applications);
    ls->stats_counted = true;
}
