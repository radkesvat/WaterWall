#include "internal.h"

void socks5serverLinestateInitialize(socks5server_lstate_t *ls, tunnel_t *t, line_t *l, socks5server_line_kind_t kind)
{
    if (kind == kSocks5ServerLineKindUdpClient || kind == kSocks5ServerLineKindUdpRemote)
    {
        linePreferOrdinaryReadBoth(l);
    }
    *ls = (socks5server_lstate_t) {
        .tunnel           = t,
        .line             = l,
        .udp_remote_lines = socks5server_remote_map_t_init(),
        .user_handle      = userHandleEmpty(),
        .phase = kind == kSocks5ServerLineKindControlTcp ? kSocks5ServerPhaseWaitMethod : kSocks5ServerPhaseIdle,
        .kind  = kind,
    };
    if (kind == kSocks5ServerLineKindControlTcp)
        ls->in_stream = bufferstreamCreate(lineGetBufferPool(l), 0);
    else
        bufferstreamInitEmpty(&ls->in_stream, lineGetBufferPool(l), 0);
    bufferqueueInitEmpty(&ls->pending_up);
    bufferqueueInitEmpty(&ls->pending_down);
}

void socks5serverLinestateDestroy(socks5server_lstate_t *ls)
{
    bufferstreamDestroy(&ls->in_stream);
    bufferqueueDestroy(&ls->pending_up);
    bufferqueueDestroy(&ls->pending_down);
    socks5server_remote_map_t_drop(&ls->udp_remote_lines);
    memoryFree(ls->remote_key);
    lineZeroState(ls, sizeof(*ls));
}
