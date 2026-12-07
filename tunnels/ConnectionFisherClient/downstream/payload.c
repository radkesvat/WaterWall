#include "structure.h"

#include "loggers/network_logger.h"

void connectionfisherclientTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    connectionfisherclient_lstate_t *ls = lineGetState(l, t);

    if (ls->role != kConnectionFisherClientRoleChild)
    {
        LOGW("ConnectionFisherClient: unexpected downstream payload on the main line");
        lineReuseBuffer(l, buf);
        if (ls->role == kConnectionFisherClientRoleMain)
        {
            connectionfisherclientCloseMainLine(t, l);
        }
        return;
    }

    if (ls->main_line == NULL)
    {
        /* A retired candidate may still receive admitted data before its own
         * Finish. A detached winner is only draining output toward next. */
        lineReuseBuffer(l, buf);
        return;
    }

    if (! ls->child_handshake_complete)
    {
        connectionfisherclientHandleChildHandshakePayload(t, l, buf);
        return;
    }

    if (! lineIsAlive(ls->main_line))
    {
        lineReuseBuffer(l, buf);
        connectionfisherclientCloseChildLine(t, l, false);
        return;
    }

    connectionfisherclient_lstate_t *main_ls = lineGetState(ls->main_line, t);
    if (main_ls->selected_child != l)
    {
        lineReuseBuffer(l, buf);
        connectionfisherclientCloseChildLine(t, l, false);
        return;
    }

    if (main_ls->selecting_child)
    {
        if (UNLIKELY(sbufGetLength(buf) == 0))
        {
            lineReuseBuffer(l, buf);
            return;
        }
        /* Older bytes coalesced with FISH! precede reentrant replies during
         * selection callbacks. This is a protocol ordering barrier, not Pause. */
        if (UNLIKELY(sbufGetLength(buf) > kConnectionFisherMaxPendingUpBytes - bufferstreamGetLength(&ls->read_stream)))
        {
            lineReuseBuffer(l, buf);
            connectionfisherclientCloseChildLine(t, l, true);
            return;
        }
        buf = sbufEnsureOrdinary(lineGetBufferPool(l), buf);
        bufferstreamPush(&ls->read_stream, buf);
        return;
    }
    discard lineCallWithRefWithBuf(ls->main_line, tunnelPrevDownStreamPayload, t, buf);
}
