#pragma once

#include "loggers/network_logger.h"
#include "splice_frame_reader.h"
#include "tunnel.h"

/* A normal slot receives each buffer only after the previous drain returns.
 * Admit consumes this delivery. Only the protocol reader owns retained input. */
static inline bool tunnelBeginFrameInput(tunnel_t *t, line_t *line, splice_frame_reader_t *reader, sbuf_t *buf,
                                         TunnelLineCleanup cleanup, const char *name)
{
    const size_t               bytes  = sbufGetLength(buf);
    const splice_frame_admit_t result = spliceframereaderAdmit(reader, buf);
    if (result == kSpliceFrameDrain)
        return true;
    if (result == kSpliceFrameEmpty)
        return false;
    assert(result == kSpliceFramePushFailed);
    LOGW("%s: closing connection: input queue admission failed "
         "(retained_bytes=%zu, incoming_bytes=%zu)",
         name,
         spliceframereaderLength(reader),
         bytes);
    tunnelCloseFrom(t, line, cleanup);
    return false;
}
