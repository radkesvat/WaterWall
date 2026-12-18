#pragma once

#include "line.h"
#include "local_widle_table.h"

static inline bool tcpAdapterShouldLingerOnClose(const line_t *line, bool linger_on_normal_close)
{
    return lineHasPeerWriteShutdown(line) || (linger_on_normal_close && ! lineIsFallback(line));
}

/* Caller runs on the socket/table owner worker, has removed the socket's old
 * idle item and detached callbacks reaching line state, has verified that the
 * socket is established, and has transferred all accepted output to WIO. The
 * key wioGetID(io) must be unused in this table.
 *
 * On Linux, takes over a healthy socket while normal dispatch is open. It
 * flushes output for at most WIO_DEFAULT_CLOSE_TIMEOUT, shuts down sending, then
 * discards input until peer close, five seconds idle, or thirty seconds total.
 * A nonzero max_discard_bytes bounds input consumed from the start of cleanup,
 * including while output flushes. At exhaustion reads stop; accepted output
 * retains its original flush deadline, then the socket closes without another
 * receive-linger phase. Zero leaves input bounded only by the time limits.
 * The threshold may be crossed by one receive and does not bound kernel input.
 * The detached socket owns no line reference and stays in the supplied table
 * for shutdown drain. Expiry or Stop detaches the idle item before freeing
 * the socket. Only the close callback releases the independent context.
 *
 * True transfers ownership even if the socket is already terminal. The
 * caller must never use it again. False leaves socket ownership unchanged and
 * asks the caller to use ordinary close. Unsupported platforms return false. */
bool tcpAdapterBeginCloseLinger(wio_t *io, local_idle_table_t *table, uint64_t max_discard_bytes);
