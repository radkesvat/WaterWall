#include "TcpAdapterCommon/close_linger.h"

#include "loggers/network_logger.h"

#ifdef OS_LINUX
typedef struct tcp_adapter_linger_s
{
    wio_t              *io;
    local_idle_table_t *table;
    local_idle_item_t  *idle;
    uint64_t            deadline_ms;
    uint64_t            max_discard_bytes;
    uint64_t            discard_bytes_remaining;
} tcp_adapter_linger_t;

enum
{
    kCloseLingerIdleMs  = 5000,
    kCloseLingerTotalMs = 30000
};

static void onLingerClose(wio_t *io)
{
    tcp_adapter_linger_t *linger = weventGetUserdata(io);
    weventSetUserData(io, NULL);
    wioSetCallBackRead(io, NULL);
    wioSetCallBackReadEOF(io, NULL);
    wioSetCallBackWrite(io, NULL);
    local_idle_item_t *idle = linger->idle;
    linger->idle            = NULL;
    if (idle != NULL)
    {
        bool removed = localidletableRemoveIdleItem(linger->table, idle);
        if (! removed)
        {
            LOGF("TcpAdapterCommon: failed to remove closing socket idle item");
            abortProgramNow(1);
        }
    }
    memoryFree(linger);
}

static void onLingerExpire(local_idle_item_t *item)
{
    tcp_adapter_linger_t *linger = item->userdata;
    item->userdata               = NULL;
    linger->idle                 = NULL;
    linger->table                = NULL;
    // Stop and expiry discard any pending output without extending the deadline.
    wioClose(linger->io);
}

static void onLingerRead(wio_t *io, sbuf_t *buf)
{
    tcp_adapter_linger_t *linger = weventGetUserdata(io);
    const uint64_t        bytes  = sbufGetLength(buf);
    bufferpoolReuseBuffer(wloopGetBufferPool(weventGetLoop(io)), buf);
    if (linger->max_discard_bytes != 0)
    {
        linger->discard_bytes_remaining -= min(linger->discard_bytes_remaining, bytes);
        if (linger->discard_bytes_remaining == 0)
        {
            wioPauseTcpRead(io);
            // Keep accepted output and its original flush deadline, without
            // reopening the receive window or starting a new linger phase.
            if (wioCheckWriteComplete(io))
                wioClose(io);
            return;
        }
    }
    if (linger->deadline_ms == 0)
        return;

    const uint64_t now = wloopNowMonotonicMS(weventGetLoop(io));
    if (now >= linger->deadline_ms)
    {
        wioClose(io);
        return;
    }
    localidletableKeepIdleItemForAtleast(
        linger->table, linger->idle, min((uint64_t) kCloseLingerIdleMs, linger->deadline_ms - now));
}

static void onLingerWriteComplete(wio_t *io)
{
    if (! wioCheckWriteComplete(io))
        return;

    tcp_adapter_linger_t *linger = weventGetUserdata(io);
    if (wioHasReadEOF(io) || (linger->max_discard_bytes != 0 && linger->discard_bytes_remaining == 0))
    {
        wioClose(io);
        return;
    }

    wioSetCallBackWrite(io, NULL);
    if (shutdown(wioGetFD(io), SHUT_WR) != 0)
    {
        wioClose(io);
        return;
    }

    local_idle_item_t *idle = linger->idle;
    linger->idle            = NULL;
    bool removed            = localidletableRemoveIdleItem(linger->table, idle);
    if (! removed)
    {
        LOGF("TcpAdapterCommon: failed to replace draining socket idle item");
        abortProgramNow(1);
    }
    const uint64_t now  = wloopNowMonotonicMS(weventGetLoop(io));
    linger->deadline_ms = now + kCloseLingerTotalMs;
    linger->idle =
        localidletableCreateItem(linger->table, (hash_t) wioGetID(io), linger, onLingerExpire, kCloseLingerIdleMs);
    if (linger->idle == NULL)
    {
        LOGF("TcpAdapterCommon: duplicate half-closed socket idle item");
        abortProgramNow(1);
    }
}
void tcpAdapterBeginCloseLinger(wio_t *io, local_idle_table_t *table, uint64_t max_discard_bytes)
{
    assert(io != NULL && table != NULL);
    assert(! wloopIsQuiescing(weventGetLoop(io)) && ! wioIsClosed(io) && ! wioHasReadEOF(io) && wioGetError(io) == 0);

    // The socket owns no line reference and remains in the worker's drain inventory.
    tcp_adapter_linger_t *linger    = memoryAllocateZero(sizeof(*linger));
    linger->io                      = io;
    linger->table                   = table;
    linger->max_discard_bytes       = max_discard_bytes;
    linger->discard_bytes_remaining = max_discard_bytes;
    linger->idle                    = localidletableCreateItem(
        linger->table, (hash_t) wioGetID(io), linger, onLingerExpire, WIO_DEFAULT_CLOSE_TIMEOUT);
    if (linger->idle == NULL)
    {
        LOGF("TcpAdapterCommon: duplicate draining socket idle item");
        abortProgramNow(1);
    }
    weventSetUserData(io, linger);
    wioSetCallBackConnect(io, NULL);
    wioSetCallBackRead(io, onLingerRead);
    // EOF finishes read linger immediately, but the original flush deadline
    // and accepted output survive until the write callback sees zero bytes.
    wioSetCallBackReadEOF(io, onLingerWriteComplete);
    wioSetCallBackClose(io, onLingerClose);
    wioSetCallBackWrite(io, onLingerWriteComplete);
    wioDisableSplice(io);
    onLingerWriteComplete(io);
}
#endif
