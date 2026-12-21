#pragma once

#include "wloop.h"

enum
{
    kTcpWritePauseBytes = 1U << 12,
    // A small connecting payload can occupy a full ordinary read buffer.
    kTcpWritePauseCharge = 1U << 20
};

// While the adapter is attached, the completion callback is the Pause latch.
// Publish it before calling out and retain it through Est and queued feedback.
static inline bool tcpAdapterPauseWrite(wio_t *io, bool direct, wwrite_cb complete)
{
    const size_t pending = wioGetWriteBufSize(io);
    if (pending == 0 || wioGetCallBackWrite(io) != NULL ||
        (! direct && pending < kTcpWritePauseBytes && wioGetWriteCharge(io) < kTcpWritePauseCharge))
        return false;
    wioSetCallBackWrite(io, complete);
    return true;
}

static inline bool tcpAdapterResumeWrite(wio_t *io)
{
    if (! wioCheckWriteComplete(io) || wioGetCallBackWrite(io) == NULL)
        return false;
    wioSetCallBackWrite(io, NULL);
    return true;
}

/* Local cleanup takes over before a flush, close or handoff to linger. */
static inline void tcpAdapterDetach(wio_t *io)
{
    wioSetCallBackClose(io, NULL);
    wioSetCallBackWrite(io, NULL);
    wioSetCallBackRead(io, NULL);
    wioSetCallBackConnect(io, NULL);
    weventSetUserData(io, NULL);
}
