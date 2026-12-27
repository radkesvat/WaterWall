#pragma once

#include "line.h"
#include "local_widle_table.h"

enum
{
    kTcpWritePauseBytes = 1U << 12,
    // A small connecting payload can occupy a full ordinary read buffer.
    kTcpWritePauseCharge = 1U << 20
};

typedef struct tcp_adapter_s
{
    tunnel_t              *tunnel;
    line_t                *line;
    wio_t                 *io;
    local_idle_item_t     *idle_handle;
    uint64_t               active_idle_timeout_ms;
    tunnel_drain_t         write;
    tunnel_feedback_wait_t resume;
    tunnel_feedback_wait_t read_ready;
    bool                   write_upstream : 1; // Connector writes upstream, listener writes downstream.
    bool                   starting : 1;
    bool                   read_paused : 1;
    bool                   write_blocked : 1;
    bool                   write_paused : 1;
} tcp_adapter_t;

static inline bool tcpAdapterWriteNeedsBlock(wio_t *io, bool direct)
{
    const size_t pending = wioGetWriteBufSize(io);
    return pending != 0 && (direct || pending >= kTcpWritePauseBytes || wioGetWriteCharge(io) >= kTcpWritePauseCharge);
}

/* Release every callback into the old owner before close or transfer. */
static inline void tcpAdapterDetach(wio_t *io)
{
    wioSetCallBackClose(io, NULL);
    wioSetCallBackWrite(io, NULL);
    wioSetCallBackReadEOF(io, NULL);
    wioSetCallBackRead(io, NULL);
    wioSetCallBackConnect(io, NULL);
    weventSetUserData(io, NULL);
}

static inline void tcpAdapterApplyReadPreference(const tcp_adapter_t *ls)
{
    if (UNLIKELY(wioIsSpliceEnabled(ls->io) && (ls->write_upstream ? linePrefersOrdinaryReadDownstream(ls->line)
                                                                   : linePrefersOrdinaryReadUpstream(ls->line))))
        wioDisableSplice(ls->io);
}

/* On success the adapter owns the socket. On refusal the caller still owns it. */
WW_MUST_USE bool tcpAdapterAttach(tunnel_t *t, line_t *line, wio_t *io, local_idle_table_t *table, bool write_upstream,
                                  uint64_t initial_ms, uint64_t active_ms);
void             tcpAdapterOnRead(wio_t *io, sbuf_t *buf);
void             tcpAdapterResumeRead(tcp_adapter_t *ls);
void             tcpAdapterOnWriteComplete(wio_t *io);
void             tcpAdapterWrite(tcp_adapter_t *ls, sbuf_t *buf);
void             tcpAdapterFinish(tcp_adapter_t *ls, bool linger, uint64_t max_discard_bytes);
void             tcpAdapterCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason);
