#pragma once

/*
 * Use the same TCP write gate, WIO and drain feedback as the adapters.
 * A local socketpair avoids a listening port. Only the test socket's send
 * is wrapped. Drain it in bounded slices so a host socket buffer smaller
 * than a record cannot introduce an unplanned short write.
 */
#include "TcpAdapterCommon/adapter_io.h"

#include <errno.h>
#include <sys/socket.h>
#include <unistd.h>

static struct
{
    local_idle_table_t *idle;
    wio_t              *io;
    size_t              accepted, limit, held_charge;
    unsigned            pauses, resumes;
    int                 fd, peer;
    bool                primed;
} pqTcp = {.fd = -1};

ssize_t __real_send(int fd, const void *data, size_t bytes, int flags);
ssize_t __wrap_send(int fd, const void *data, size_t bytes, int flags);
ssize_t __wrap_send(int fd, const void *data, size_t bytes, int flags)
{
    if (fd != pqTcp.fd)
        return __real_send(fd, data, bytes, flags);
    if (pqTcp.accepted == pqTcp.limit)
    {
        errno = EAGAIN;
        return -1;
    }
    const size_t count  = MIN_SIZE(bytes, pqTcp.limit - pqTcp.accepted);
    size_t       offset = 0;
    while (offset < count)
    {
        uint8_t        received[16384];
        const uint8_t *input = (const uint8_t *) data + offset;
        const ssize_t  sent  = write(fd, input, MIN_SIZE(count - offset, sizeof(received)));
        if (sent < 0 && errno == EINTR)
            continue;
        twfRequire(sent > 0, "controlled socketpair write failed");
        size_t used = 0;
        while (used < (size_t) sent)
        {
            const ssize_t n = read(pqTcp.peer, received + used, (size_t) sent - used);
            if (n < 0 && errno == EINTR)
                continue;
            twfRequire(n > 0, "could not read back the bytes accepted by WIO");
            used += (size_t) n;
        }
        const unsigned expected = pqTcp.accepted ? 1U + (unsigned) ((pqTcp.accepted - 1) / kMuxMaxDataFrameLength) : 0;
        twfRequire(memoryCompare(received, input, used) == 0 && received[0] == expected &&
                       received[used - 1] == expected,
                   "the peer received a missing or duplicated WIO suffix");
        offset += used;
        pqTcp.accepted += used;
    }
    return (ssize_t) count;
}

static void frameAttachTcp(tunnel_t *t, line_t *line)
{
    if (! frameTcpEndpoint)
        return; // A sibling on this path uses the immediate sink.
    memoryZero(&pqTcp, sizeof(pqTcp));
    int pair[2];
    twfRequire(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, pair) == 0, "could not create TCP write fixture");
    pqTcp.fd   = pair[0];
    pqTcp.peer = pair[1];
    pqTcp.idle = localIdleTableTryCreate(frameFixture->env.loop);
    pqTcp.io   = wioGet(frameFixture->env.loop, pqTcp.fd);
    twfRequire(pqTcp.idle && pqTcp.io && tcpAdapterAttach(t, line, pqTcp.io, pqTcp.idle, kReceiveUp, 60000, 60000),
               "failed to attach the Mux service's WIO");
    if (kReceiveUp)
        wioConnectCallBack(pqTcp.io);
}

static void frameTcpFinish(tunnel_t *endpoint, line_t *line)
{
    twfRequire(line == pqFixture->child_l && pqSlowWrites == 64 && wioCheckWriteComplete(pqTcp.io),
               "a TCP endpoint received Finish before the ordered writes");
    if (kReceiveUp)
        twfNextFinish(endpoint, line);
    else
        twfPrevFinish(endpoint, line);
    tcpAdapterFinish(lineGetState(line, endpoint), false, 0);
}

static tunnel_t *frameCreateTcpEndpoint(twf_trace_t *trace)
{
    tunnel_t *endpoint = tunnelCreate(NULL, sizeof(twf_trace_t *), sizeof(tcp_adapter_t));
    twfRequire(endpoint != NULL, "failed to allocate the TCP endpoint");
    *(twf_trace_t **) tunnelGetState(endpoint) = trace;
    endpoint->onLineCleanup                    = tcpAdapterCleanup;
    if (kReceiveUp)
    {
        endpoint->fnInitU   = frameAttachTcp;
        endpoint->fnFinishU = frameTcpFinish;
    }
    else
        endpoint->fnFinishD = frameTcpFinish;
    return endpoint;
}

static void pqObserveTcpPause(tunnel_t *relay, line_t *line)
{
    twfRequire(line == pqFixture->child_l && ++pqTcp.pauses == 1, "the sixth write issued a second local Pause");
    if (kReceiveUp)
        tunnelPrevDownstreamPause(relay, line);
    else
        tunnelNextUpstreamPause(relay, line);
}

static void pqObserveTcpResume(tunnel_t *relay, line_t *line)
{
    twfRequire(line == pqFixture->child_l && ++pqTcp.resumes == 1 && pqSlowWrites == 64 && ! frameQueued(line) &&
                   wioCheckWriteComplete(pqTcp.io),
               "the TCP endpoint sent Resume before both queues drained");
    if (kReceiveUp)
        tunnelPrevDownstreamResume(relay, line);
    else
        tunnelNextUpstreamResume(relay, line);
}

static void pqStartTcpStall(pq_fixture_t *f)
{
    if (kReceiveUp)
    {
        f->hops[0]->fnPauseD  = pqObserveTcpPause;
        f->hops[0]->fnResumeD = pqObserveTcpResume;
    }
    else
    {
        f->hops[0]->fnPauseU  = pqObserveTcpPause;
        f->hops[0]->fnResumeU = pqObserveTcpResume;
    }
    uint8_t start[kMuxFrameLength + 1];
    appendInputFrame(start, 0, kTestChildCid, kMuxFlagData, 1, 0);
    pqReceiveBytes(f, start, sizeof(start));
    muxTestSettle();
    twfRequire(pqTcp.pauses == 1 && ! pqTcp.resumes && wioGetWriteBufSize(pqTcp.io) == 1,
               "the initial stalled byte failed to start TCP pressure");
}

static void pqDrainTcp(pq_fixture_t *f, bool second)
{
    const unsigned before = pqSlowWrites;
    pqTcp.limit =
        second ? 1U + 64U * kMuxMaxDataFrameLength : 1U + 5U * kMuxMaxDataFrameLength + kMuxMaxDataFrameLength / 2U;
    for (unsigned i = 0; i < 8 && pqSlowWrites == before; ++i)
        twfRequire(wloopProcessEvents(f->env.loop, 10) >= 0, "the WIO owner failed to dispatch writable progress");
}

static void pqEndTcpDrain(pq_fixture_t *f, bool peer_close)
{
    twfRequire(pqTcp.accepted == 1U + 64U * kMuxMaxDataFrameLength && pqTcp.pauses == 1 &&
                   pqTcp.resumes == (unsigned) ! peer_close,
               "the TCP drain changed bytes or sent a signal after the return edge sealed");
    if (! peer_close)
    {
        pqFinish(f->mux, f->child_l);
        muxTestSettle();
    }
    twfRequire(! wioExists(f->env.loop, pqTcp.fd) && ! localidletableGetItemCount(pqTcp.idle),
               "the TCP endpoint retained its socket or idle item");
    pqTcp.fd = -1;
    close(pqTcp.peer);
    localidletableDestroy(pqTcp.idle);
}
