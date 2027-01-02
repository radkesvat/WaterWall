#pragma once

#include "bridge_task.h"
#include "capacity.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "lwip/priv/tcp_priv.h"
#include "wloop_internal.h"

/* Both bridge fixtures send three 16 KiB buffers. Eight real TCP segments
 * cannot hold even the first buffer. The remaining records must stay in
 * WW until the ACK path unblocks the writer outside the owner engine. */
enum
{
    kWriteSize  = 16 * 1024,
    kWriteCount = 3,
    kWriteTotal = kWriteSize * kWriteCount
};

typedef enum bridge_close_mode_e
{
    kApplicationFinish,
    kPeerFin,
    kPeerFinWithTail,
    kResetAfterFin,
    kFullDrainInventory
} bridge_close_mode_t;

typedef enum
{
    kAckBeforeDeadline,
    kAckAtDeadline,
    kAckAfterAbort
} bridge_ack_time_t;

// Both fixtures count actual submissions, including refused attempts.
static unsigned tcp_write_calls, tcp_write_fail_from;
err_t           __real_tcp_write(struct tcp_pcb *, const void *, u16_t, u8_t);
err_t           __wrap_tcp_write(struct tcp_pcb *, const void *, u16_t, u8_t);
err_t           __wrap_tcp_write(struct tcp_pcb *pcb, const void *data, u16_t length, u8_t flags)
{
    // Hold the refusal through smaller attempts until the fixture frees capacity.
    ++tcp_write_calls;
    if (tcp_write_fail_from != 0 && tcp_write_calls >= tcp_write_fail_from)
        return ERR_MEM;
    return __real_tcp_write(pcb, data, length, flags);
}

// Advance to the exact deadline without first dispatching the timer sweep.
static uint64_t    write_clock_ms;
unsigned long long __real_getHRTimeUs(void);
unsigned long long __wrap_getHRTimeUs(void);
unsigned long long __wrap_getHRTimeUs(void)
{
    return write_clock_ms ? write_clock_ms * 1000U : __real_getHRTimeUs();
}

line_task_submit_result_e __real_lineScheduleTask(line_t *line, LineTaskFnNoBuf task, tunnel_t *t,
                                                  LineTaskCancelFn cancel);

typedef struct write_peer_s
{
    uint32_t received;
    bool     finished;
    bool     expect_reset;
    unsigned resets;
} write_peer_t;

static void startLimitedStack(void)
{
    const ww_lwip_capacity_config_t limits = {.memory_budget = WW_LWIP_DEFAULT_MEMORY_BUDGET,
                                              .tcp_flows     = 32,
                                              .udp_flows     = 32,
                                              .tcp_listeners = 8,
                                              .tcp_segments  = 8,
                                              .rx_wrappers   = 256};
    wwLwipCapacityConfigure(&limits);
    wwLwipEngineSharedInit();
}

static uint8_t sendByte(uint32_t offset)
{
    return (uint8_t) ((offset * 19U) ^ (offset >> 8U));
}

static err_t recordWrite(struct netif *netif, struct pbuf *p, const ip4_addr_t *dest)
{
    discard       dest;
    write_peer_t *peer = netif->state;
    uint8_t       bytes[1500];
    twfRequire(p->tot_len >= 40 && p->tot_len <= sizeof(bytes) &&
                   pbuf_copy_partial(p, bytes, p->tot_len, 0) == p->tot_len,
               "invalid TCP output");
    if (bytes[33] & TCP_RST)
    {
        ++peer->resets;
        twfRequire(peer->finished || peer->expect_reset, "bridge reset before the drain finished");
        return ERR_OK;
    }
    const unsigned header = 20 + 4 * (bytes[32] >> 4);
    twfRequire(header >= 40 && header <= p->tot_len && ! peer->finished && GET_BE32(bytes + 24) == peer->received,
               "TCP output skipped or duplicated bytes");
    twfRequire(p->tot_len - header <= kWriteTotal - peer->received, "TCP wrote beyond the submitted bytes");
    for (unsigned i = header; i < p->tot_len; ++i)
    {
        twfRequire(bytes[i] == sendByte(peer->received), "TCP write changed a payload byte");
        ++peer->received;
    }
    if (bytes[33] & TCP_FIN)
    {
        twfRequireEqualU32(peer->received, kWriteTotal, "FIN overtook queued TCP payload");
        peer->finished = true;
    }
    return ERR_OK;
}

static err_t initWriteNetif(struct netif *netif)
{
    netif->mtu    = 1500;
    netif->output = recordWrite;
    return ERR_OK;
}

static void attachWritePeer(write_peer_t *peer, struct netif *netif, struct tcp_pcb *pcb)
{
    ip4_addr_t local, mask, gateway;
    IP4_ADDR(&local, 192, 0, 2, 1);
    IP4_ADDR(&mask, 255, 255, 255, 0);
    ip4_addr_set_zero(&gateway);
    twfRequire(netif_add(netif, &local, &mask, &gateway, peer, initWriteNetif, ip_input) != NULL,
               "write fixture netif allocation failed");
    netif_set_up(netif);
    netif_set_link_up(netif);
    twfRequire(tcp_bind_netif_checked(pcb, netif) == ERR_OK, "write fixture netif binding failed");
    IP_ADDR4(&pcb->local_ip, 192, 0, 2, 1);
    IP_ADDR4(&pcb->remote_ip, 192, 0, 2, 2);
    pcb->local_port  = 8000;
    pcb->remote_port = 40000;
    pcb->state       = ESTABLISHED;
    pcb->mss         = TCP_MSS;
    pcb->snd_wnd_max = pcb->snd_wnd = pcb->cwnd = UINT16_MAX;
    tcp_nagle_disable(pcb);
    TCP_REG_ACTIVE(pcb);
}

enum
{
    kWriteAckSize = 40
};

static void makeWriteAck(uint8_t packet[kWriteAckSize], uint32_t sequence, uint32_t ack, uint16_t window, bool fin)
{
    memoryZero(packet, kWriteAckSize);
    packet[0] = 0x45;
    PUT_BE16(packet + 2, kWriteAckSize);
    packet[8]  = 64;
    packet[9]  = IP_PROTO_TCP;
    packet[12] = packet[16] = 192;
    packet[14] = packet[18] = 2;
    packet[15]              = 2;
    packet[19]              = 1;
    PUT_BE16(packet + 20, 40000);
    PUT_BE16(packet + 22, 8000);
    PUT_BE32(packet + 24, sequence);
    PUT_BE32(packet + 28, ack);
    packet[32] = 0x50;
    packet[33] = TCP_ACK | (fin ? TCP_FIN : 0);
    PUT_BE16(packet + 34, window);
    twfRequire(calcFullPacketChecksum(packet, kWriteAckSize), "ACK checksum construction failed");
}

static void acknowledgeWrite(write_peer_t *peer, struct netif *netif)
{
    uint8_t packet[kWriteAckSize];
    makeWriteAck(packet, 0, peer->received + (unsigned) peer->finished, UINT16_MAX, false);
    struct pbuf *input = pbuf_alloc(PBUF_RAW, sizeof(packet), PBUF_POOL);
    twfRequire(input != NULL && pbuf_take(input, packet, sizeof(packet)) == ERR_OK, "ACK storage failed");
    twfRequire(wwLwipEngineInput(wwLwipEngineCurrent(), input, netif) == ERR_OK, "ACK input failed");
}

static unsigned write_cleanups;
static void     checkStoppedWrite(tunnel_t *bridge, line_t *line, uint32_t acknowledged);
static void     runSegmentedWrite(bridge_close_mode_t mode, bridge_ack_time_t timing);

/* Model two admitted TCP callbacks while the reverse writer also owes
 * work. The first handoff may cross a hold. The second must wait in the
 * bridge until it can precede FIN on the application side. */
static void stageReadBeforeFin(tunnel_t *bridge, tunnel_t *application, line_t *line, bool upstream,
                               LineTaskFnWithBuf deliver)
{
    tunnelHoldPressure(application, line, upstream);
    lineRef(line);
    for (unsigned i = 0; i < 2; ++i)
    {
        sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
        sbufSetLength(buf, 1);
        *sbufGetMutablePtr(buf) = (uint8_t) i;
        runBridgeDelivery(bridge, line, deliver, buf);
    }
    lineUnref(line);
    twfRequire(tunnelRetryPending(bridge, line, upstream), "bridge lost its receive retry before peer FIN");
}

static void openWritePeerMessages(void)
{
    // The rejection cases wrap submissions. This path drives the real
    // owner queue through the worker's ACK, poll and final receive tasks.
    worker_t      *worker   = getCurrentWorker();
    master_pool_t *messages = masterpoolCreateWithCapacity(16);
    workerMessagesInstallMasterPoolCallbacks(messages);
    GSTATE.masterpool_messages = messages;
    mutexInit(&worker->control_mutex);
    workerMessagesInit(worker);
    twfRequire(workerMessagesOpenAdmission(worker), "could not open the bridge owner queue");
}

static void closeWritePeerMessages(void)
{
    worker_t      *worker   = getCurrentWorker();
    master_pool_t *messages = GSTATE.masterpool_messages;
    workerMessagesCloseAdmission(worker);
    workerMessagesCleanupPending(worker);
    workerMessagesDestroy(worker);
    mutexDestroy(&worker->control_mutex);
    GSTATE.masterpool_messages = NULL;
    masterpoolMakeEmpty(messages);
    masterpoolDestroy(messages);
}

static void runWriteCases(bridge_close_mode_t mode)
{
    openWritePeerMessages();
    const uint32_t previous_timeout = GSTATE.line_close_timeout_ms;
    write_clock_ms                  = __real_getHRTimeUs() / 1000U + 1;
    GSTATE.line_close_timeout_ms    = 80;
    if (mode == kApplicationFinish || mode == kPeerFin || mode == kPeerFinWithTail)
    {
        // Reuse this worker, packet line and engine for a healthy connection after both failures.
        const bool app = mode == kApplicationFinish;
        twfSetCase(app ? "ACK at application Finish deadline" : "ACK at peer FIN deadline");
        runSegmentedWrite(mode, kAckAtDeadline);
        twfSetCase(app ? "ACK after application Finish and Abort" : "ACK after peer FIN and Abort");
        runSegmentedWrite(mode, kAckAfterAbort);
        twfSetCase(app ? "ACK before application Finish deadline" : "ACK before peer FIN deadline");
    }
    runSegmentedWrite(mode, kAckBeforeDeadline);

    closeWritePeerMessages();
    write_clock_ms               = 0;
    GSTATE.line_close_timeout_ms = previous_timeout;
}

/* Exercise the same ACK and FIN sequence on the owning and borrowing
 * bridges. The real owner loop runs each write retry and posted FIN. */
static void drainSegmentedWrites(bridge_close_mode_t mode, bridge_ack_time_t timing, write_peer_t *peer,
                                 struct netif *netif, struct tcp_pcb *pcb, ww_lwip_engine_t *engine, line_t *line,
                                 tunnel_t *bridge, tunnel_t *application, bool upstream)
{
    write_cleanups = 0;
    ww_lwip_engine_t *previous;
    wloop_t          *loop = getCurrentWorkerLoop();
    lineRef(line);
    twfRequire(tunnelInputHeld(bridge, line, upstream) && lineQueuedPayloadCount(line, upstream) == 2 &&
                   lineQueuedCost(line, upstream).bytes == 2 * kWriteSize &&
                   tunnelInputBytes(bridge, line, upstream) == kWriteSize - peer->received &&
                   lineInputCost(line, upstream).bytes == kWriteTotal - peer->received,
               "the bridge took the entire WW backlog under TCP pressure");

    const bool incoming = mode == kApplicationFinish;
    const bool stopped  = timing != kAckBeforeDeadline;
    peer->expect_reset  = stopped || mode == kResetAfterFin || mode == kFullDrainInventory;
    if (incoming)
        tunnelCloseFrom(application, line);
    else
    {
        twfRequire(wwLwipEngineEnter(engine, &previous), "could not enter FIN callback engine");
        pcb->state = CLOSE_WAIT;
        twfRequire(pcb->recv(pcb->callback_arg, pcb, NULL, ERR_OK) == ERR_OK, "peer FIN rejected");
        wwLwipEngineLeave(engine, previous);
        discard wloopProcessEvents(loop, 0);
    }
    twfRequire(lineIsAlive(line) && lineHasCloseDeadline(line) && tunnelInputHeld(bridge, line, upstream) &&
                   lineQueuedPayloadCount(line, upstream) == 2 && ! peer->finished,
               "Finish released the PCB ahead of accepted writes");
    const uint64_t deadline = twfCloseDeadlineMS(line);
    twfRequire(deadline == write_clock_ms + GSTATE.line_close_timeout_ms, "unexpected TCP close deadline");
    if (mode == kPeerFinWithTail)
    {
        twfRequire(tunnelRetryPending(bridge, line, ! upstream) && tunnelConsumerPaused(bridge, line, ! upstream),
                   "FIN bypassed an unfinished receive");
        if (! stopped)
        {
            ++write_clock_ms;
            tunnelReleaseInput(application, line, ! upstream);
            twfRequire(twfCloseDeadlineMS(line) == deadline && ! tunnelRetryPending(bridge, line, ! upstream) &&
                           tunnelInputHeld(bridge, line, upstream),
                       "receiver release extended the deadline or unblocked the opposite writer");
        }
    }
    if (stopped)
    {
        const uint32_t before = peer->received;
        const unsigned calls  = tcp_write_calls;
        // Keep cleanup behind the ACK, including when Abort has already disarmed the deadline.
        wloopEnterOperation();
        if (timing == kAckAfterAbort)
            tunnelFailLine(bridge, line);
        else
            write_clock_ms = deadline;
        twfRequire(line->aborting == (timing == kAckAfterAbort) && ! write_cleanups,
                   "the connection stopped before the test ACK");
        twfRequire(wwLwipEngineEnter(engine, &previous), "could not enter late ACK engine");
        acknowledgeWrite(peer, netif);
        twfRequireEqualU32(tcp_write_calls - calls, 0, "a late ACK triggered a fresh tcp_write");
        twfRequire(peer->received == before && line->aborting && ! write_cleanups,
                   "the late ACK sent bytes or missed the abort boundary");
        checkStoppedWrite(bridge, line, before);
        wwLwipEngineLeave(engine, previous);
        wloopLeaveOperation(loop);
        twfRequire(! lineIsAlive(line) && peer->resets == 1 && peer->received == before && tcp_write_calls == calls,
                   "late ACK left the TCP connection running or wrote during cleanup");
    }
    else if (mode == kResetAfterFin)
    {
        twfRequire(wwLwipEngineEnter(engine, &previous), "could not enter reset engine");
        tcp_abort(pcb);
        wwLwipEngineLeave(engine, previous);
        discard wloopProcessEvents(loop, 0);
    }
    else
        write_clock_ms = deadline - 1;

    bool reblocked = false, transferred = false;
    for (unsigned i = 0; i < 32 && ! peer->finished && ! peer->resets; ++i)
    {
        const uint32_t before = peer->received;
        const unsigned calls  = tcp_write_calls;
        twfRequire(wwLwipEngineEnter(engine, &previous), "could not enter ACK engine");
        acknowledgeWrite(peer, netif);
        wwLwipEngineLeave(engine, previous);
        if (i == 0)
            twfRequire(tcp_write_calls == calls && peer->received == before,
                       "an attached ACK borrowed WW input inside the stack");
        for (unsigned j = 0; j < 3; ++j)
            discard wloopProcessEvents(loop, 0);
        if (i == 0)
            twfRequire(tcp_write_calls > calls && peer->received >= kWriteSize,
                       "the first ACK failed to wake the protected writer before expiry");
        twfRequire(peer->received > before || peer->finished || peer->resets, "ACK failed to wake the replay");
        if (lineIsAlive(line))
        {
            twfRequire(deadline == twfCloseDeadlineMS(line), "ACK extended the closing deadline");
            if (lineQueuedPayloadCount(line, upstream) == 1)
            {
                twfRequire(tunnelInputHeld(bridge, line, upstream) && peer->received > kWriteSize &&
                               peer->received < 2 * kWriteSize,
                           "second packet lost pressure or order");
                reblocked = true;
            }
        }
        else if (! peer->resets && peer->received < kWriteTotal)
            transferred = true;
    }
    twfRequire(! lineIsAlive(line) && ! lineHasCloseDeadline(line) && ! lineQueuedPayloadCount(line, upstream),
               "pressure retained a closed bridge or its WW backlog");
    twfRequire(! peer->expect_reset ? reblocked && transferred && peer->finished && peer->received == kWriteTotal
                                    : ! peer->finished && peer->resets == 1 && peer->received < kWriteTotal,
               "TCP failed to preserve the pressure boundary, final handoff or terminal result");
    if (peer->finished && ! incoming)
    {
        twfRequire(wwLwipEngineEnter(engine, &previous), "could not acknowledge the final FIN");
        acknowledgeWrite(peer, netif);
        wwLwipEngineLeave(engine, previous);
    }
    twfRequire(write_cleanups == 1, "bridge cleanup did not run exactly once");
    line_t *packet = tunnelchainGetWorkerPacketLine(tunnelGetChain(bridge), lineGetWID(line));
    twfRequirePacketHold(packet);
    twfRequire(lineCanStartWork(packet, bridge), "normal close disabled the bridge on its packet line");
    twfReleaseObservedLine(line);
}
