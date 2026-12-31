#pragma once

/* These cases use the paired fixture's real engines and only advance its
 * monotonic clock explicitly, so protocol traffic cannot hide deadline resets. */
static void extraDiscardQueuedWire(void)
{
    for (size_t i = 0; i < active->count_packets; ++i)
        bufferpoolReuseBuffer(getCurrentWorkerBufferPool(), active->queue[i].buffer);
    active->count_packets = 0;
}

static const uint8_t *extraKcpBody(sbuf_t *packet, size_t *size)
{
    kcp_wire_t wire;
    if (! kcpWireDecode(sbufGetRawPtr(packet), sbufGetLength(packet), &wire))
        return NULL;
    if (wire.kind == kKcpWirePacket)
    {
        *size = wire.body_len;
        return wire.body;
    }
    if (wire.kind == kKcpWireFec && wire.body_len >= 8 && wire.body[4] == 0xf1 && wire.body[5] == 0)
    {
        *size = wire.body_len - 8;
        return wire.body + 8;
    }
    return NULL;
}

static sbuf_t *extraFindRecord(endpoint_t *ep, unsigned direction, uint8_t command, int flag)
{
    for (size_t i = 0; i < active->count_packets; ++i)
    {
        packet_t *packet = &active->queue[i];
        if (packet->endpoint != ep || packet->direction != direction)
            continue;
        size_t         size = 0;
        const uint8_t *body = extraKcpBody(packet->buffer, &size);
        for (size_t at = 0; body != NULL && at + 24 <= size;)
        {
            const uint32_t length = le32(body + at + 20);
            if (length > size - at - 24)
                break;
            if (body[at + 4] == command && (flag < 0 || (length == 1 && body[at + 24] == (uint8_t) flag)))
                return copyPacket(packet->buffer);
            at += 24U + length;
        }
    }
    return NULL;
}

static void casePendingChallengeBound(void)
{
    testCaseSet("pending challenge has one identity and a fixed original expiry");
    fixture_t fixture;
    setup(&fixture, false, 1000, 1000, 1500);
    endpoint_t *anchor = openApp();
    established(anchor); /* Keep the borrowed carrier alive after pending expiry. */
    fixture.drop_kind      = kKcpConfirm;
    fixture.drop_direction = 0;
    fixture.drop_remaining = 100;
    endpoint_t    *first   = openApp();
    const uint64_t origin  = clock_us / 1000;
    flushWire(); /* HELLO publishes the pending challenge. */
    flushWire(); /* CHALLENGE reaches the client; its CONFIRM is deliberately lost. */
    require(! kcpNonceIsZero(kcpSessionServerNonce(first->client_session)) && first->service == NULL,
            "pending fixture did not stop between CHALLENGE and confirmation");
    const kcp_settings_t settings = *kcpSessionSettings(first->client_session);
    uint8_t              first_server[kKcpNonceSize];
    memcpy(first_server, kcpSessionServerNonce(first->client_session), sizeof(first_server));
    uint8_t zero[kKcpNonceSize] = {0};
    sbuf_t *hello               = kcpControlCreate(
        getCurrentWorkerBufferPool(), kKcpHello, kcpSessionClientNonce(first->client_session), zero, &settings);
    sbuf_t *old_confirm = kcpControlCreate(getCurrentWorkerBufferPool(),
                                           kKcpConfirm,
                                           kcpSessionClientNonce(first->client_session),
                                           first_server,
                                           &settings);
    require(hello && old_confirm, "pending control fixture geometry failed");
    endpoint_t *other = openApp();
    flushWire();
    require(other->service == NULL && kcpNonceIsZero(kcpSessionServerNonce(other->client_session)),
            "a different HELLO replaced the unexpired pending challenge");
    clock_us = (origin + 1900) * 1000;
    wloopUpdateTime(getWorkerLoop(0));
    deliver((packet_t) {copyPacket(hello), first, 0});
    flushWire();
    require(! memcmp(first_server, kcpSessionServerNonce(first->client_session), kKcpNonceSize) &&
                fixture.service_inits == 1,
            "repeated HELLO changed the pending identity or initialized a service");
    /* At equality, the old CONFIRM must already be invalid even if the repeating
     * timer has not run. The retry above must not move the original expiry. */
    clock_us = (origin + 2000) * 1000;
    wloopUpdateTime(getWorkerLoop(0));
    deliver((packet_t) {copyPacket(old_confirm), first, 0});
    require(fixture.service_inits == 1 && first->service == NULL && lineIsAlive(anchor->service),
            "a retry extended pending expiry or expired confirmation initialized service");
    deliver((packet_t) {copyPacket(hello), first, 0});
    require(fixture.count_packets > 0, "pending expiry did not permit a fresh challenge");
    bool fresh_challenge = false;
    for (size_t i = 0; i < fixture.count_packets; ++i)
    {
        kcp_wire_t wire;
        packet_t  *packet = &fixture.queue[i];
        if (packet->direction == 1 && packet->endpoint == first &&
            kcpWireDecode(sbufGetRawPtr(packet->buffer), sbufGetLength(packet->buffer), &wire) &&
            wire.kind == kKcpChallenge && memcmp(wire.server_nonce, first_server, kKcpNonceSize) != 0)
            fresh_challenge = true;
    }
    require(fresh_challenge, "post-expiry HELLO reused the retired challenge nonce");
    deliver((packet_t) {copyPacket(old_confirm), first, 0});
    require(fixture.service_inits == 1 && first->service == NULL, "old CONFIRM answered a newly issued challenge");
    bufferpoolReuseBuffer(getCurrentWorkerBufferPool(), hello);
    bufferpoolReuseBuffer(getCurrentWorkerBufferPool(), old_confirm);
    teardown();
}

static void caseTrafficCannotExtendDeadline(bool fec)
{
    testCaseSet("ACK progress, ping, duplicate control and unrelated sessions cannot extend close");
    fixture_t fixture;
    setup(&fixture, fec, 800, 800, 1500);
    endpoint_t *ep = openApp();
    established(ep);
    sendBytes(ep, 0, 70001);
    closeApp(ep);
    const uint64_t deadline = kcpSessionSendDeadline(ep->client_session);
    clock_us += 10000;
    wloopUpdateTime(getWorkerLoop(0));
    kcpSessionTick(ep->client_session, clock_us / 1000);
    flushDirection(0); /* Receiver accepts data; its ACKs remain captured. */
    sbuf_t *ack = extraFindRecord(ep, 1, 82, -1);
    require(ack != NULL, "deadline fixture did not capture real KCP ACK progress");
    int before = ikcp_waitsnd(kcpSessionControlBlock(ep->client_session));
    deliver((packet_t) {copyPacket(ack), ep, 1});
    int after = ikcp_waitsnd(kcpSessionControlBlock(ep->client_session));
    require(after > 0 && after < before, "selected ACK did not make partial send progress");
    require(kcpSessionSendDeadline(ep->client_session) == deadline, "ACK progress extended the send deadline");
    extraDiscardQueuedWire();

    clock_us += 150000;
    wloopUpdateTime(getWorkerLoop(0));
    kcpSessionTick(ep->server_session, clock_us / 1000);
    sbuf_t *ping = extraFindRecord(ep, 1, 81, kKcpFramePing);
    require(ping != NULL, "deadline fixture did not emit a real ping");
    deliver((packet_t) {copyPacket(ping), ep, 1});
    require(kcpSessionSendDeadline(ep->client_session) == deadline, "ping traffic extended the send deadline");
    extraDiscardQueuedWire();

    sbuf_t *ready = kcpControlCreate(getCurrentWorkerBufferPool(),
                                     kKcpReady,
                                     kcpSessionClientNonce(ep->client_session),
                                     kcpSessionServerNonce(ep->client_session),
                                     kcpSessionSettings(ep->client_session));
    require(ready != NULL, "duplicate READY fixture geometry failed");
    clock_us += 100000;
    wloopUpdateTime(getWorkerLoop(0));
    deliver((packet_t) {copyPacket(ready), ep, 1});
    deliver((packet_t) {copyPacket(ack), ep, 1});
    require(kcpSessionSendDeadline(ep->client_session) == deadline,
            "duplicate control or ACK changed the original send deadline");
    extraDiscardQueuedWire();

    fixture.direct    = true;
    endpoint_t *fresh = openApp();
    require(fresh->service != NULL && kcpSessionIsReady(fresh->client_session),
            "unrelated session could not establish on the retained carrier");
    sendBytes(fresh, 0, 4097);
    clock_us += 100000;
    wloopUpdateTime(getWorkerLoop(0));
    kcpSessionTick(fresh->client_session, clock_us / 1000);
    require(fresh->received[0] == 4097 && kcpSessionSendDeadline(ep->client_session) == deadline,
            "unrelated session traffic changed another session's close budget");
    fixture.direct = false;
    require(ikcp_waitsnd(kcpSessionControlBlock(ep->client_session)) > 0,
            "deadline fixture lost its outstanding obligation");

    clock_us = (deadline - 1) * 1000;
    wloopUpdateTime(getWorkerLoop(0));
    deliver((packet_t) {copyPacket(ack), ep, 1});
    deliver((packet_t) {copyPacket(ping), ep, 1});
    deliver((packet_t) {copyPacket(ready), ep, 1});
    require(kcpSessionIsAlive(ep->client_session) && kcpSessionSendDeadline(ep->client_session) == deadline,
            "valid traffic before expiry moved the original deadline");
    clock_us = deadline * 1000;
    wloopUpdateTime(getWorkerLoop(0));
    kcpSessionTick(ep->client_session, deadline);
    require(! kcpSessionIsAlive(ep->client_session) && ! kcpSessionCloseConfirmed(ep->client_session),
            "traffic extended a fixed unconfirmed send budget past equality");
    deliver((packet_t) {copyPacket(ack), ep, 1});
    require(! kcpSessionCloseConfirmed(ep->client_session), "late duplicate ACK rewrote an expired outcome");
    bufferpoolReuseBuffer(getCurrentWorkerBufferPool(), ack);
    bufferpoolReuseBuffer(getCurrentWorkerBufferPool(), ping);
    bufferpoolReuseBuffer(getCurrentWorkerBufferPool(), ready);
    teardown();
}

typedef struct ack_batch_counts_s
{
    unsigned sender, receiver, dropped;
} ack_batch_counts_t;

/* Moves 512 KiB in one direction with both nodes at one kcp-ack-batch, after dropping the first
 * `drops` data datagrams, and counts the datagrams each side emits until the sender holds no
 * unacknowledged segment. */
static ack_batch_counts_t extraAckBatchTransfer(bool fec, unsigned direction, unsigned ack_batch, unsigned drops)
{
    enum
    {
        kTransferBytes = 512U * 1024
    };
    char extra[40];
    snprintf(extra, sizeof(extra), ",\"kcp-ack-batch\":%u", ack_batch);
    fixture_t fixture;
    setupWithSettings(&fixture, fec, 3000, 3000, 1500, 1500, extra);
    endpoint_t *ep = openApp();
    established(ep);
    fixture.drop_kind             = fec ? kKcpWireFec : kKcpWirePacket;
    fixture.drop_direction        = direction;
    fixture.drop_remaining        = drops;
    const unsigned sender_start   = fixture.emitted[direction];
    const unsigned receiver_start = fixture.emitted[1 - direction];
    sendBytes(ep, direction, kTransferBytes);
    kcp_session_t *sender = direction ? ep->server_session : ep->client_session;
    for (unsigned time = 0;
         time < 2000 && (ep->received[direction] < kTransferBytes || kcpSessionControlBlock(sender)->nsnd_buf != 0);
         time += 10)
        advance(10);
    require(ep->received[direction] == kTransferBytes, "batched ACKs stalled the transfer");
    require(kcpSessionControlBlock(sender)->nsnd_buf == 0, "batched ACKs left sent segments unacknowledged");
    const ack_batch_counts_t counts = {
        fixture.emitted[direction] - sender_start, fixture.emitted[1 - direction] - receiver_start, fixture.dropped};
    teardown();
    return counts;
}

static void caseAckBatch(bool fec, unsigned direction)
{
    testCaseSet(direction ? "kcp-ack-batch groups download ACKs" : "kcp-ack-batch groups upload ACKs");
    const ack_batch_counts_t every    = extraAckBatchTransfer(fec, direction, 1, 0);
    const ack_batch_counts_t batched  = extraAckBatchTransfer(fec, direction, 32, 0);
    const ack_batch_counts_t interval = extraAckBatchTransfer(fec, direction, 0, 0);
    require(every.receiver * 10 >= every.sender * 9, "kcp-ack-batch 1 no longer acknowledges each input datagram");
    require(batched.receiver * 16 <= every.receiver, "kcp-ack-batch 32 did not group ACKs into fewer datagrams");
    require(interval.receiver <= batched.receiver, "kcp-ack-batch 0 flushed ACKs before the interval update");
    require(batched.sender == every.sender && interval.sender == every.sender,
            "batched ACKs caused retransmissions on a lossless path");
    const ack_batch_counts_t lossy = extraAckBatchTransfer(fec, direction, 32, 8);
    require(lossy.dropped == 8 && lossy.sender > batched.sender,
            "kcp-ack-batch 32 did not retransmit the dropped data datagrams");
}

/* Keep both first KCP updates on the same tick. The server would otherwise
 * have one idle interval between CONFIRM and the client receiving READY. */
static endpoint_t *establishOnSameTick(void)
{
    endpoint_t *ep = openApp();
    for (unsigned i = 0; i < 4; ++i)
        flushWire();
    require(ep->service && ep->client_session && ep->server_session && kcpSessionIsReady(ep->client_session),
            "synchronous handshake did not finish in four handoffs");
    return ep;
}

static void caseCloseBehindHeldData(bool server)
{
    testCaseSet("KCP withholds explicit and cumulative CLOSE acknowledgments behind a paused DATA record");
    fixture_t fixture;
    setupWithSettings(&fixture, false, 1000, 1000, 1500, 1500, ",\"kcp-ack-batch\":1");
    endpoint_t    *ep       = establishOnSameTick();
    kcp_session_t *sender   = server ? ep->client_session : ep->server_session;
    kcp_session_t *receiver = server ? ep->server_session : ep->client_session;
    const ikcpcb  *remote   = kcpSessionControlBlock(sender);

    sendBytes(ep, ! server, 1);
    pump(30);
    require(fixture.saved_ack && fixture.saved_ack_direction == server && ep->received[! server] == 1,
            "expected an ACK advertising the original open window");
    applicationReadPressure(ep, server, true);
    sendBytes(ep, ! server, 47);
    pump(30);
    require(ep->received[! server] == 1 && ! remote->rmt_wnd && ! ikcp_waitsnd(remote),
            "expected a retained, acknowledged DATA record and a closed receive window");

    // A delayed duplicate ACK can reopen the sender's view of the window.
    // This lets the real peer send CLOSE while the reader is still blocked.
    deliver((packet_t) {copyPacket(fixture.saved_ack), ep, server});
    require(remote->rmt_wnd, "duplicate ACK did not reopen the remote window");
    (server ? closeApp : closeService)(ep);
    dispatchTurns();
    require(fixture.saved_close && ! kcpSessionCloseConfirmed(sender), "expected CLOSE on the wire");
    flushDirection(! server);
    deliver((packet_t) {copyPacket(fixture.saved_close), ep, ! server});
    const ikcpcb  *reverse = kcpSessionControlBlock(receiver);
    const uint32_t before  = reverse->snd_nxt;
    sendBytes(ep, server, 3);
    pump(30);
    require(reverse->snd_una == before + 1U && ! kcpSessionSendDeadline(receiver) &&
                ! kcpSessionCloseConfirmed(sender) && ep->received[! server] == 1 &&
                ! (server ? ep->service_finishes : ep->app_finishes),
            "reverse output acknowledged CLOSE or passed the blocked record");

    applicationReadPressure(ep, server, false);
    pump(300);
    require(kcpSessionCloseConfirmed(sender) && ep->received_at_finish[! server] == 48 &&
                (server ? ep->service_finishes : ep->app_finishes) == 1,
            "resuming the reader lost the final record or failed to acknowledge CLOSE");
    teardown();
}

typedef enum
{
    kReaderOpen,
    kReaderEOF,
    kPendingPing,
    kMissingPeerClose,
    kForcedCarrierAbort,
    kPendingSend,
    kGatedSend
} carrier_end_t;

static void caseParkedReaderEOF(bool server, bool resume)
{
    testCaseSet("KCP read EOF preserves an earlier adapter write and releases a private reply");
    fixture_t fixture;
    setup(&fixture, false, 3000, 3000, 1500);
    endpoint_t *ep = openApp();
    established(ep);
    tunnel_t      *reader      = server ? fixture.service : fixture.source;
    line_t        *line        = server ? ep->service : ep->app;
    tunnel_drain_t write       = {0};
    fixture.park_next_write    = line;
    require(tunnelRetainDrain(reader, line, &write), "could not retain adapter write");
    // Both records are already in flight. The adapter holds the first write.
    // KCP must retain the second until reader departure or release.
    sendBytes(ep, ! server, 47);
    sendBytes(ep, ! server, 23);
    pump(50);
    require(! fixture.park_next_write && lineQueuedCost(line, server).bytes == 47,
            "expected one admitted reply at the closed adapter gate");
    parkLastWrite(ep, server);
    pump(10);
    kcp_session_t *sender = server ? ep->server_session : ep->client_session;
    require(ikcp_peeksize(kcpSessionControlBlock(sender)) == 24, "expected a private KCP reply");
    if (resume)
        twfReholdBeforeReplay(&fixture.write_gate);
    require(! fixture.wire_pauses[server] && ! ep->received[! server],
            "a live blocked adapter received DATA or suppressed UDP ingress");
    tunnelCloseAfterInput(reader, line, server);
    pump(500);
    require(ep->received[server] == ep->sent[server] && lineQueuedCost(line, server).bytes == 47 &&
                ! ep->received[! server] && ikcp_peeksize(kcpSessionControlBlock(sender)) < 0,
            "read EOF lost the admitted reply, kept a private reply or blocked the final upload");
    require(tunnelRunDrain(&write, twfReleaseSessionWrite, &fixture.write_gate), "lost adapter write");
    pump(500);
    require(ep->received_at_finish[! server] == 47 && ep->received_at_finish[server] == ep->sent[server] &&
                ! fixture.wire_pauses[server] && kcpSessionCloseConfirmed(sender),
            "KCP lost an accepted write, skipped Finish or paused UDP ingress");
    teardown();
}

static void caseCarrierEndWithParkedReply(bool fec, unsigned direction, carrier_end_t ending)
{
    testCaseSet("carrier loss while the adapter still owes an acknowledged KCP reply");
    fixture_t fixture;
    setupWithSettings(&fixture, fec, 1000, 1000, 1500, 1500, ",\"kcp-ack-batch\":1");
    endpoint_t    *ep       = establishOnSameTick();
    endpoint_t    *sibling  = ! direction && ending == kReaderEOF ? establishOnSameTick() : NULL;
    line_t        *app      = direction ? ep->app : ep->service;
    line_t        *carrier  = direction ? ep->transport : fixture.carrier;
    tunnel_t      *reader   = direction ? fixture.source : fixture.service;
    kcp_session_t *receiver = direction ? ep->client_session : ep->server_session;
    tunnel_drain_t write    = {0};
    fixture.park_next_write = app;
    require(tunnelRetainDrain(reader, app, &write), "could not retain adapter write");

    sendBytes(ep, direction, 47);
    (direction ? closeService : closeApp)(ep);
    flushDirection(direction);
    flushDirection(! direction);
    require(! fixture.park_next_write && fixture.close_transmissions == 1 &&
                lineQueuedCost(app, ! direction).bytes == 47,
            "expected DATA parked in WW and its sender's CLOSE on the wire");
    if (ending == kPendingPing)
    {
        // Keep CLOSE in the network while the receiver's idle timer fires.
        clock_us += 100000;
        wloopUpdateTime(getWorkerLoop(0));
        wloopInvokeNormalCallback(getWorkerLoop(0), tickSender, receiver);
        sbuf_t *ping = extraFindRecord(ep, ! direction, 81, kKcpFramePing);
        require(ping && ikcp_waitsnd(kcpSessionControlBlock(receiver)) == 1, "expected one outstanding PING");
        lineReuseBuffer(carrier, ping);
    }
    if (ending == kPendingSend)
        sendBytes(ep, ! direction, 44); // The last application byte happens to equal the PING flag.
    if (ending == kGatedSend)
        parkLastWrite(ep, ! direction);
    if (ending != kReaderOpen)
        tunnelCloseAfterInput(reader, app, ! direction);

    // Let the CLOSE ACK reach the sender in a separate turn. The return
    // ACK for our PING stays in the network until the carrier disappears.
    if (ending == kPendingPing)
    {
        flushDirection(direction);
        flushDirection(! direction);
        require(kcpSessionCloseConfirmed(direction ? ep->server_session : ep->client_session) &&
                    ikcp_waitsnd(kcpSessionControlBlock(receiver)) == 1 && ! ep->received[direction],
                "expected an acknowledged CLOSE, pending PING and blocked adapter");
    }

    // Otherwise the carrier ends in the same turn as the incoming CLOSE.
    wloopEnterOperation();
    if (ending != kMissingPeerClose && ending != kPendingPing)
    {
        flushDirection(direction);
        require(kcpSessionSendDeadline(receiver) != 0, "peer CLOSE did not reach the parked writer");
    }
    if (ending == kForcedCarrierAbort)
        tunnelFailLine(fixture.wire, carrier);
    else
        tunnelCloseFrom(fixture.wire, carrier);
    wloopLeaveOperation(getWorkerLoop(0));
    require(! lineIsAlive(carrier) && ! kcpSessionIsAlive(receiver) &&
                ! (direction ? ep->transport_finishes : fixture.carrier_finishes),
            "carrier loss left a driver alive or reflected Finish");
    if (sibling)
        require(sibling->service_aborts == 1 && ! lineIsAlive(sibling->service),
                "one session's CLOSE preserved an unrelated service");
    const bool released = tunnelRunDrain(&write, twfReleaseSessionWrite, &fixture.write_gate);
    dispatchTurns();
    const unsigned finishes = direction ? ep->app_finishes : ep->service_finishes;
    const unsigned aborts   = direction ? ep->app_aborts : ep->service_aborts;
    if (ending == kReaderOpen || ending == kReaderEOF || ending == kPendingPing)
        require(released && ! aborts && finishes == 1 && ep->received_at_finish[direction] == 47 &&
                    ep->received[direction] == 47,
                "carrier Finish canceled an ordered peer reply or overtook it");
    else
        require(! released && aborts == 1 && ! finishes && ! ep->received[direction],
                "carrier loss disguised an incomplete stream or permitted a late write");
    teardown();
}

static void caseAckBatchFirstClose(bool fec, unsigned ack_batch, bool draining)
{
    testCaseSet(draining ? "kcp-ack-batch acknowledges first CLOSE while sending data drains"
                         : "kcp-ack-batch acknowledges first CLOSE before entering retention");
    const unsigned close_ms = 5;
    char           extra[40];
    snprintf(extra, sizeof(extra), ",\"kcp-ack-batch\":%u", ack_batch);
    fixture_t fixture;
    setupWithSettings(&fixture, fec, close_ms, close_ms, 1500, 1500, extra);
    endpoint_t *ep = establishOnSameTick();

    advance(1);
    if (draining)
        sendBytes(ep, 1, 1);
    const ikcpcb *receiver = kcpSessionControlBlock(ep->server_session);
    const ikcpcb *sender   = kcpSessionControlBlock(ep->client_session);
    const IUINT32 now      = (IUINT32) (clock_us / 1000);
    require(ikcp_waitsnd(receiver) == (draining ? 1 : 0), "receiver has unexpected queued data before CLOSE");
    require(receiver->ackcount == 0 && ikcp_check(receiver, now) - now > close_ms &&
                ikcp_check(sender, now) - now > close_ms,
            "first CLOSE would not exercise a partial ACK batch between interval ticks");

    closeApp(ep);
    flushDirection(0);
    require(fixture.close_transmissions == 1 && ep->service_finishes == 1, "fixture did not deliver the first CLOSE");
    flushDirection(1);
    require(kcpSessionCloseConfirmed(ep->client_session), "first CLOSE ACK did not confirm before any retry");
    if (draining)
    {
        /* The peer sent data with the CLOSE ACK. The sender owes a data ACK as its CLOSE settles. */
        flushDirection(0);
        require(ikcp_waitsnd(receiver) == 0, "entering retention left the peer's data ACK pending");
    }
    teardown();
}

static void caseAckBatchRetention(bool fec)
{
    testCaseSet("kcp-ack-batch still acknowledges each duplicate CLOSE during ACK-only retention");
    fixture_t fixture;
    setupWithSettings(&fixture, fec, 3000, 3000, 1500, 1500, ",\"kcp-ack-batch\":32");
    endpoint_t *ep = establishOnSameTick();
    sendBytes(ep, 0, 4096);
    closeApp(ep);
    pump(1800);
    require(ep->received[0] == 4096 && ep->service_finishes == 1 && kcpSessionCloseConfirmed(ep->client_session) &&
                fixture.saved_close != NULL,
            "batched close did not confirm before the retention check");
    require(kcpSessionIsAlive(ep->server_session), "CLOSE receiver left ACK-only retention early");
    /* The update timer no longer runs here, so only input can flush. Two copies at one instant put
     * the second inside the interval that the first one's flush started. */
    const unsigned before = fixture.emitted[1];
    deliver((packet_t) {copyPacket(fixture.saved_close), ep, 0});
    deliver((packet_t) {copyPacket(fixture.saved_close), ep, 0});
    require(fixture.emitted[1] - before >= 2, "a duplicate CLOSE in ACK-only retention got no ACK");
    teardown();
}

static void caseAckBatchDuplicateCloseDuringDrain(bool fec, unsigned ack_batch)
{
    testCaseSet("duplicate CLOSE is acknowledged while reverse data is still in flight");
    char extra[40];
    snprintf(extra, sizeof(extra), ",\"kcp-ack-batch\":%u", ack_batch);
    fixture_t fixture;
    setupWithSettings(&fixture, fec, 5, 5, 1500, 1500, extra);
    endpoint_t *ep = establishOnSameTick();
    advance(1);
    sendBytes(ep, 1, 1);

    fixture.drop_close_ack = true;
    closeApp(ep);
    flushDirection(0);
    flushDirection(1);
    require(fixture.dropped_close_ack && fixture.saved_close && ! kcpSessionCloseConfirmed(ep->client_session),
            "fixture did not lose the first CLOSE acknowledgment");
    require(kcpSessionControlBlock(ep->server_session)->nsnd_buf == 1 && ep->service_finishes == 1,
            "receiver must still have one reverse data segment to drain after CLOSE");

    /* Deliver the network duplicate at the same instant, before any KCP timer can flush it. */
    deliver((packet_t) {copyPacket(fixture.saved_close), ep, 0});
    flushDirection(1);
    require(kcpSessionCloseConfirmed(ep->client_session), "duplicate CLOSE during drain got no immediate ACK");
    teardown();
}

static void caseFinishBeforeNextUpdate(bool fec, unsigned direction, bool long_interval)
{
    testCaseSet("local Finish flushes the last byte even when the update interval exceeds the drain deadline");
    fixture_t fixture;
    if (long_interval)
        setupWithSettings(&fixture, fec, 100, 100, 1500, 1500, ",\"kcp-interval-ms\":1000,\"ping-interval-ms\":1000");
    else
        setup(&fixture, fec, direction ? 1000 : 5, direction ? 5 : 1000, 1500);
    endpoint_t    *ep     = establishOnSameTick();
    kcp_session_t *sender = direction ? ep->server_session : ep->client_session;
    sendBytes(ep, direction, 1);
    if (direction)
        closeService(ep);
    else
        closeApp(ep);
    line_t *source = direction ? ep->service : ep->app;
    require(! lineIsAlive(source), "local Finish left the source line alive during the drain");
    requireStateZero(source, direction ? fixture.server : fixture.client);

    /* No timer tick. Deliver DATA and its ACK before letting CLOSE cross the wire. */
    flushDirection(direction);
    require(ep->received[direction] == 1 && fixture.close_transmissions == 0,
            "Finish did not flush DATA immediately or sent CLOSE before the DATA ACK");
    flushDirection(1 - direction);
    require(fixture.close_transmissions == 1, "the final DATA ACK did not trigger exactly one CLOSE");
    flushDirection(direction);
    flushDirection(1 - direction);
    require(ep->received_at_finish[direction] == 1 && kcpSessionCloseConfirmed(sender),
            "the last byte and CLOSE did not settle before the next update");
    teardown();
}

static void caseAckBetweenUpdates(bool fec, unsigned direction)
{
    testCaseSet("an ACK between updates samples its actual arrival time");
    fixture_t fixture;
    setupWithSettings(&fixture, fec, 1000, 1000, 1500, 1500, ",\"kcp-interval-ms\":10,\"kcp-ack-batch\":1");
    endpoint_t   *ep     = establishOnSameTick();
    const ikcpcb *sender = kcpSessionControlBlock(direction ? ep->server_session : ep->client_session);
    sendBytes(ep, direction, 1);
    advance(10); /* Send DATA and hold the ACK in the fixture. */
    require(sender->nsnd_buf == 1 && fixture.saved_ack, "expected one segment awaiting its first ACK");
    advance(7);
    require(ikcp_waitsnd(sender) == 0 && sender->rx_srtt == 7, "the first RTT sample missed the 7 ms ACK delay");
    teardown();
}

static void caseInitialRetryTimeout(unsigned direction)
{
    testCaseSet("the first timeout respects kcp-rx-minrto-ms before any RTT sample");
    fixture_t fixture;
    setupWithSettings(&fixture,
                      false,
                      1000,
                      1000,
                      1500,
                      1500,
                      ",\"kcp-rx-minrto-ms\":500,\"kcp-nodelay\":true,\"kcp-interval-ms\":10,"
                      "\"kcp-ack-batch\":1,\"ping-interval-ms\":1000");
    endpoint_t   *ep       = establishOnSameTick();
    const ikcpcb *sender   = kcpSessionControlBlock(direction ? ep->server_session : ep->client_session);
    fixture.drop_kind      = kKcpWirePacket;
    fixture.drop_direction = 1 - direction;
    fixture.drop_remaining = 1;
    sendBytes(ep, direction, 1);
    advance(10);
    require(fixture.dropped == 1 && ep->received[direction] == 1, "fixture did not drop the first data ACK");
    advance(499);
    require(sender->xmit == 0, "KCP retried before the configured minimum timeout");
    advance(1);
    flushDirection(1 - direction);
    require(sender->xmit == 1 && ikcp_waitsnd(sender) == 0 && ep->received[direction] == 1,
            "the 500 ms retry did not settle the original segment exactly once");
    teardown();
}

static void caseInitialCongestionWindow(unsigned direction)
{
    testCaseSet("the configured congestion window can grow after one lossless flight");
    fixture_t fixture;
    setupWithSettings(
        &fixture,
        false,
        1000,
        1000,
        1500,
        1500,
        ",\"kcp-no-congestion-control\":false,\"kcp-initial-cwnd\":16,\"kcp-interval-ms\":10,\"kcp-ack-batch\":1");
    endpoint_t   *ep     = establishOnSameTick();
    const ikcpcb *sender = kcpSessionControlBlock(direction ? ep->server_session : ep->client_session);
    require(sender->cwnd == 16 && ! sender->nocwnd, "the requested initial congestion window was not applied");
    sendBytes(ep, direction, 16 * (sender->mss - 1)); /* One byte per segment carries the DATA flag. */
    advance(10);
    require(sender->nsnd_buf == 16, "expected a full first congestion window");
    flushDirection(1 - direction);
    require(ikcp_waitsnd(sender) == 0 && sender->cwnd > 16, "ACKs had to rebuild the initial window's byte credit");
    teardown();
}

enum
{
    kDirectFlightBytes = 3U * 1024 * 1024
};

static void sendBothFlights(void *user)
{
    endpoint_t *ep = user;
    /* Each test input deliberately exceeds ordinary queue capacity.
     * Admit both inline before either peer's feedback can occupy the
     * opposite service line and force the second input into dispatch. */
    sendBytes(ep, 0, kDirectFlightBytes);
    sendBytes(ep, 1, kDirectFlightBytes);
}

static void caseDefaultBidirectionalFlight(bool fec, unsigned mtu)
{
    testCaseSet("simultaneous direct transfers fit the nested input budget with default windows");
    fixture_t fixture;
    setup(&fixture, fec, 3000, 3000, mtu);
    fixture.direct = true;
    endpoint_t *ep = openApp();
    established(ep);
    /* Let both ends learn the peer window before submitting a full flight. */
    sendBytes(ep, 0, 1);
    sendBytes(ep, 1, 1);
    pump(50);
    wloopInvokeNormalCallback(getWorkerLoop(0), sendBothFlights, ep);
    require(wloopDeferPending(&getWorker(0)->dispatch.wake) && lineIsAlive(ep->app) && lineIsAlive(ep->service),
            "large simultaneous submissions did not leave an admitted worker backlog");
    pump(1000);
    require(lineIsAlive(ep->app) && lineIsAlive(ep->service) && ep->received[0] == kDirectFlightBytes + 1 &&
                ep->received[1] == kDirectFlightBytes + 1,
            "bidirectional traffic exhausted nested input or stalled");
    teardown();
}

static void caseDefaultAckRecovery(void)
{
    testCaseSet("default ACK grouping supports fast retransmit on a short flight");
    fixture_t fixture;
    setup(&fixture, false, 1000, 1000, 1500);
    endpoint_t   *ep       = establishOnSameTick();
    const ikcpcb *sender   = kcpSessionControlBlock(ep->client_session);
    const size_t  length   = 48U * (sender->mss - 1);
    fixture.drop_kind      = kKcpWirePacket;
    fixture.drop_direction = 0;
    fixture.drop_remaining = 1;
    const unsigned before  = fixture.emitted[1];
    sendBytes(ep, 0, length);
    closeApp(ep);
    flushDirection(0);
    require(fixture.dropped == 1 && ep->received[0] == 0, "missing first segment did not block ordered delivery");
    const unsigned replies = fixture.emitted[1] - before;
    flushDirection(1);
    advance(10);
    require(ep->received[0] == length && sender->xmit == 0, "short flight missed fast retransmit before timeout");
    require(replies == 2, "47 received segments should trigger two full ACK batches before the interval");
    pump(100);
    require(kcpSessionCloseConfirmed(ep->client_session), "short loss recovery did not confirm CLOSE");
    teardown();
}

static void caseIdleWakeup(void)
{
    testCaseSet("idle KCP sleeps until work arrives and still flushes a partial ACK batch");
    fixture_t fixture;
    setup(&fixture, false, 1000, 1000, 1500);
    endpoint_t   *ep      = establishOnSameTick();
    const ikcpcb *sender  = kcpSessionControlBlock(ep->client_session);
    const IUINT32 initial = sender->current;
    pump(50);
    require(sender->current == initial && ! fixture.count_packets, "idle session kept running periodic KCP updates");
    sendBytes(ep, 0, 1);
    flushDirection(0);
    flushDirection(1);
    require(ep->received[0] == 1 && ikcp_waitsnd(sender) == 0, "idle pair did not wake on data");
    sendBytes(ep, 0, 1);
    closeApp(ep);
    flushDirection(0);
    require(kcpSessionControlBlock(ep->server_session)->ackcount == 1, "expected a partial ACK batch");
    pump(50);
    require(ep->received[0] == 2 && kcpSessionCloseConfirmed(ep->client_session), "a partial ACK batch lost its timer");
    teardown();
}

static void kcpExtraCases(void)
{
    /* A 4124-byte IPv4 budget fills a 4 KiB sbuf exactly after IP and UDP.
     * One more byte selects a 32 or 64 KiB allocation for each full datagram. */
    static const unsigned mtus[] = {1500, 4124, 4125, 5000, 9000};
    for (size_t i = 0; i < ARRAY_SIZE(mtus); ++i)
    {
        caseDefaultBidirectionalFlight(false, mtus[i]);
        caseDefaultBidirectionalFlight(true, mtus[i]);
    }
    caseDefaultAckRecovery();
    caseIdleWakeup();
    for (unsigned direction = 0; direction < 2; ++direction)
    {
        caseInitialRetryTimeout(direction);
        caseInitialCongestionWindow(direction);
    }
    for (unsigned fec = 0; fec < 2; ++fec)
    {
        caseAckBatchFirstClose(fec != 0, 0, false);
        caseAckBatchFirstClose(fec != 0, 32, false);
        caseAckBatchFirstClose(fec != 0, 32, true);
        caseAckBatchRetention(fec != 0);
        caseAckBatchDuplicateCloseDuringDrain(fec != 0, 0);
        caseAckBatchDuplicateCloseDuringDrain(fec != 0, 32);
        for (unsigned direction = 0; direction < 2; ++direction)
        {
            caseFinishBeforeNextUpdate(fec != 0, direction, true);
            caseFinishBeforeNextUpdate(fec != 0, direction, false);
            caseAckBetweenUpdates(fec != 0, direction);
            caseAckBatch(fec != 0, direction);
        }
    }
    casePendingChallengeBound();
    caseTrafficCannotExtendDeadline(false);
    caseTrafficCannotExtendDeadline(true);
}
