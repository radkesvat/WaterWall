/*
 * Identity-aware receive regressions shared by the real paired-node fixtures.
 * Real KCP covers fragmented/exact-capacity/oversized messages, missing/unknown
 * flags, empty DATA and ping control records. Closing receivers must never
 * deliver data or notify an already retired application again.
 */
#pragma once

enum
{
    kReceiveOversized,
    kReceiveUnknown,
    kReceiveMissingFlag,
    kReceiveExactCapacity,
    kReceiveControls,
    kReceiveClose,
    kReceiveCaseCount
};

static void receiveWrite32(uint8_t *bytes, uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i)
        bytes[i] = (uint8_t) (value >> (8U * i));
}
static void receivePush(endpoint_t *ep, bool server, uint32_t sequence, uint8_t fragments, uint32_t length,
                        uint8_t first, size_t data_offset)
{
    kcp_session_t *receiver = server ? ep->server_session : ep->client_session;
    uint8_t       *body     = memoryAllocate(24U + length);
    memoryZero(body, 24);
    receiveWrite32(body, kcpSessionControlBlock(receiver)->conv);
    body[4] = 81;
    body[5] = fragments;
    body[6] = 128;
    receiveWrite32(body + 12, sequence);
    receiveWrite32(body + 20, length);
    for (uint32_t i = 0; i < length; ++i)
        body[24U + i] = (uint8_t) ((data_offset + i - 1U) * 29U + 17U);
    if (length && data_offset == 0)
        body[24] = first;
    sbuf_t *packet = kcpWireCreate(getCurrentWorkerBufferPool(),
                                   kKcpWirePacket,
                                   kcpSessionClientNonce(receiver),
                                   kcpSessionServerNonce(receiver),
                                   body,
                                   24U + length);
    require(packet != NULL, "raw receive fixture exceeded buffer geometry");
    memoryFree(body);
    deliver((packet_t) {packet, ep, server ? 0U : 1U});
}

static void caseMalformedReplyAfterFinish(bool server)
{
    testCaseSet("KCP still validates a reply after the reader leaves");
    fixture_t fixture;
    setup(&fixture, false, 3000, 3000, 1500);
    endpoint_t *ep = openApp();
    established(ep);
    parkLastWrite(ep, server);
    (server ? closeService : closeApp)(ep);
    kcp_session_t *receiver = server ? ep->server_session : ep->client_session;
    // A two-byte record still needs validation. CLOSE must be exactly one byte.
    receivePush(ep, server, kcpSessionControlBlock(receiver)->rcv_nxt, 0, 2, kKcpFrameClose, 0);
    require(! kcpSessionIsAlive(receiver) && (server ? ep->service : ep->app)->aborting,
            "KCP treated a malformed CLOSE as obsolete DATA");
    teardown();
}

static void caseIncompleteTooLarge(bool server)
{
    testCaseSet("an incomplete KCP record cannot outgrow the local receive buffer");
    fixture_t fixture;
    setup(&fixture, false, 1000, 1000, 65535);
    endpoint_t *ep = openApp();
    established(ep);
    kcp_session_t *receiver = server ? ep->server_session : ep->client_session;
    uint32_t       sequence = kcpSessionControlBlock(receiver)->rcv_nxt;
    const size_t   limit    = bufferpoolGetLargeBufferSize(getCurrentWorkerBufferPool());
    size_t         sent     = 0;
    while (sent <= limit)
    {
        const size_t len = min((size_t) 60000, limit + 1 - sent);
        receivePush(ep,
                    server,
                    sequence++,
                    (uint8_t) (1 + (limit + 1 - sent - len + 59999) / 60000),
                    (uint32_t) len,
                    kKcpFrameData,
                    sent);
        sent += len;
    }
    require(! kcpSessionIsAlive(receiver) && ! ep->received[! server],
            "impossible partial message retained or delivered");
    teardown();
}

static void caseReceiveMessages(bool server)
{
    for (unsigned closing = 0; closing < 2; ++closing)
        for (unsigned kind = 0; kind < (closing ? 3U : kReceiveCaseCount); ++kind)
        {
            testCaseSet("session-identified KCP receive framing and closing rejection");
            fixture_t fixture;
            setup(&fixture, false, 1000, 1000, 65535);
            endpoint_t *ep = openApp();
            established(ep);
            kcp_session_t *receiver = server ? ep->server_session : ep->client_session;
            uint32_t       sequence = kcpSessionControlBlock(receiver)->rcv_nxt;
            if (closing)
            {
                if (server)
                    closeService(ep);
                else
                    closeApp(ep);
            }
            sbuf_t  *probe    = bufferpoolGetLargeBuffer(getCurrentWorkerBufferPool());
            uint32_t capacity = sbufGetWritableCapacity(probe);
            bufferpoolReuseBuffer(getCurrentWorkerBufferPool(), probe);
            uint32_t       remaining = kind == kReceiveOversized || kind == kReceiveExactCapacity
                                           ? capacity + (kind == kReceiveOversized)
                                       : kind == kReceiveMissingFlag ? 0
                                                                     : 1;
            const uint32_t total     = remaining;
            size_t         offset    = 0;
            do
            {
                uint32_t length = min(remaining, 60000U);
                uint8_t first = kind == kReceiveUnknown ? 0x7f : kind == kReceiveClose ? kKcpFrameClose : kKcpFrameData;
                receivePush(
                    ep, server, sequence++, (uint8_t) ((remaining - length + 59999U) / 60000U), length, first, offset);
                remaining -= length;
                offset += length;
                if (remaining)
                {
                    require(kcpSessionIsAlive(receiver), "incomplete KCP message closed the session");
                    require(ep->received[server ? 0 : 1] == 0, "incomplete KCP message was delivered");
                }
            } while (remaining);
            if (kind == kReceiveControls)
            {
                receivePush(ep, server, sequence++, 0, 1, kKcpFramePing, 0);
                receivePush(ep, server, sequence++, 0, 2, kKcpFrameData, 0);
            }
            if (! closing)
            {
                bool accepted = kind == kReceiveExactCapacity || kind == kReceiveControls;
                if (accepted)
                {
                    require(kcpSessionIsAlive(receiver), "valid receive closed the session");
                    require(ep->received[server ? 0 : 1] == (kind == kReceiveControls ? 1U : total - 1U),
                            "valid receive lost exact-capacity/control payload");
                }
                else
                {
                    line_t *app = server ? ep->service : ep->app;
                    require(! lineIsAlive(app), "malformed/close message left its application active");
                    require(ep->received[server ? 0 : 1] == 0, "data behind rejected control escaped");
                }
            }
            else
                require(ep->received[server ? 0 : 1] == 0, "closing session delivered bytes to a retired application");
            teardown();
        }
}
