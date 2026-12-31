#pragma once
#include "tunnel_flow_advanced.h"

/* Run in both streaming targets, behind production Init, nghttp2 and
 * managed Finish. Observe handoffs at the actual receiving edges. */
enum
{
    kInitialBytes  = 1152U * 1024,
    kLastInput     = 16U * 1024,
    kTotalBytes    = kInitialBytes + kLastInput,
    kSpareCredit   = 2U * 1024 * 1024,
    kPartialCredit = 896U * 1024
};

typedef enum writer_mode_e
{
    kOpenWire,
    kErrorConnection,
    kPartialWindow,
    kHeldWire,
    kBlockedReversal,
    kYieldedPause,
    kPauseAfterEnd,
    kTerminalPiece,
    kResetTerminal,
    kResetNoError,
    kExpireTerminal,
    kStopTerminal,
    kInlinePieces,
    kRefusePiece
} writer_mode_t;

typedef struct writer_case_s
{
    writer_mode_t mode;
    tunnel_t     *producer, *wire;
    size_t        body, pieces, partial, remaining;
    unsigned      data_frames, ends, grants, delivered, canceled, finish_entries, finishes;
    uint8_t       header[HTTP2_FRAME_HDLEN];
    bool          gate, enabled, closing;
} writer_case_t;

static writer_case_t writer;
static uint64_t      test_time_us = UINT64_C(1000123000);

/* The client's 16 KiB suffix spans a full provider read and a
 * nine-byte tail. Split just that final encoded span as well. */
uint32_t __real_bufferpoolGetLargeBufferSize(const buffer_pool_t *pool);
uint32_t __wrap_bufferpoolGetLargeBufferSize(const buffer_pool_t *pool);
uint32_t __wrap_bufferpoolGetLargeBufferSize(const buffer_pool_t *pool)
{
    if (writer.enabled && kWireOutputUpstream && writer.mode >= kTerminalPiece && writer.mode <= kStopTerminal &&
        writer.body == kTotalBytes - 9)
        return 12;
    return __real_bufferpoolGetLargeBufferSize(pool);
}

uint64_t __wrap_getHRTimeUs(void);
uint64_t __wrap_getHRTimeUs(void)
{
    return test_time_us;
}

#ifdef TEST_HTTP_CLIENT
#define OBSERVE_HTTP_FINISH __wrap_httpclientTunnelUpstreamFinish
#define REAL_HTTP_FINISH    __real_httpclientTunnelUpstreamFinish
#else
#define OBSERVE_HTTP_FINISH __wrap_httpserverTunnelDownstreamFinish
#define REAL_HTTP_FINISH    __real_httpserverTunnelDownstreamFinish
#endif

void REAL_HTTP_FINISH(tunnel_t *t, line_t *line);
void OBSERVE_HTTP_FINISH(tunnel_t *t, line_t *line);
void OBSERVE_HTTP_FINISH(tunnel_t *t, line_t *line)
{
    if (writer.enabled && t == f.http && line == f.owner_line)
    {
        ++writer.finish_entries;
        twfRequire(writer.delivered == 1 && ! tunnelReceiverPayloadPending(t, line, kWireOutputUpstream),
                   "HTTP Finish overtook the final application delivery");
    }
    REAL_HTTP_FINISH(t, line);
}

#undef OBSERVE_HTTP_FINISH
#undef REAL_HTTP_FINISH

static void wireGate(bool block)
{
    writer.gate = block;
    if (block)
        tunnelHoldInput(writer.wire, f.line, kWireOutputUpstream);
    else
        tunnelReleaseInput(writer.wire, f.line, kWireOutputUpstream);
}

static void holdReversal(tunnel_t *wire, line_t *line)
{
    twfRequire(wire == writer.wire && line == f.line && lineQueuedPayloadCount(line, kWireOutputUpstream) > 1,
               "HTTP did not queue the wire reversal behind the credit update");
    wireGate(true);
}

static void wireSignal(bool pause)
{
    if (pause)
        tunnelHoldPressure(writer.wire, f.line, kWireOutputUpstream);
    else
        tunnelReleaseInput(writer.wire, f.line, kWireOutputUpstream);
}

static bool producerHeld(void)
{
    return tunnelConsumerPaused(writer.producer, f.owner_line, kWireOutputUpstream);
}

static bool wireReaderHeld(void)
{
    return tunnelConsumerPaused(writer.wire, f.line, ! kWireOutputUpstream);
}

static void signalReadPressure(bool paused)
{
    if (paused)
        tunnelHoldPressure(writer.producer, f.owner_line, ! kWireOutputUpstream);
    else
        tunnelReleaseInput(writer.producer, f.owner_line, ! kWireOutputUpstream);
}

static void transportFinish(tunnel_t *wire, line_t *line)
{
    twfRequire(wire == writer.wire && line == f.line && writer.ends == 1 && writer.body == kTotalBytes &&
                   ! writer.remaining && ! writer.partial &&
                   ! tunnelReceiverPayloadPending(wire, line, kWireOutputUpstream),
               "onward Finish passed the end of the last HTTP/2 span");
    ++writer.finishes;
#ifdef WW_TEST_HTTP_TLS
    if (secure.enabled)
        tcpAdapterFinish(lineGetState(line, wire), false, 0);
#endif
}

static uint8_t outputPattern(size_t offset)
{
    return offset < kInitialBytes ? pattern((uint32_t) offset) : 0xed;
}

static sbuf_t *outputPayload(uint32_t offset, uint32_t length)
{
    sbuf_t  *buf   = allocateInput(length);
    uint8_t *bytes = sbufGetMutablePtr(buf);
    for (uint32_t i = 0; i < length; ++i)
        bytes[i] = outputPattern(offset + i);
    return buf;
}

static void producerWrite(sbuf_t *buf)
{
    if (kWireOutputUpstream)
        tunnelNextUpstreamPayload(writer.producer, f.owner_line, buf);
    else
        tunnelPrevDownstreamPayload(writer.producer, f.owner_line, buf);
}

static delivery_result_t grantLast(void *userdata)
{
    writer_case_t *w = userdata;
    ++w->grants;
    return kDeliveryAccept;
}

static void settleLast(void *userdata, bool delivered)
{
    writer_case_t *w = userdata;
    if (delivered)
        ++w->delivered;
    else
        ++w->canceled;
}

static void inspectFrameBytes(const uint8_t *bytes, size_t length)
{
    while (length)
    {
        if (writer.partial < sizeof(writer.header))
        {
            const size_t n = min(length, sizeof(writer.header) - writer.partial);
            memoryCopy(writer.header + writer.partial, bytes, n);
            writer.partial += n;
            bytes += n;
            length -= n;
            if (writer.partial < sizeof(writer.header))
                return;
            writer.remaining = ((size_t) writer.header[0] << 16) | ((size_t) writer.header[1] << 8) | writer.header[2];
            if (writer.header[3] == NGHTTP2_DATA)
            {
                twfRequire(! writer.ends && ! writer.header[5] && ! writer.header[6] && ! writer.header[7] &&
                               writer.header[8] == 1,
                           "unexpected DATA stream or DATA after END_STREAM");
                ++writer.data_frames;
            }
        }

        const size_t n = min(writer.remaining, length);
        if (writer.header[3] == NGHTTP2_DATA)
        {
            for (size_t i = 0; i < n; ++i)
                twfRequire(writer.body < kTotalBytes && bytes[i] == outputPattern(writer.body++),
                           "HTTP/2 changed, duplicated or reordered a body byte");
        }
        writer.remaining -= n;
        bytes += n;
        length -= n;
        if (! writer.remaining)
        {
            if ((writer.header[3] == NGHTTP2_DATA || writer.header[3] == NGHTTP2_HEADERS) &&
                (writer.header[4] & NGHTTP2_FLAG_END_STREAM))
            {
                ++writer.ends;
                twfRequire(writer.body == kTotalBytes, "HTTP/2 stream ended before all required bytes");
            }
            writer.partial = 0;
        }
    }
}

#ifdef WW_TEST_HTTP_TLS
static void tlsTakePlaintext(void)
{
    SSL *ssl = secure.peer.ssl;
    if (! SSL_is_init_finished(ssl))
        return;
    for (;;)
    {
        uint8_t bytes[4096];
        int     n = SSL_read(ssl, bytes, sizeof(bytes));
        if (n <= 0)
        {
            const int error = SSL_get_error(ssl, n);
            twfRequire(error == SSL_ERROR_WANT_READ || error == SSL_ERROR_ZERO_RETURN,
                       "TLS peer failed to decode the HTTP wire");
            return;
        }
        if (writer.enabled)
            inspectFrameBytes(bytes, (size_t) n);
    }
}

/* The first DATA write takes just the TLS header. Filling the counter
 * removes write readiness until the test allows the TCP suffix to drain. */
ssize_t __real_send(int fd, const void *buf, size_t length, int flags);
ssize_t __wrap_send(int fd, const void *buf, size_t length, int flags);
ssize_t __wrap_send(int fd, const void *buf, size_t length, int flags)
{
    if (! secure.enabled || fd != secure.fd)
        return __real_send(fd, buf, length, flags);
    if (secure.armed)
    {
        secure.armed = false;
        ++secure.short_writes;
        twfRequire(length > 5 && eventfd_write(fd, UINT64_MAX - 1) == 0, "could not hold the TCP suffix");
        secure.pending = length - 5;
        length         = 5;
    }
    else if (secure.pending)
    {
        twfRequire(length == secure.pending, "a second TLS write crossed the TCP suffix");
        secure.pending = 0;
    }
    tlsPeerAccept(&secure.peer, buf, length);
    tlsTakePlaintext();
    return (ssize_t) length;
}

static input_result_t tlsCapture(tunnel_t *wire, line_t *line, input_t *input)
{
    sbuf_t    *buf   = inputTake(input);
    const bool delay = secure.armed;
    twfRequire(wire == tlsWire() && line == f.line && ! secure.pending, "unexpected TLS wire entry");
    if (delay)
    {
        /* Force a worker yield before the queued transport payloads settle. */
        for (unsigned i = 0; i < 2 * kTunnelDispatchQuantum; ++i)
        {
            sbuf_t *empty = bufferpoolGetSmallBuffer(f.env.pool);
            if (kWireOutputUpstream)
                tunnelPrevDownstreamPayload(wire, line, empty);
            else
                tunnelNextUpstreamPayload(wire, line, empty);
        }
    }
    tcpAdapterWrite(lineGetState(line, wire), buf);
    if (delay)
    {
        /* Keep HTTP busy while the transport is held. */
        for (unsigned i = 0; i < 2 * kTunnelDispatchQuantum; ++i)
            httpReceive(f.http, line, bufferpoolGetSmallBuffer(f.env.pool));
    }
    return kInputReady;
}

static void checkTcpPressure(void)
{
    twfRequire(tunnelConsumerPaused(secure.peer.tls, f.line, kWireOutputUpstream) &&
                   tunnelConsumerPaused(f.http, f.line, kWireOutputUpstream) && (writer.closing || producerHeld()),
               "TCP pressure did not reach HTTP through TLS immediately");
}

#endif

static void inspectWirePiece(tunnel_t *wire, line_t *line, sbuf_t *buf)
{
    twfRequire(wire == writer.wire && line == f.line && ! writer.gate, "encoded output crossed the wrong gate");
    const bool first = ! writer.data_frames;
    inspectFrameBytes(sbufGetRawPtr(buf), sbufGetLength(buf));
    lineReuseBuffer(line, buf);
    ++writer.pieces;
    if (writer.mode == kPauseAfterEnd && writer.ends)
    {
        /* This input has succeeded. A hold on the next write cannot
         * prevent the terminal owner from receiving its Finish. */
        wireGate(true);
    }
    if (first && writer.data_frames)
    {
        if (writer.mode == kYieldedPause)
        {
            /* Leave input queued across a yield while pressure takes effect. */
            for (unsigned i = 0; i < 2 * kTunnelDispatchQuantum; ++i)
                httpReceive(f.http, line, bufferpoolGetSmallBuffer(f.env.pool));
            wireSignal(true);
        }
        if (writer.mode == kInlinePieces || writer.mode == kRefusePiece)
            wireGate(true);
    }
    if (writer.mode >= kTerminalPiece && writer.mode <= kStopTerminal && writer.partial &&
        (writer.header[4] & NGHTTP2_FLAG_END_STREAM) && writer.remaining <= bufferpoolGetLargeBufferSize(f.env.pool))
        wireGate(true);
}

static input_result_t inspectWire(tunnel_t *wire, line_t *line, input_t *input)
{
    inspectWirePiece(wire, line, inputTake(input));
    return kInputReady;
}

static void writerCredit(uint32_t stream, uint32_t delta)
{
    uint8_t update[] = {0,
                        0,
                        4,
                        NGHTTP2_WINDOW_UPDATE,
                        0,
                        0,
                        0,
                        0,
                        (uint8_t) stream,
                        (uint8_t) (delta >> 24),
                        (uint8_t) (delta >> 16),
                        (uint8_t) (delta >> 8),
                        (uint8_t) delta};
    receiveBytes(update, sizeof(update));
}

static void installWriter(writer_mode_t mode, bool closing)
{
    writer = (writer_case_t) {.mode     = mode,
                              .enabled  = true,
                              .closing  = closing,
                              .producer = kWireOutputUpstream ? f.prev : f.next,
                              .wire     = kWireOutputUpstream ? f.next : f.prev};
#ifdef TEST_HTTP_CLIENT
    f.http->fnPayloadU        = httpclientTunnelUpstreamPayload;
    f.next->fnPayloadU        = inspectWire;
    f.next->fnFinishU         = transportFinish;
#else
    f.http->fnPayloadD        = httpserverTunnelDownstreamPayload;
    f.prev->fnPayloadD        = inspectWire;
    f.prev->fnFinishD         = transportFinish;
#endif
#ifdef WW_TEST_HTTP_TLS
    if (secure.enabled)
    {
        if (kWireOutputUpstream)
            f.next->fnPayloadU = tlsCapture;
        else
            f.prev->fnPayloadD = tlsCapture;
    }
#endif
}

static void closeWriter(void)
{
    writer.enabled = false;
    if (lineCanStartWork(f.line, writer.wire))
        tunnelFailLine(writer.wire, f.line);
    teardown();
}

/* A shaped TLS writer can yield independently of the WW quantum. Run all
 * pending owner turns, including those which do not have a dispatch wake. */
static void settleWriter(void)
{
    wloop_t *loop = f.env.loop;
    for (unsigned i = 0; ! list_empty(&loop->deferred) || ! list_empty(&loop->deferred_ready); ++i)
        twfRequire(i < 256 && wloopProcessEvents(loop, 0) >= 0, "HTTP wire did not settle");
}

static void requireWireParked(void)
{
    settleWriter();
    twfRequire(! tunnelDispatchHasRunnableEntries(f.line) && ! wloopDeferPending(&f.env.worker.dispatch.wake) &&
                   (writer.closing || producerHeld()) && ! writer.finishes && ! writer.ends &&
                   state()->h2_output.waiting,
               "blocked HTTP output spun, resumed or closed");
}

static void checkTerminalPiece(writer_mode_t mode, uint64_t deadline)
{
    requireWireParked();
    twfRequire(writer.gate && writer.remaining && lineQueuedPayloadCount(f.line, kWireOutputUpstream) == 1 &&
                   tunnelReceiverPayloadPending(writer.wire, f.line, kWireOutputUpstream) &&
                   tunnelFinishIsDeferred(f.http, f.line) && twfCloseDeadlineMS(f.line) == deadline,
               "terminal piece was not retained under the first closing deadline");
    if (mode == kResetTerminal || mode == kResetNoError)
    {
        const uint8_t reset[] = {0,
                                 0,
                                 4,
                                 NGHTTP2_RST_STREAM,
                                 0,
                                 0,
                                 0,
                                 0,
                                 1,
                                 0,
                                 0,
                                 0,
                                 mode == kResetTerminal ? NGHTTP2_CANCEL : NGHTTP2_NO_ERROR};
        receiveBytes(reset, sizeof(reset));
    }
    else if (mode == kExpireTerminal)
    {
        test_time_us = deadline * 1000;
        wireGate(false);
    }
    else if (mode == kStopTerminal)
    {
        wloopRequestQuiesce(f.env.loop);
        tunnelDispatchQuiesce(getCurrentWorker());
        wloopQuiesceNormalWork(f.env.loop);
        tunnelDispatchDrain(getCurrentWorker());
    }
    else
        wireGate(false);
    settleWriter();
    if (mode != kTerminalPiece)
        twfRequire(! lineIsAlive(f.line) && f.line->aborting && ! writer.ends && ! writer.finishes &&
                       ! lineQueuedCost(f.line, kWireOutputUpstream).charge,
                   "canceled terminal handoff emitted a successful ending or retained charge");
}

static void creditWithParkedInput(writer_mode_t mode, bool closing, bool rebound)
{
    twfSetCase(kWireOutputUpstream ? "HTTP/2 upload spends credit while application input is blocked"
                                   : "HTTP/2 response spends credit while service input is blocked");
    const bool terminal = mode >= kTerminalPiece && mode <= kStopTerminal;
    prepareHttp2(! terminal, false, kTwfDefaultSmallBufferSize);
    const uint8_t zero[] = {
        0, 0, 6, NGHTTP2_SETTINGS, 0, 0, 0, 0, 0, 0, NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 0, 0, 0, 0};
    receiveBytes(zero, sizeof(zero));
    settleWriter();
    twfRequire(nghttp2_session_get_stream_remote_window_size(state()->session, 1) == 0,
               "SETTINGS did not withhold the peer stream window");
    installWriter(mode, closing);
    buffer_budget_t budget;
    bufferbudgetInit(&budget, (buffer_budget_cost_t) {.bytes = SIZE_MAX, .charge = 64U << 20});
    if (rebound)
        twfRequire(lineTryRebindBudget(writer.producer, f.owner_line, kWireOutputUpstream, &budget, 64U << 20),
                   "could not bind the child direction");

    if (mode == kPartialWindow)
    {
        signalReadPressure(true);
        settleWriter();
        twfRequire(wireReaderHeld(), "HTTP lost read pressure before credit was needed");
    }

    producerWrite(outputPayload(0, 1U << 20));
    twfRequire(! producerHeld() && h2DataPendingBytes(&state()->h2_data) == (1U << 20), "DATA paused at equality");
    producerWrite(outputPayload(1U << 20, 128U << 10));
    const tunnel_payload_delivery_t grant  = {.context = &writer, .commit = grantLast, .settle = settleLast};
    sbuf_t                         *x      = outputPayload(kInitialBytes, kLastInput);
    const size_t                    charge = sbufGetQueueCharge(x) + tunnelQueuedEventSize();
    twfRequire(tunnelSubmitPayload(writer.producer, f.owner_line, kWireOutputUpstream, x, NULL, &grant) ==
                   kTunnelPayloadQueued,
               "in-flight suffix bypassed the HTTP gate");
    if (closing)
        tunnelCloseFrom(writer.producer, f.owner_line);
    settleWriter();
    const uint64_t deadline = twfCloseDeadlineMS(f.owner_line);
    twfRequire((closing || producerHeld()) && tunnelInputGated(f.http, f.owner_line, kWireOutputUpstream) &&
                   ! writer.grants && ! writer.finish_entries &&
                   h2DataPendingBytes(&state()->h2_data) == kInitialBytes &&
                   tunnelReceiverPayloadPending(f.http, f.owner_line, kWireOutputUpstream) &&
                   ! tunnelReceiverPayloadPending(writer.wire, f.line, kWireOutputUpstream) &&
                   (closing ? deadline != 0 : deadline == 0) && ! writer.body && ! writer.data_frames,
               "HTTP did not retain the 1,152 KiB provider before the parked 16 KiB suffix and Finish");
    twfRequire(lineQueuedCost(f.owner_line, kWireOutputUpstream).bytes == kLastInput &&
                   lineQueuedCost(f.owner_line, kWireOutputUpstream).charge == charge &&
                   (! rebound || bufferbudgetGetUsage(&budget).charge == charge),
               "parked suffix mischarged or Finish consumed Payload space");
    writerCredit(0, kSpareCredit);
    twfRequire(! writer.body && ! writer.grants, "connection credit bypassed the closed stream window");
    if (mode == kPartialWindow)
        twfRequire(! wireReaderHeld(), "HTTP stalled its own control reader while waiting for stream credit");

    if (mode == kErrorConnection)
    {
        const uint8_t failure[] = {0,
                                   0,
                                   8,
                                   NGHTTP2_GOAWAY,
                                   0,
                                   0,
                                   0,
                                   0,
                                   0,
                                   0,
                                   0,
                                   0,
                                   kWireOutputUpstream ? 1 : 0,
                                   0,
                                   0,
                                   0,
                                   NGHTTP2_PROTOCOL_ERROR};
        receiveBytes(failure, sizeof(failure));
        settleWriter();
        twfRequire(! lineIsAlive(f.line) && f.line->aborting && writer.canceled == 1 && ! writer.grants &&
                       ! writer.finish_entries && ! writer.finishes && ! writer.ends && ! writer.body &&
                       ! lineQueuedCost(f.line, kWireOutputUpstream).charge,
                   "error GOAWAY failed to abort a live writer with a parked input");
        closeWriter();
        bufferbudgetAssertEmpty(&budget);
        return;
    }

    if (mode == kHeldWire)
        wireGate(true);
    const bool partial = mode == kPartialWindow || terminal;
    bool       hold_reversal = mode == kBlockedReversal;
#ifdef WW_TEST_HTTP_TLS
    secure.armed = secure.enabled && ! secure.park_wire;
    hold_reversal |= secure.park_wire;
#endif
    /* Hold the wire after HTTP queues its reply to the credit update.
     * The queued reversal cannot enter the transport before this root returns. */
    if (hold_reversal)
        wloopEnterOperation();
    writerCredit(1, partial ? kPartialCredit : kSpareCredit);
    if (hold_reversal)
    {
        /* A pending Finish makes the credit update queue at HTTP too.
         * Its queued control runs after that update and before the reply. */
        if (closing)
        {
            writer.wire->fnEstD = holdReversal;
            tunnelDownstreamEst(writer.wire, f.line);
        }
        else
            wireGate(true);
        wloopLeaveOperation(f.env.loop);
    }
#ifdef WW_TEST_HTTP_TLS
    if (secure.enabled)
    {
        if (! secure.park_wire)
            checkTcpPressure();
        requireWireParked();
        twfRequire(! writer.grants && ! writer.body && tunnelInputGated(writer.wire, f.line, kWireOutputUpstream) &&
                       tunnelInputGated(secure.peer.tls, f.line, kWireOutputUpstream) &&
                       tunnelReceiverPayloadPending(f.http, f.line, kWireOutputUpstream),
                   "TLS or HTTP released input before the encrypted short write completed");
        if (secure.park_wire)
        {
            /* A shaped writer retains its encrypted record until the
             * wire opens. Direct output hands the record to WW. */
            twfRequire(tunnelRetryPending(secure.peer.tls, f.line, kWireOutputUpstream) &&
                           tunnelReceiverPayloadPending(writer.wire, f.line, kWireOutputUpstream) == ! secure.shaped,
                       "TLS lost the pending writer or held the ciphertext at the wrong hop");
            wireGate(false);
        }
        else
        {
            tcp_adapter_t *adapter = lineGetState(f.line, writer.wire);
            twfRequire(secure.short_writes == 1 && secure.pending &&
                           wioGetWriteBufSize(adapter->io) == secure.pending && wioGetWriteCharge(adapter->io),
                       "TCP lost the WIO suffix or its charge across the TLS hold");
            eventfd_t counter;
            twfRequire(eventfd_read(secure.fd, &counter) == 0 && counter == UINT64_MAX - 1 &&
                           wloopProcessEvents(f.env.loop, 0) >= 0 && ! secure.pending,
                       "a writable TCP socket did not release its suffix");
        }
    }
#endif
    if (mode == kHeldWire || mode == kBlockedReversal)
    {
        requireWireParked();
        twfRequire(! writer.grants && ! writer.body &&
                       tunnelReceiverPayloadPending(writer.wire, f.line, kWireOutputUpstream) ==
                           (mode == kBlockedReversal),
                   "held or occupied wire gate changed the input order");
        wireGate(false);
    }
    if (mode == kYieldedPause)
    {
        twfRequire(tunnelDispatchHasRunnableEntries(f.line), "wire pressure test failed to force a yield");
        requireWireParked();
        twfRequire(writer.data_frames == 1 && ! writer.grants, "another span passed a held wire");
        wireSignal(false);
    }
    settleWriter();
    if (partial)
    {
        twfRequire(writer.body == kPartialCredit && h2DataPendingBytes(&state()->h2_data) == 256U * 1024 &&
                       ! writer.grants && (writer.closing || producerHeld()) && ! writer.finish_entries,
                   "HTTP reopened at the low-water boundary or could not send with parked input");
        writerCredit(1, 1);
        settleWriter();
        twfRequire(writer.grants == 1 && writer.delivered == 1 && writer.finish_entries == (unsigned) closing &&
                       h2DataPendingBytes(&state()->h2_data) == 256U * 1024 - 1 + kLastInput &&
                       (lineIsAlive(f.owner_line) ? ! tunnelInputGated(f.http, f.owner_line, kWireOutputUpstream)
                                                  : retain_carrier && closing),
                   "one byte below low water did not replay the suffix before release or Finish");
        if (closing)
        {
#ifdef TEST_HTTP_CLIENT
            if (retain_carrier)
                twfRequire(! lineIsAlive(f.owner_line) && ! lineHasCloseDeadline(f.line) &&
                               closeDrainIsActive(&state()->detached_upload),
                           "detached upload lost its independent deadline");
            else
#endif
                twfRequire(tunnelFinishIsDeferred(f.http, f.line) && twfCloseDeadlineMS(f.line) == deadline,
                           "unfinished upload did not retain the first closing deadline");
        }
        writerCredit(1, kSpareCredit);
        settleWriter();
    }
    if (terminal)
        checkTerminalPiece(mode, deadline);
    if (! terminal || mode == kTerminalPiece)
    {
        twfRequire(writer.grants == 1 && writer.delivered == 1 && ! writer.canceled && writer.body == kTotalBytes &&
                       writer.ends == (unsigned) closing &&
                       writer.finishes == (unsigned) (closing && ! retain_carrier) &&
                       writer.finish_entries == (unsigned) closing && (closing || ! producerHeld()) &&
                       lineIsAlive(f.line) == (! closing || retain_carrier) && ! writer.remaining && ! writer.partial,
                   "HTTP lost or repeated application bytes, producer release or terminal delivery");
    }
    if (mode == kPartialWindow)
    {
        twfRequire((! lineIsAlive(f.line) && closing) || wireReaderHeld() == ! closing,
                   "HTTP lost a live read hold or revived a departed consumer's hold");
        if (! closing)
        {
            signalReadPressure(false);
            settleWriter();
            twfRequire(! wireReaderHeld(), "HTTP kept the wire paused after a read hold cleared");
        }
    }
#ifdef TEST_HTTP_CLIENT
    if (retain_carrier)
        twfRequire(! lineHasCloseDeadline(f.line) && ! closeDrainIsActive(&state()->detached_upload),
                   "completed stay-alive session retained a closing deadline");
#endif
    closeWriter();
    bufferbudgetAssertEmpty(&budget);
}

static void directOutputTurns(writer_mode_t mode)
{
    twfSetCase("HTTP/2 inline output yields by span and retains a split handoff through cancellation");
    prepareHttp2(mode == kOpenWire, false, kTwfDefaultSmallBufferSize);
    writerCredit(0, kSpareCredit);
    writerCredit(1, kSpareCredit);
    settleWriter();
    installWriter(mode, false);
    /* Open the server response before measuring a fresh DATA turn. */
#ifndef TEST_HTTP_CLIENT
    twfRequire(httpserverTransportSubmitHttp2ResponseHeaders(f.http, f.line, state(), false),
               "could not prepare server response headers");
#endif
    wloopEnterOperation();
    producerWrite(outputPayload(0, kInitialBytes));
    // Queued deliveries cannot run until this operation returns.
    if (mode == kOpenWire)
        twfRequire(writer.data_frames == kHttpOutputQuantum && writer.body < kInitialBytes &&
                       state()->h2_output.waiting,
                   "inline writer did not yield at its span allowance");
    else
        twfRequire(writer.gate && writer.data_frames == 1 && writer.remaining &&
                       tunnelReceiverPayloadPending(writer.wire, f.line, kWireOutputUpstream),
                   "the first split piece did not arrive inline and leave its suffix queued");
    wloopLeaveOperation(f.env.loop);
    if (mode != kOpenWire)
    {
        requireWireParked();
        twfRequire(writer.gate && writer.data_frames == 1 && writer.remaining &&
                       tunnelReceiverPayloadPending(writer.wire, f.line, kWireOutputUpstream),
                   "writer moved to the next span on a temporary zero settlement");
        /* Retire the receiver with the remainder still queued. The
         * failed handoff must abort HTTP before it submits another span. */
        if (mode == kRefusePiece)
            tunnelCloseFrom(writer.wire, f.line);
        else
            wireGate(false);
    }
    settleWriter();
    if (mode == kRefusePiece)
        twfRequire(! lineIsAlive(f.line) && f.line->aborting && ! writer.finishes && ! writer.ends &&
                       writer.data_frames == 1 && ! lineQueuedCost(f.line, kWireOutputUpstream).charge,
                   "a failed later wire piece emitted another frame or kept a reservation");
    else
        twfRequire(writer.body == kInitialBytes && ! writer.remaining && ! writer.ends && ! state()->h2_output.waiting,
                   "HTTP did not continue after a quantitative yield or wire release");
    closeWriter();
}

static input_result_t closeOnControl(tunnel_t *wire, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    inspectWirePiece(wire, line, buf);
    tunnelCloseFrom(wire, line);
    return kInputReady;
}

static void blockedWireLeaves(bool queued, bool close_on_write)
{
    twfSetCase("HTTP/2 releases the body consumer on loss of a blocked wire");
    prepareHttp2(true, false, kTwfDefaultSmallBufferSize);
    installWriter(kHeldWire, false);
    /* A PING reply needs a wire writer without creating any DATA debt. */
    wireGate(true);
    const uint8_t ping[17] = {0, 0, 8, NGHTTP2_PING};
    receiveBytes(ping, sizeof(ping));
    settleWriter();
    twfRequire(producerHeld() && tunnelRetryPending(f.http, f.line, kWireOutputUpstream),
               "blocked control output did not hold the producer");
    const tunnel_payload_delivery_t grant = {.context = &writer, .commit = grantLast, .settle = settleLast};
    twfRequire(tunnelSubmitPayload(writer.producer, f.line, kWireOutputUpstream, outputPayload(0, 1), NULL, &grant) ==
                   kTunnelPayloadQueued,
               "late output did not park at HTTP");

    tunnelHoldInput(writer.producer, f.line, ! kWireOutputUpstream);
    uint8_t data[] = {0, 0, 1, NGHTTP2_DATA, queued ? 0 : NGHTTP2_FLAG_END_STREAM, 0, 0, 0, 1, pattern(0)};
    receiveBytes(data, sizeof(data));
    if (queued)
    {
        data[4] = NGHTTP2_FLAG_END_STREAM;
        data[9] = pattern(1);
        receiveBytes(data, sizeof(data));
    }
    twfRequire(state()->receive.held && tunnelReceiverPayloadPending(f.http, f.line, ! kWireOutputUpstream) == queued,
               "HTTP/2 receive cursor or queued DATA did not park behind the producer");
    if (close_on_write)
    {
        if (kWireOutputUpstream)
            writer.wire->fnPayloadU = closeOnControl;
        else
            writer.wire->fnPayloadD = closeOnControl;
        wireGate(false);
    }
    else
        tunnelCloseFrom(writer.wire, f.line);
    settleWriter();
    twfRequire(! producerHeld(), "lost wire left the producer paused");
    /* A last reply can already be waiting in the producer. */
    producerWrite(outputPayload(0, 1));
    tunnelReleaseInput(writer.producer, f.line, ! kWireOutputUpstream);
    settleWriter();
    twfRequire(f.delivered == 1U + queued && writer.pieces == (unsigned) close_on_write && writer.canceled == 1 &&
                   ! writer.grants && ! lineIsAlive(f.line) && ! f.line->aborting &&
                   f.trace.prev_finish + f.trace.next_finish == 1,
               "lost wire left DATA or Finish waiting on a stale producer hold");
    closeWriter();
}

static void http2DispatchCases(void)
{
    blockedWireLeaves(true, false);
    blockedWireLeaves(false, false);
    blockedWireLeaves(true, true);
    for (unsigned closing = 0; closing < 2; ++closing)
    {
        creditWithParkedInput(kOpenWire, closing, false);
        creditWithParkedInput(kOpenWire, closing, true);
        creditWithParkedInput(kErrorConnection, closing, false);
        creditWithParkedInput(kPartialWindow, closing, false);
        creditWithParkedInput(kHeldWire, closing, false);
        creditWithParkedInput(kBlockedReversal, closing, false);
        creditWithParkedInput(kYieldedPause, closing, false);
    }
    creditWithParkedInput(kPauseAfterEnd, true, false);
    for (writer_mode_t mode = kTerminalPiece; mode <= kStopTerminal; ++mode)
        creditWithParkedInput(mode, true, false);
#ifdef WW_TEST_HTTP_TLS
    for (unsigned shaped = 0; shaped < 2; ++shaped)
        for (unsigned park = 0; park < 2; ++park)
            for (unsigned closing = 0; closing < 2; ++closing)
            {
                secure.enabled = true;
                secure.shaped  = shaped;
                secure.park_wire = park;
                creditWithParkedInput(kOpenWire, closing, false);
            }
#endif
#ifdef TEST_HTTP_CLIENT
    retain_carrier = true;
    creditWithParkedInput(kPauseAfterEnd, true, false);
    for (unsigned closing = 0; closing < 2; ++closing)
    {
        creditWithParkedInput(kOpenWire, closing, false);
        creditWithParkedInput(kPartialWindow, closing, false);
        creditWithParkedInput(kHeldWire, closing, false);
    }
    retain_carrier = false;
#endif
    directOutputTurns(kOpenWire);
    directOutputTurns(kInlinePieces);
    directOutputTurns(kRefusePiece);
}
