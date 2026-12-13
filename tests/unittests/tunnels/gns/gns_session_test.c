/* CTest: waterwall.gns_session_unit.
 * Two GNS sessions, a client and a server, joined by a wire that the test owns: every datagram one session emits
 * is handed to the other, unless the test holds or loses it. Everything runs on the test's thread as worker 0,
 * except GameNetworkingSockets' own service thread. Covered: the handshake and the server's promotion, verified
 * transfer in both directions, reentrant admission, the send hold and its release, whole-write admission at the
 * native bounds, reordered ACKs, ACK deadlines at connection and after idle, a carrier queue that refuses,
 * graceful close with data in flight from either side, the drain and connect deadlines, abort and quiesce.
 * The library runs in real time, and the cases wait with deadlines. */

#include "GnsCommon/engine.h"
#include "GnsCommon/port.h"
#include "GnsCommon/session.h"

#include "gns_runtime.h"

#ifdef GNS_SESSION_TEST_WRAP
static unsigned timer_resets;

bool __real_wtimerReset(wtimer_t *timer, uint32_t timeout_ms);
bool __wrap_wtimerReset(wtimer_t *timer, uint32_t timeout_ms);
bool __wrap_wtimerReset(wtimer_t *timer, uint32_t timeout_ms)
{
    ++timer_resets;
    return __real_wtimerReset(timer, timeout_ms);
}
#endif

enum
{
    kWireSlots = 8192,
    kChunk     = 16384,
};

typedef struct end_s
{
    gns_session_t       *session;
    struct end_s        *other;
    quiescence_gate_t    port_admission;
    sbuf_t              *wire[kWireSlots]; /* datagrams this end emitted that the other end has not been given */
    size_t               wire_count;
    uint64_t             emitted;
    size_t               sent;     /* stream bytes this end gave to its session */
    size_t               received; /* stream bytes this end got, all checked against the other end's pattern */
    uint8_t              seed;
    int                  connected_calls;
    int                  pressure_calls;
    size_t               payload_calls;
    bool                 pressured;
    bool                 terminal;
    gns_session_result_t result;
    bool                 hold; /* keep what this end emits instead of delivering it */
    bool                 lose; /* drop what this end emits */
    bool                 echo; /* send every received byte back from inside the payload callback */
    sbuf_t              *send_from_payload;
} end_t;

typedef struct pair_s
{
    end_t client;
    end_t server;
} pair_t;

static uint8_t patternByte(size_t offset, uint8_t seed)
{
    return (uint8_t) (offset * 31U + (offset >> 8U) + (offset >> 16U) + seed);
}

static void endEmit(void *user, sbuf_t *packet)
{
    end_t *end = user;
    ++end->emitted;
    if (end->lose || end->wire_count == kWireSlots)
    {
        bufferpoolReuseBuffer(getWorkerBufferPool(0), packet);
        return;
    }
    end->wire[end->wire_count++] = packet;
}

static void endPayload(void *user, sbuf_t *payload)
{
    end_t         *end   = user;
    const uint8_t *bytes = sbufGetRawPtr(payload);
    const size_t   size  = sbufGetLength(payload);
    for (size_t i = 0; i < size; ++i)
    {
        gnsRequire(bytes[i] == patternByte(end->received + i, end->other->seed),
                   "received bytes differ from the bytes that were sent");
    }
    end->received += size;
    ++end->payload_calls;
    if (end->send_from_payload != NULL)
    {
        sbuf_t *reply          = end->send_from_payload;
        end->send_from_payload = NULL;
        end->sent += sbufGetLength(reply);
        gnsSessionSend(end->session, reply);
    }
    if (end->echo)
    {
        /* A call from inside a callback: the session queues it behind the call that is driving. */
        gnsSessionSend(end->session, payload);
        return;
    }
    bufferpoolReuseBuffer(getWorkerBufferPool(0), payload);
}

static void endConnected(void *user)
{
    ++((end_t *) user)->connected_calls;
}

static void endPressure(void *user, bool paused)
{
    end_t *end = user;
    gnsRequire(gnsSessionIsPressured(end->session) == paused, "the hold was not published before its callback");
    end->pressured = paused;
    ++end->pressure_calls;
}

static void endTerminal(void *user, gns_session_result_t result)
{
    end_t *end = user;
    gnsRequire(! end->terminal, "a session ended twice");
    end->terminal = true;
    end->result   = result;
}

static void endStart(end_t *end, end_t *other, bool client, const char *settings_json, uint8_t seed)
{
    *end = (end_t) {.other = other, .seed = seed};
    quiescenceGateInit(&end->port_admission);
    gnsRequire(quiescenceGateOpen(&end->port_admission), "could not open port admission");
    gns_session_config_t config = {
        .client         = client,
        .wid            = 0,
        .pool           = getWorkerBufferPool(0),
        .loop           = getWorkerLoop(0),
        .port_admission = &end->port_admission,
    };
    cJSON *json = cJSON_Parse(settings_json);
    gnsRequire(json != NULL && gnsSettingsParse(&config.settings, json, "GnsTest"), "fixture settings were refused");
    cJSON_Delete(json);
    const gns_session_callbacks_t callbacks = {
        .emit      = endEmit,
        .payload   = endPayload,
        .connected = endConnected,
        .pressure  = endPressure,
        .terminal  = endTerminal,
    };
    end->session = gnsSessionCreate(&config, &callbacks, end);
    gnsRequire(end->session != NULL, "a session was not created");
    gnsSessionStart(end->session);
}

static void endStop(end_t *end)
{
    if (! end->terminal)
    {
        gnsSessionAbort(end->session, kGnsSessionAborted);
    }
    gnsSessionRelease(end->session);
    if (end->send_from_payload != NULL)
    {
        bufferpoolReuseBuffer(getWorkerBufferPool(0), end->send_from_payload);
    }
    for (size_t i = 0; i < end->wire_count; ++i)
    {
        bufferpoolReuseBuffer(getWorkerBufferPool(0), end->wire[i]);
    }
    end->wire_count = 0;
}

/* Gives the other end what this end emitted, in order. */
static void endDeliver(end_t *end)
{
    if (end->hold)
    {
        return;
    }
    const size_t count = end->wire_count;
    sbuf_t      *batch[kWireSlots];
    memoryCopy(batch, end->wire, count * sizeof(batch[0]));
    end->wire_count = 0;
    for (size_t i = 0; i < count; ++i)
    {
        gnsSessionInput(end->other->session, batch[i]);
    }
}

static void pairStep(pair_t *pair)
{
    gnsTestStep();
    endDeliver(&pair->client);
    endDeliver(&pair->server);
}

#define pairUntil(pair, condition, message)                                                                            \
    do                                                                                                                 \
    {                                                                                                                  \
        const uint64_t pair_deadline = gnsTestNowMs() + kGnsTestDeadlineMs;                                            \
        while (! (condition))                                                                                          \
        {                                                                                                              \
            gnsRequire(gnsTestNowMs() < pair_deadline, message);                                                       \
            pairStep(pair);                                                                                            \
            wwSleepMS(1);                                                                                              \
        }                                                                                                              \
    } while (0)

static void pairStart(pair_t *pair, const char *client_settings, const char *server_settings)
{
    endStart(&pair->client, &pair->server, true, client_settings, 7);
    endStart(&pair->server, &pair->client, false, server_settings, 91);
}

static void pairStop(pair_t *pair)
{
    endStop(&pair->client);
    endStop(&pair->server);
    /* Wakes that were on their way to the sessions find them gone. */
    for (int i = 0; i < 5; ++i)
    {
        gnsTestStep();
    }
}

static void pairConnect(pair_t *pair)
{
    pairUntil(pair,
              gnsSessionIsConnected(pair->client.session) && gnsSessionIsConnected(pair->server.session),
              "the handshake did not finish");
    gnsRequire(pair->server.connected_calls == 1 && pair->client.connected_calls == 1,
               "the end of the handshake was not reported exactly once");
}

static sbuf_t *endMakePayload(const end_t *end, size_t size, size_t capacity)
{
    sbuf_t *buffer = bufferpoolGetBestFit(getWorkerBufferPool(0), capacity, 0);
    sbufSetLength(buffer, size);
    uint8_t *bytes = sbufGetMutablePtr(buffer);
    for (size_t i = 0; i < size; ++i)
    {
        bytes[i] = patternByte(end->sent + i, end->seed);
    }
    return buffer;
}

static void endSendOne(end_t *end, size_t size)
{
    sbuf_t *buffer = endMakePayload(end, size, size);
    end->sent += size;
    gnsSessionSend(end->session, buffer);
}

/* Hands size bytes of this end's pattern to its session, in chunks. */
static void endSend(end_t *end, size_t size)
{
    while (size > 0 && ! end->terminal)
    {
        const size_t chunk = min(size, (size_t) kChunk);
        endSendOne(end, chunk);
        size -= chunk;
    }
}

/* Sends as a node does: it stops while the session holds it. GNS itself has no flow control. */
static void pairTransfer(pair_t *pair, end_t *from, size_t size)
{
    const size_t   target   = from->sent + size;
    const uint64_t deadline = gnsTestNowMs() + kGnsTestDeadlineMs;
    while (from->other->received < target)
    {
        gnsRequire(gnsTestNowMs() < deadline, "the transfer stopped");
        if (from->sent < target && ! gnsSessionIsPressured(from->session))
        {
            endSend(from, min(target - from->sent, (size_t) kChunk));
        }
        else
        {
            wwSleepMS(1);
        }
        pairStep(pair);
        gnsRequire(! from->terminal && ! from->other->terminal, "a session ended during a transfer");
    }
}

static const char kFast[]            = "{\"send-rate\":20000000}";
static const char kShortAckTimeout[] = "{\"send-rate\":20000000,\"no-recv-timeout-ms\":600}";
/* A liveness timeout that never comes. For the cases that keep one direction of the wire closed for as long as a
 * slow build needs, and for the close cases: a close notice that does not arrive must fail the case at its
 * deadline, not pass as a peer that timed out. */
static const char kPatient[] = "{\"send-rate\":20000000,\"no-recv-timeout-ms\":600000}";

static void caseTransferAndClose(void)
{
    pair_t pair;
    pairStart(&pair, kPatient, kPatient);
    pairConnect(&pair);
    pairTransfer(&pair, &pair.client, 512 * 1024);
    pairTransfer(&pair, &pair.server, 512 * 1024);

    /* The client finishes with its last bytes still on their way. They arrive before the server sees the close. */
    endSend(&pair.client, 96 * 1024);
    gnsSessionAppFinish(pair.client.session);
    pairUntil(&pair, pair.server.terminal, "the server never saw the client's close");
    gnsRequire(pair.server.result == kGnsSessionPeerClosed, "a peer's close was reported as something else");
    gnsRequire(pair.server.received == pair.client.sent, "bytes that were accepted before the close were lost");
    /* The closing side keeps its endpoint for a moment, to answer what was on its way, and then ends. */
    pairUntil(&pair, pair.client.terminal, "the client's close never finished");
    gnsRequire(pair.client.result == kGnsSessionClosed, "a finished local close was reported as something else");
    pairStop(&pair);
}

static void caseServerCloses(void)
{
    pair_t pair;
    pairStart(&pair, kPatient, kPatient);
    pairConnect(&pair);
    endSend(&pair.server, 200 * 1024);
    gnsSessionAppFinish(pair.server.session);
    pairUntil(&pair, pair.client.terminal, "the client never saw the server's close");
    gnsRequire(pair.client.result == kGnsSessionPeerClosed && pair.client.received == pair.server.sent,
               "the server's last bytes did not arrive before its close");
    pairUntil(&pair, pair.server.terminal, "the server's close never finished");
    gnsRequire(pair.server.result == kGnsSessionClosed, "a finished local close was reported as something else");
    pairStop(&pair);
}

static void caseEcho(void)
{
    pair_t pair;
    pairStart(&pair, "{\"send-rate\":20000000,\"nagle-time-us\":0}", "{\"send-rate\":20000000,\"nagle-time-us\":1000}");
    pairConnect(&pair);
    pair.server.echo = true;
    pair.server.seed = pair.client.seed; /* the server repeats the client's bytes */
    for (int i = 0; i < 16; ++i)
    {
        endSend(&pair.client, kChunk);
        pairUntil(&pair, pair.client.received == pair.client.sent, "the echo did not come back");
    }
    gnsRequire(pair.server.received == pair.client.sent, "the server did not get what it echoed");
    pairStop(&pair);
}

static const char kLargeWrites[] =
    "{\"send-rate\":20000000,\"send-buffer-limit\":4194304,\"no-recv-timeout-ms\":600000}";

static void caseLargeDirectWrite(void)
{
    pair_t pair;
    pairStart(&pair, kLargeWrites, kPatient);
    pairConnect(&pair);
    endSendOne(&pair.client, 3 * 1024 * 1024);
    gnsRequire(! pair.client.terminal, "a direct write was charged to nested input");
    pairUntil(&pair, pair.server.received == pair.client.sent, "the single large write did not arrive");
    pairStop(&pair);
}

static void caseNestedWriteLimit(void)
{
    const size_t payload_limit    = 2 * 1024 * 1024;
    const size_t allocation_limit = 8 * 1024 * 1024;
    pair_t       pair;
    pairStart(&pair, kPatient, kLargeWrites);
    pairConnect(&pair);
    pair.server.send_from_payload = endMakePayload(&pair.server, 3 * 1024 * 1024, 3 * 1024 * 1024);
    gnsRequire(sbufGetLength(pair.server.send_from_payload) > payload_limit &&
                   sbufGetAllocationCharge(pair.server.send_from_payload) < allocation_limit,
               "the large nested write must isolate the payload-byte limit");
    endSendOne(&pair.client, 1);
    pairUntil(&pair, pair.server.terminal, "a reentrant write above the nested byte limit was accepted");
    gnsRequire(pair.server.result == kGnsSessionCapacityFailure &&
                   gnsSessionOutstandingMessages(pair.server.session) == 0,
               "the nested byte refusal allowed a prefix into GNS");
    pairStop(&pair);

    pairStart(&pair, kPatient, kLargeWrites);
    pairConnect(&pair);
    pair.server.send_from_payload = endMakePayload(&pair.server, 1, allocation_limit);
    gnsRequire(sbufGetAllocationCharge(pair.server.send_from_payload) > allocation_limit,
               "the tiny nested write must exceed the allocation charge limit");
    endSendOne(&pair.client, 1);
    pairUntil(&pair, pair.server.terminal, "a reentrant write above the nested allocation charge was accepted");
    gnsRequire(pair.server.result == kGnsSessionCapacityFailure &&
                   gnsSessionOutstandingMessages(pair.server.session) == 0,
               "the nested allocation refusal allowed a prefix into GNS");
    pairStop(&pair);
}

/* While the peer acknowledges nothing, the producer is held above send-buffer-limit and released at half of it. */
static void casePressure(void)
{
    /* At this rate the limit's worth of bytes takes a second to leave, so the peer acknowledges it in small
     * steps. */
    static const char settings[] = "{\"send-rate\":65536,\"send-buffer-limit\":65536}";
    pair_t            pair;
    pairStart(&pair, settings, settings);
    pairConnect(&pair);
    pair.client.hold = true;
    endSend(&pair.client, 3 * kChunk);
    pairStep(&pair);
    gnsRequire(! pair.client.pressured, "the producer was held below the limit");
    /* GNS counts a few framing bytes with every message, so the fourth chunk is the one that crosses 65,536. */
    endSend(&pair.client, kChunk);
    pairUntil(&pair, pair.client.pressured, "the producer was not held above the limit");
    gnsRequire(gnsSessionOutstandingBytes(pair.client.session) > 65536, "the hold came without the bytes behind it");
    gnsRequire(! pair.client.terminal, "a payload below the hard cap ended the session");

    /* The wire opens. The unacknowledged bytes fall a few datagrams at a time, and the hold has to last through
     * every reading above half of the limit. */
    pair.client.hold        = false;
    const uint64_t deadline = gnsTestNowMs() + kGnsTestDeadlineMs;
    while (pair.client.pressured)
    {
        gnsRequire(gnsTestNowMs() < deadline, "the producer was not released after the peer acknowledged");
        pairStep(&pair);
        gnsRequire(pair.client.pressured || gnsSessionOutstandingBytes(pair.client.session) <= 32768,
                   "the hold was released above half the limit");
        wwSleepMS(1);
    }
    gnsRequire(pair.client.pressure_calls == 2, "the hold changed more often than it had to");
    pairUntil(&pair, pair.server.received == pair.client.sent, "held bytes did not arrive after the release");
    pairStop(&pair);
}

/* A producer that ignores the hold is stopped at twice the limit, and only that session ends. */
static void caseHardCap(void)
{
    static const char settings[] = "{\"send-rate\":20000000,\"send-buffer-limit\":65536}";
    pair_t            pair;
    pairStart(&pair, settings, settings);
    pairConnect(&pair);
    pair.client.hold = true;
    endSend(&pair.client, 7 * kChunk);
    gnsRequire(! pair.client.terminal, "a payload below the cap was refused");
    /* A payload that is offered below the cap is taken whole, also when it ends above it. */
    endSend(&pair.client, kChunk);
    gnsRequire(! pair.client.terminal, "a payload that was offered below the cap was refused");
    gnsRequire(gnsSessionOutstandingBytes(pair.client.session) > 131072, "the cap was not reached");
    endSend(&pair.client, 1);
    gnsRequire(pair.client.terminal && pair.client.result == kGnsSessionCapacityFailure,
               "a payload above the cap did not end the session");
    pairStop(&pair);
}

/* GNS ends the process when one connection has 65,535 unacknowledged segments. A peer that acknowledges nothing
 * while small payloads trickle is how a connection would get there. The session holds the producer at 4,096
 * unacknowledged messages and refuses at 8,192, long before that. */
static void caseMessageLimit(void)
{
    for (int slots = 0; slots <= 1; ++slots)
    {
        pair_t pair;
        pairStart(&pair, kPatient, kPatient);
        pairConnect(&pair);
        pair.client.lose = true;
        for (int i = 0; i < kGnsMessagesHold; ++i)
        {
            endSendOne(&pair.client, 1);
        }
        gnsRequire(pair.client.pressured, "thousands of unacknowledged messages did not hold the producer");
        gnsRequire(gnsSessionOutstandingBytes(pair.client.session) < 65536, "the hold was not the message limit's");
        const size_t messages = kGnsMessagesHardLimit - slots;
        for (size_t i = kGnsMessagesHold; i < messages; ++i)
        {
            endSendOne(&pair.client, 1);
        }
        gnsRequire(! pair.client.terminal, "messages within the hard limit ended the session");
        gnsRequire(gnsSessionOutstandingMessages(pair.client.session) == messages,
                   "outstanding messages were not counted one by one");
        const uint64_t outstanding = gnsSessionOutstandingBytes(pair.client.session);
        endSendOne(&pair.client, slots == 0 ? 1 : kGnsMessageBytesMaximum + 1);
        gnsRequire(pair.client.terminal && pair.client.result == kGnsSessionCapacityFailure,
                   "a write that needed more than the remaining message slots was accepted");
        gnsRequire(gnsSessionOutstandingMessages(pair.client.session) == messages &&
                       gnsSessionOutstandingBytes(pair.client.session) == outstanding,
                   "message limit refusal submitted a prefix of the write");
        pairStop(&pair);
    }
}

/* When the peer acknowledges, the messages leave the count again and the producer is released. */
static void caseMessagesAcknowledged(void)
{
    pair_t pair;
    pairStart(&pair, kPatient, kPatient);
    pairConnect(&pair);
    pair.client.hold = true;
#ifdef GNS_SESSION_TEST_WRAP
    timer_resets = 0;
#endif
    for (int i = 0; i < kGnsMessagesHold; ++i)
    {
        endSend(&pair.client, 1);
    }
#ifdef GNS_SESSION_TEST_WRAP
    TEST_EQUAL_UINT(TEST_FAILURE_EXIT, timer_resets, 0, "a burst postponed an already scheduled wakeup");
#endif
    pairUntil(&pair, pair.client.pressured, "thousands of unacknowledged messages did not hold the producer");
    pair.client.hold = false;
    pairUntil(&pair, ! pair.client.pressured, "acknowledged messages did not release the producer");
    pairUntil(
        &pair, gnsSessionOutstandingMessages(pair.client.session) == 0, "acknowledged messages stayed in the count");
    gnsRequire(pair.server.received == kGnsMessagesHold, "small messages were lost");
    pairStop(&pair);
}

/* Each selected message fits one data datagram. Smaller control datagrams can wait in the fixture wire. */
static sbuf_t *endTakeDataPacket(end_t *end, size_t payload_bytes)
{
    for (size_t i = 0; i < end->wire_count; ++i)
    {
        sbuf_t *packet = end->wire[i];
        if (sbufGetLength(packet) > payload_bytes)
        {
            --end->wire_count;
            memmove(end->wire + i, end->wire + i + 1, (end->wire_count - i) * sizeof(packet));
            return packet;
        }
    }
    return NULL;
}

static void caseReorderedAcknowledgements(void)
{
    static const char settings[] = "{\"send-rate\":20000000,\"send-buffer-limit\":4096,\"no-recv-timeout-ms\":600000}";
    pair_t            pair;
    pairStart(&pair, settings, kPatient);
    pairConnect(&pair);
    pair.client.hold = true;

    sbuf_t *first  = NULL;
    sbuf_t *second = NULL;
    sbuf_t *later  = NULL;
    endSendOne(&pair.client, 181);
    pairUntil(&pair, (first = endTakeDataPacket(&pair.client, 181)) != NULL, "the first message did not emit");
    endSendOne(&pair.client, 401);
    pairUntil(&pair, (second = endTakeDataPacket(&pair.client, 401)) != NULL, "the second message did not emit");
    const uint64_t gap_bytes = gnsSessionOutstandingBytes(pair.client.session);
    endSendOne(&pair.client, 1200);
    pairUntil(&pair, (later = endTakeDataPacket(&pair.client, 1200)) != NULL, "the later message did not emit");
    gnsSessionInput(pair.server.session, later);
    pairUntil(&pair,
              gnsSessionOutstandingBytes(pair.client.session) == gap_bytes,
              "the later message was not acknowledged ahead of the gap");
    gnsRequire(pair.server.received == 0 && gnsSessionOutstandingMessages(pair.client.session) >= 2,
               "an ACK past the gap allowed undelivered messages to leave the count");
    pairUntil(&pair,
              gnsSessionOutstandingMessages(pair.client.session) == 2,
              "the acknowledged later message did not release its slot");

    endSendOne(&pair.client, 8192);
    gnsRequire(pair.client.pressured, "the write across a gap did not hold the producer");
    gnsSessionInput(pair.server.session, first);
    gnsSessionInput(pair.server.session, second);
    pair.client.hold = false;
    pairUntil(&pair,
              ! pair.client.pressured && pair.server.received == pair.client.sent,
              "closing the gap did not release pressure and deliver all accepted bytes in order");
    pairUntil(&pair,
              gnsSessionOutstandingMessages(pair.client.session) == 0,
              "the native message count did not release after delivery");
    pairStop(&pair);
}

/* Exported by the external transport, also used by gns_transport_test.cc. */
void SteamNetworkingSockets_SetManualPollMode(bool enabled);

/* A single gap can hide more complete messages than fit the native receive queue. The final
 * datagram must release all of them, even if the sender has no more data to send. */
static void recoverTinyMessages(bool client_sends, const char *settings, size_t count)
{
    pair_t pair;
    pairStart(&pair, settings, settings);
    const uint64_t deadline = gnsTestNowMs() + kGnsTestDeadlineMs;
    /* Give GNS a nonzero RTT estimate so it won't immediately retry the missing datagram. */
    while (! gnsSessionIsConnected(pair.client.session) || ! gnsSessionIsConnected(pair.server.session))
    {
        gnsRequire(gnsTestNowMs() < deadline && ! pair.client.terminal && ! pair.server.terminal,
                   "the delayed handshake failed");
        wwSleepMS(50);
        pairStep(&pair);
    }
    end_t *from = client_sends ? &pair.client : &pair.server;
    end_t *to   = from->other;
    from->hold  = true;
    /* Prepare the burst before the first packet is sent. Even a heavily instrumented
     * producer should finish queuing the writes before retransmit timers start. */
    SteamNetworkingSockets_SetManualPollMode(true);
    endSendOne(from, 200);
    for (size_t i = 0; i < count; ++i)
    {
        endSendOne(from, 1);
    }
    SteamNetworkingSockets_SetManualPollMode(false);
    sbuf_t *first = NULL;
    pairUntil(&pair, (first = endTakeDataPacket(from, 200)) != NULL, "missing first data packet");
    /* Deliver this burst before admitting any ACKs. A NACK immediately schedules
     * the first packet again, so keep the retransmission on the fixture wire. */
    const uint64_t until = gnsTestNowMs() + 100;
    while (gnsTestNowMs() < until)
    {
        gnsTestStep();
        wwSleepMS(1);
    }
    from->hold = false;
    endDeliver(from);
    from->hold = true;
    pairUntil(&pair,
              from->terminal || to->terminal || gnsSessionOutstandingBytes(from->session) <= kGnsPacketSizeMaximum,
              "later messages were not acknowledged");
    gnsRequire(! from->terminal && ! to->terminal, "a session ended before the gap closed");
    gnsRequire(to->received == 0, "data arrived before the gap closed");
    gnsSessionInput(to->session, first);
    gnsRequire(to->received == from->sent, "filling the gap stranded complete messages behind the native queue limit");
    const size_t batches = 1 + count / kGnsEngineReceiveBatch;
    TEST_EQUAL_SIZE(TEST_FAILURE_EXIT, to->payload_calls, batches, "small messages used separate stream buffers");
    from->hold = false;
    gnsSessionAppFinish(from->session);
    pairUntil(&pair, to->terminal, "the peer never saw close after filling the gap");
    gnsRequire(to->result == kGnsSessionPeerClosed && to->received == from->sent, "incorrect delivery at close");
    pairStop(&pair);
}

static void caseRecoveredBurst(void)
{
    recoverTinyMessages(true, "{}", 4800);
    recoverTinyMessages(false, "{\"receive-buffer-limit\":131072}", 1200);
}

/* The framed-byte budget includes the reliable message headers. */
static void caseWindowLimit(void)
{
    static const char settings[] =
        "{\"send-mtu\":228,\"send-rate\":20000000,\"send-buffer-limit\":134217728,\"no-recv-timeout-ms\":600000}";
    const size_t window = 1600000;
    pair_t       pair;
    pairStart(&pair, settings, kPatient);
    pairConnect(&pair);
    pair.client.lose = true;
    endSendOne(&pair.client, window - 3 * 25);
    gnsRequire(! pair.client.terminal && pair.client.pressured &&
                   gnsSessionOutstandingBytes(pair.client.session) == window &&
                   gnsSessionOutstandingMessages(pair.client.session) == 25,
               "a whole write at the native framed-byte window was refused or miscounted");
    endSendOne(&pair.client, 1);
    gnsRequire(pair.client.terminal && pair.client.result == kGnsSessionCapacityFailure,
               "a payload beyond the packet window was not refused");
    pairStop(&pair);

    pairStart(&pair, settings, kPatient);
    pairConnect(&pair);
    pair.client.lose               = true;
    const size_t full_chunk_framed = kGnsMessageBytesMaximum + 3;
    endSendOne(&pair.client, window - full_chunk_framed - 3 * 24);
    gnsRequire(! pair.client.terminal &&
                   gnsSessionOutstandingBytes(pair.client.session) == window - full_chunk_framed &&
                   gnsSessionOutstandingMessages(pair.client.session) == 24,
               "the native window fixture did not leave one full chunk of room");
    endSendOne(&pair.client, kGnsMessageBytesMaximum + 1);
    gnsRequire(pair.client.terminal && pair.client.result == kGnsSessionCapacityFailure &&
                   gnsSessionOutstandingBytes(pair.client.session) == window - full_chunk_framed &&
                   gnsSessionOutstandingMessages(pair.client.session) == 24,
               "byte-window refusal submitted a prefix of the write");
    pairStop(&pair);
}

/* At the smallest MTU this write fits the byte budget but needs over 16,000 packets.
 * With no ACKs, the sequence limit must also cover retries. */
static void caseSequenceLimit(void)
{
    static const char settings[] =
        "{\"send-mtu\":228,\"send-rate\":20000000,\"carrier-queue-limit\":16384,\"no-recv-timeout-ms\":600000}";
    pair_t pair;
    pairStart(&pair, settings, kPatient);
    pairConnect(&pair);
    pair.client.lose      = true;
    const uint64_t before = pair.client.emitted;
    endSendOne(&pair.client, 640 * 1024);
    pairUntil(&pair, pair.client.terminal, "the native sequence window never stopped sending");
    const uint64_t sent = pair.client.emitted - before;
    gnsRequire(pair.client.result == kGnsSessionProtocolFailure && sent >= 12000 && sent <= 16000,
               "the native sender exceeded the sequence limit or stopped too early");
    pairStop(&pair);
}

static void caseFirstWriteAfterIdle(void)
{
    pair_t pair;
    pairStart(&pair, kShortAckTimeout, kPatient);
    pairConnect(&pair);
    /* Simulate a worker callback that spends longer than the ACK interval before its first write. */
    wwSleepMS(650);
    endSendOne(&pair.client, 1);
    /* Run any due timer before the wire can deliver the byte or its ACK. */
    gnsTestStep();
    gnsRequire(gnsSessionIsConnected(pair.client.session),
               "a first write against the stale loop clock expired before the peer could acknowledge it");
    pairUntil(&pair, pair.server.received == 1, "the first write after idle did not arrive");
    pairUntil(&pair, gnsSessionOutstandingBytes(pair.client.session) == 0, "the first write was not acknowledged");
    gnsRequire(gnsSessionIsConnected(pair.client.session), "the healthy session closed after the first write");
    pairStop(&pair);
}

static void caseQueuedDuringHandshake(void)
{
    pair_t pair;
    pairStart(&pair, kShortAckTimeout, kPatient);
    pair.client.hold = true;
    endSendOne(&pair.client, 1);
    gnsRequire(gnsSessionOutstandingMessages(pair.client.session) == 1,
               "the connecting session did not queue its write");
    const uint64_t connect_after = gnsTestNowMs() + 650;
    while (gnsTestNowMs() < connect_after)
    {
        pairStep(&pair);
        wwSleepMS(1);
    }
    gnsRequire(! pair.client.terminal && ! gnsSessionIsConnected(pair.client.session),
               "the ACK deadline ran before the connection was ready");
    pair.client.hold = false;
    pairConnect(&pair);
    pairUntil(&pair, pair.server.received == 1, "the write queued during the handshake did not arrive");
    pairUntil(&pair,
              gnsSessionOutstandingBytes(pair.client.session) == 0,
              "the write queued during the handshake was not acknowledged");
    pairStop(&pair);
}

/* The peer keeps talking while this side's packets are lost. New writes cannot extend the active ACK wait. */
static void caseUnacknowledged(void)
{
    pair_t pair;
    pairStart(&pair, kShortAckTimeout, kPatient);
    pairConnect(&pair);
    pair.client.lose = true;
    endSend(&pair.client, kChunk);
    const uint64_t deadline = gnsTestNowMs() + 3000;
    while (! pair.client.terminal)
    {
        gnsRequire(gnsTestNowMs() < deadline, "a peer that acknowledges nothing never ended the session");
        endSendOne(&pair.client, 1);
        endSend(&pair.server, 64);
        pairStep(&pair);
        wwSleepMS(1);
    }
    gnsRequire(pair.client.result == kGnsSessionPeerClosed, "a peer that acknowledges nothing was reported as else");
    gnsRequire(pair.client.received > 0, "the peer's bytes did not arrive while it acknowledged nothing");
    pairStop(&pair);
}

/* A carrier queue of four datagrams refuses what does not fit. GNS offers it again; nothing is lost. */
static void caseCarrierQueueRefuses(void)
{
    static const char settings[] = "{\"send-rate\":20000000,\"carrier-queue-limit\":4}";
    pair_t            pair;
    pairStart(&pair, settings, kFast);
    pairConnect(&pair);
    endSend(&pair.client, 256 * 1024);
    /* The worker does nothing for a while, so GNS's own thread finds the queue full. */
    wwSleepMS(200);
    pairUntil(&pair, pair.server.received == pair.client.sent, "data behind a full carrier queue did not arrive");
    gnsRequire(gnsSessionRefusedDatagrams(pair.client.session) > 0, "the carrier queue never refused a datagram");
    pairUntil(&pair, gnsSessionOutstandingBytes(pair.client.session) == 0, "retried packets were not acknowledged");
    pairUntil(
        &pair, gnsSessionOutstandingMessages(pair.client.session) == 0, "refused packets leaked message references");
    pairStop(&pair);
}

/* The peer vanishes while this side closes with data outstanding: the close ends at its fixed deadline. */
static void caseDrainTimeout(void)
{
    static const char settings[] = "{\"send-rate\":20000000,\"close-drain-timeout-ms\":400}";
    pair_t            pair;
    pairStart(&pair, settings, kFast);
    pairConnect(&pair);
    pair.client.lose = true;
    endSend(&pair.client, kChunk);
    const uint64_t before_finish = gnsTestNowMs();
    gnsSessionAppFinish(pair.client.session);
    const uint64_t close_deadline = gnsSessionCloseDeadline(pair.client.session);
    gnsRequire(close_deadline >= before_finish + 400 && close_deadline <= gnsTestNowMs() + 400,
               "the drain deadline is not the setting's");
    pairUntil(&pair, pair.client.terminal, "a close that nobody acknowledges never ended");
    gnsRequire(pair.client.result == kGnsSessionDrainTimeout, "an unconfirmed close was reported as finished");
    gnsRequire(gnsTestNowMs() >= close_deadline, "the drain ended before its deadline");
    pairStop(&pair);
}

/* Nothing answers. The server gives its carrier up, and the client's connection attempt ends. */
static void caseConnectTimeout(void)
{
    static const char settings[] = "{\"send-rate\":20000000,\"timeout-initial-ms\":400}";
    pair_t            pair;
    pairStart(&pair, settings, settings);
    pair.client.lose = true;
    pair.server.lose = true;
    pairUntil(&pair, pair.server.terminal && pair.client.terminal, "a handshake that cannot finish never ended");
    gnsRequire(pair.server.result == kGnsSessionConnectTimeout && pair.client.result == kGnsSessionConnectTimeout,
               "a handshake that did not finish was reported as something else");
    gnsRequire(pair.server.connected_calls == 0 && pair.client.connected_calls == 0,
               "a session without a peer reported a finished handshake");
    pairStop(&pair);
}

/* The peer stops answering after the handshake. GNS gives the connection up after no-recv-timeout-ms. */
static void caseSilentPeer(void)
{
    static const char settings[] = "{\"send-rate\":20000000,\"no-recv-timeout-ms\":500}";
    pair_t            pair;
    pairStart(&pair, settings, kFast);
    pairConnect(&pair);
    pair.server.lose = true;
    endSend(&pair.client, kChunk);
    pairUntil(&pair, pair.client.terminal, "a silent peer never ended the session");
    gnsRequire(pair.client.result == kGnsSessionPeerClosed, "a silent peer was reported as something else");
    pairStop(&pair);
}

static void caseAbortAndQuiesce(void)
{
    pair_t pair;
    pairStart(&pair, kFast, kFast);
    pairConnect(&pair);
    endSend(&pair.client, 4 * kChunk);
    const uint64_t emitted = pair.client.emitted;
    gnsSessionAbort(pair.client.session, kGnsSessionAborted);
    gnsRequire(pair.client.terminal && pair.client.result == kGnsSessionAborted, "an abort did not end the session");
    gnsRequire(pair.client.emitted == emitted, "an owner's abort emitted a datagram");
    gnsRequire(! gnsSessionIsAlive(pair.client.session), "an aborted session is still alive");

    /* A quiesced session takes no more work, and its application's Finish settles it at once. */
    wloopBeginQuiesce(getWorkerLoop(0));
    gnsSessionQuiesce(pair.server.session);
    gnsRequire(quiescenceGateIsActive(&pair.server.port_admission), "session quiescence closed shared port admission");
    quiescenceGateClose(&pair.server.port_admission);
    quiescenceGateWaitQuiesced(&pair.server.port_admission, quiescenceGateYieldThread, NULL);
    endSend(&pair.server, kChunk);
    gnsSessionAppFinish(pair.server.session);
    gnsRequire(pair.server.terminal && pair.server.result == kGnsSessionAborted,
               "a quiesced session did not settle on its application's Finish");
    pairStop(&pair);
}

static void runCases(void)
{
    TEST_RUN_CASE(caseTransferAndClose);
    TEST_RUN_CASE(caseServerCloses);
    TEST_RUN_CASE(caseEcho);
    TEST_RUN_CASE(caseLargeDirectWrite);
    TEST_RUN_CASE(caseNestedWriteLimit);
    TEST_RUN_CASE(casePressure);
    TEST_RUN_CASE(caseHardCap);
    TEST_RUN_CASE(caseMessageLimit);
    TEST_RUN_CASE(caseMessagesAcknowledged);
    TEST_RUN_CASE(caseReorderedAcknowledgements);
    TEST_RUN_CASE(caseRecoveredBurst);
    TEST_RUN_CASE(caseWindowLimit);
    TEST_RUN_CASE(caseSequenceLimit);
    TEST_RUN_CASE(caseFirstWriteAfterIdle);
    TEST_RUN_CASE(caseQueuedDuringHandshake);
    TEST_RUN_CASE(caseUnacknowledged);
    TEST_RUN_CASE(caseCarrierQueueRefuses);
    TEST_RUN_CASE(caseDrainTimeout);
    TEST_RUN_CASE(caseConnectTimeout);
    TEST_RUN_CASE(caseSilentPeer);
    TEST_RUN_CASE(caseAbortAndQuiesce);
}

int main(void)
{
    gnsTestRuntimeStart();
    gnsRequire(gnsRuntimeAcquire("GnsTest"), "GameNetworkingSockets did not start");
    runCases();
    gnsRuntimeRelease();
    gnsTestRuntimeStop();
    return 0;
}
