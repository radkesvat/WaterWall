/*
 * Covers: ConnectionStripeClient and ConnectionStripeServer through their real
 * constructors and public callbacks, including the server's PipeTunnel wrapper.
 * Setup: one explicit worker, two real indexed chains, and fake transport peers
 * which preserve each lane's FIFO while allowing arbitrary inter-lane delivery.
 * Client application and server transport lines are fixture-owned normal lines;
 * client transports and the server application are owned by the tested nodes.
 * Cases: settings and malformed wire input, lane counts, fragmented/reordered
 * duplex data, server-first output and immediate close, byte/frame credit,
 * Close overtaking data, transport loss, sibling Finish, quiescence,
 * synchronous Resume payload and rejection.
 * Checks: exact application bytes and callback targets, all owned lines dead,
 * cleared line state, balanced references, and complete buffer settlement.
 * Limits: no sockets, worker migration, or throughput claims; namespace
 * integration tests cover actual transports and multiple workers separately.
 * CTest: waterwall.connectionstripe_session_unit
 */
#include "ConnectionStripeClient/interface.h"
#include "ConnectionStripeCommon/stripe.h"
#include "ConnectionStripeServer/interface.h"
#include "fixtures/controlled_clock.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"
#include "fixtures/protocols/session_reader.h"
#include "fixtures/protocols/splice_source.h"
#include "fixtures/worker_shutdown.h"
#include "net/tunnel_flow_advanced.h"
#include "net/tunnel_progress.h"
#include "wloop_internal.h"

enum
{
    kMaxLanes          = 32,
    kCaptureCapacity   = 4 * 1024 * 1024,
    kTestWindow        = 1024 * 1024,
    kHighWaterBytes    = 48 * 1024,
    kTestListenerPort  = 8443,
    kTestFirstPeerPort = 45000,
};

typedef struct wire_piece_s
{
    struct wire_piece_s *next;
    size_t               length, consumed;
    bool                 finish;
    uint8_t              bytes[];
} wire_piece_t;

typedef struct wire_queue_s
{
    wire_piece_t *head, *tail;
} wire_queue_t;

typedef struct lane_s
{
    line_t      *client, *server;
    wire_queue_t upload, download;
    unsigned     client_finishes, server_finishes, server_aborts;
    size_t       upload_bytes, download_bytes;
} lane_t;

typedef struct transfer_s
{
    uint64_t bytes, records, credited;
    unsigned closes, acknowledgments;
} transfer_t;

typedef struct fixture_s
{
    twf_payload_gate_t   application_gate, backend_gate, transport_gate;
    twf_session_reader_t app_reader, backend_reader;
    twf_worker_env_t env;
    tunnel_chain_t  *client_chain, *server_chain;
    node_t           client_node, server_node, endpoint;
    tunnel_t        *client, *server_wrapper, *server;
    tunnel_t        *application, *client_transport, *server_transport, *backend;
    tunnel_t        *server_middle;
    line_t          *client_main, *server_main;
    line_t          *original_server_close;
    lane_t           lanes[kMaxLanes];
    unsigned         lane_count, expected_lanes;
    unsigned         backend_inits, app_established, app_finishes, backend_finishes;
    unsigned         app_pauses, app_resumes, backend_pauses, backend_resumes;
    unsigned         app_aborts, backend_aborts;
    uint8_t          upload[kCaptureCapacity], download[kCaptureCapacity];
    size_t           upload_length, download_length, server_first_length;
    size_t           upload_at_finish, download_at_finish;
    bool             reject_backend_init, reject_application_est, reject_backend_payload;
    bool             reject_application_payload, server_first, finish_server_first;
    bool             application_resume_payload, backend_resume_payload, finish_resume_payload;
    bool             retire_application_during_transport_finish, retire_backend_during_transport_finish;
    bool             reject_upload_output, reject_download_output;
    bool             injected_finish, server_close_active, delayed_pause;
    unsigned         wire_splice[2], wire_ordinary[2], application_splice[2];
    bool             check_transfers;
    transfer_t       transfers[2];
} fixture_t;

static fixture_t f;

static void twfReaderProgress(tunnel_t *owner, line_t *line)
{
    twfCheckReader(owner == f.application ? &f.app_reader : &f.backend_reader, owner, line);
}

#if WW_HAVE_SPLICE
static bool     splice_inputs;
static unsigned input_serial;
static bool     short_deadline;
static bool     short_setup_deadline;
static bool     alternate_ordinary;
#endif

static void sendPattern(bool upload, size_t length, uint8_t seed);

static sbuf_t *payload(const void *bytes, size_t length)
{
#if WW_HAVE_SPLICE
    if (splice_inputs && (++input_serial % 3 != 0 || ! alternate_ordinary))
    {
        /* Alternate a resident prefix plus private body with an all-pipe source.
         * These sources never borrow a destination inventory entry. */
        const size_t prefix = input_serial % 2 ? min(length, (size_t) 13) : 0;
        sbuf_t      *buf    = twfTrackAcquired(testSpliceSourceBuffer(64, (uint32_t) (length - prefix)));
        if (length != prefix)
            twfRequire(write(sbufSpliceMetadata(buf).pipefd[1], (const uint8_t *) bytes + prefix, length - prefix) ==
                           (ssize_t) (length - prefix),
                       "could not populate Stripe source pipe");
        buf->capacity = buf->initial_headroom + length - prefix;
        sbufSetLength(buf, length - prefix);
        sbufShiftLeft(buf, prefix);
        if (prefix)
            memoryCopy(sbufGetMutablePtr(buf), bytes, prefix);
        return buf;
    }
#endif
    sbuf_t *buf = bufferpoolGetBestFit(f.env.pool, length, 64);
    sbufSetLength(buf, length);
    if (length != 0)
        memoryCopyLarge(sbufGetMutablePtr(buf), bytes, length);
    return buf;
}

static lane_t *findLane(line_t *line, bool client)
{
    for (unsigned i = 0; i < f.lane_count; ++i)
        if ((client ? f.lanes[i].client : f.lanes[i].server) == line)
            return &f.lanes[i];
    twfRequire(false, "callback used an unknown transport line");
    return NULL;
}

// One lane and a one-record window let the fixture verify each cumulative
// boundary even after the application's receive callback has gone away.
static void checkTransfer(const uint8_t *frame, bool upload)
{
    const uint64_t offset = GET_BE64(frame + 8);
    const uint64_t index  = GET_BE64(frame + 16);
    transfer_t    *sent   = &f.transfers[upload];
    transfer_t    *peer   = &f.transfers[! upload];
    switch (frame[0])
    {
    case kStripeData: {
        const uint32_t length = GET_BE32(frame + 4);
        twfRequire(! sent->closes && offset == sent->bytes && index == sent->records, "DATA gap or late handoff");
        for (size_t i = 0; i < length; ++i)
            twfRequire(frame[kStripeHeaderSize + i] == (uint8_t) ((offset + i) * 137U + (upload ? 27 : 74)),
                       "wire DATA changed");
        sent->bytes += length;
        ++sent->records;
        break;
    }
    case kStripeWindow:
        twfRequire(offset == peer->bytes && index == peer->records, "WINDOW crossed a missing record");
        peer->credited = offset;
        break;
    case kStripeClose:
        twfRequire(offset == sent->bytes && index == sent->records, "wrong final CLOSE boundary");
        ++sent->closes;
        break;
    case kStripeCloseAck:
        twfRequire(peer->closes && offset == peer->bytes && index == peer->records, "wrong CLOSE_ACK boundary");
        ++peer->acknowledgments;
        break;
    }
}

static void enqueue(wire_queue_t *queue, sbuf_t *buf, bool finish, bool upload)
{
    const size_t  length = buf == NULL ? 0 : sbufGetLength(buf);
    wire_piece_t *piece  = memoryAllocateZero(sizeof(*piece) + length);
    piece->length        = length;
    piece->finish        = finish;
    if (length != 0)
    {
        const sbuf_read_view_t view = sbufGetResidentView(buf);
        twfRequire(view.length >= 24, "Stripe did not dispatch a complete resident header with its body");
        if (view.data[0] == 3)
        {
            twfRequire(length == 24 + GET_BE32(view.data + 4), "DATA header and body were dispatched separately");
            if (sbufIsSplice(buf))
                ++f.wire_splice[upload];
            else
                ++f.wire_ordinary[upload];
        }
        else
            twfRequire(! sbufIsSplice(buf), "Stripe control unexpectedly leased a pipe");
        sbufReadRangeToMemory(buf, piece->bytes, length);
        if (f.check_transfers)
            checkTransfer(piece->bytes, upload);
    }
    if (queue->tail != NULL)
        queue->tail->next = piece;
    else
        queue->head = piece;
    queue->tail = piece;
    if (buf != NULL)
        bufferpoolReuseBuffer(f.env.pool, buf);
}

static void captureClientTransportPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    twfRequire(t == f.client_transport, "upload used the wrong transport target");
    lane_t *lane = findLane(line, true);
    lane->upload_bytes += sbufGetLength(buf);
    const bool reject = f.reject_upload_output && sbufGetResidentView(buf).data[0] == 3;
    enqueue(&lane->upload, buf, false, true);
    if (f.delayed_pause)
    {
        f.delayed_pause = false;
        for (unsigned i = 0; i < 80; ++i)
            tunnelPrevDownstreamEst(t, line);
        tunnelHoldPressure(t, line, true);
    }
    if (reject)
        tunnelCloseFrom(t, line);
}

static input_result_t clientTransportPayload(tunnel_t *t, line_t *line, input_t *input)
{
    captureClientTransportPayload(t, line, inputTake(input));
    return kInputReady;
}

static void captureServerTransportPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    twfRequire(t == f.server_transport, "download used the wrong transport target");
    lane_t *lane = findLane(line, false);
    lane->download_bytes += sbufGetLength(buf);
    const bool reject = f.reject_download_output && sbufGetResidentView(buf).data[0] == 3;
    enqueue(&lane->download, buf, false, false);
    if (reject)
    {
        tunnelCloseFrom(t, line);
    }
}

static input_result_t serverTransportPayload(tunnel_t *t, line_t *line, input_t *input)
{
    captureServerTransportPayload(t, line, inputTake(input));
    return kInputReady;
}

static void clientTransportFinish(tunnel_t *t, line_t *line)
{
    twfRequire(t == f.client_transport, "client transport Finish reached wrong target");
    lane_t *lane = findLane(line, true);
    twfRequire(++lane->client_finishes == 1, "client transport received duplicate Finish");
    enqueue(&lane->upload, NULL, true, true);
    if (f.retire_application_during_transport_finish && ! f.injected_finish)
    {
        f.injected_finish = true;
        twfRequire(! lineCanStartWork(f.client_main, f.application),
                   "sibling Finish could resume the aborted application");
    }
}

static void serverTransportCleanup(tunnel_t *self, line_t *line, line_cleanup_reason_t reason)
{
    if (reason == kLineCleanupAbort)
    {
        lane_t *lane = findLane(line, false);
        twfRequire(self == f.server_transport && ! lane->server_finishes && ++lane->server_aborts == 1,
                   "server transport Abort was duplicated or followed Finish");
    }
}

static void serverTransportFinish(tunnel_t *t, line_t *line)
{
    twfRequire(t == f.server_transport, "server transport Finish reached wrong owner");
    lane_t *lane = findLane(line, false);
    twfRequire(++lane->server_finishes == 1, "server transport received duplicate Finish");
    enqueue(&lane->download, NULL, true, false);

    /* A shared owner losing a sibling can close the original lane while its
     * middle tunnel is still waiting for the first Finish to return. */
    line_t *original = f.original_server_close;
    if (original && line != original && lineIsAlive(original))
    {
        tunnelCloseFrom(t, original);
    }
    if (f.retire_backend_during_transport_finish && ! f.injected_finish)
    {
        f.injected_finish = true;
        twfRequire(! lineCanStartWork(f.server_main, f.backend), "sibling Finish could resume the aborted backend");
    }
}

static void applicationCleanup(tunnel_t *self, line_t *line, line_cleanup_reason_t reason)
{
    if (reason != kLineCleanupAbort)
        return;
    if (self == f.application)
    {
        twfRequire(line == f.client_main && ! f.app_finishes, "client Abort followed successful Finish");
        ++f.app_aborts;
    }
    else
    {
        twfRequire(self == f.backend && line == f.server_main && ! f.backend_finishes, "wrong backend Abort");
        ++f.backend_aborts;
    }
}

static void applicationFinish(tunnel_t *t, line_t *line)
{
    twfRequire(t == f.application && line == f.client_main, "application Finish used wrong line");
    ++f.app_finishes;
    f.download_at_finish = f.download_length;
}

static void backendFinish(tunnel_t *t, line_t *line)
{
    twfRequire(t == f.backend && line == f.server_main, "backend Finish used wrong line");
    ++f.backend_finishes;
    f.upload_at_finish = f.upload_length;
}

static void noop(tunnel_t *t, line_t *line)
{
    discard t;
    discard line;
}

static void applicationEst(tunnel_t *t, line_t *line)
{
    twfRequire(t == f.application && line == f.client_main, "application Est used wrong line");
    ++f.app_established;
    if (f.reject_application_est)
    {
        tunnelCloseFrom(t, line);
    }
}

static void backendReads(tunnel_t *t, line_t *line, bool stopped);

static void backendInit(tunnel_t *t, line_t *line)
{
    twfRequire(t == f.backend && f.server_main == NULL, "session opened multiple backend connections");
    const routing_context_t *route = lineGetRoutingContext(line);
    twfRequire(route->local_listener_port == kTestListenerPort && route->peer_source_port == kTestFirstPeerPort,
               "server application Init lost member zero's observed ports");
    const address_context_t *member = lineGetSourceAddressContext(f.lanes[0].server);
    twfRequire(addresscontextIsIp(&route->src_ctx) && route->src_ctx.domain_resolved && route->src_ctx.domain &&
                   route->src_ctx.domain != member->domain && strcmp(route->src_ctx.domain, "first.test") == 0 &&
                   ipAddrCmp(&route->src_ctx.ip_address, &member->ip_address),
               "server application did not own member zero's observed address");
    f.server_main = line;
    twfOpenReader(&f.backend_reader, t, line, false, backendReads);
    lineRef(line);
    ++f.backend_inits;
    if (f.reject_backend_init)
    {
        tunnelCloseFrom(t, line);

        return;
    }
    tunnelPrevDownstreamEst(t, line);
    if (f.server_first && lineIsAlive(line))
    {
        if (f.server_first_length != 0)
            sendPattern(false, f.server_first_length, 211);
        else
            tunnelPrevDownstreamPayload(t, line, payload("server first", 12));
        if (f.finish_server_first)
        {
            tunnelCloseFrom(t, line);
        }
    }
}

static void checkApplicationStorage(sbuf_t *buf, bool upload)
{
    size_t capacity, charge;
    twfRequire(sbufTryComputeCapacity(sbufGetLength(buf), 64, &capacity) &&
                   sbufTryComputeQueueCharge(capacity, &charge),
               "invalid canonical fixture geometry");
    twfRequire(sbufGetHeadroom(buf) >= 64 && sbufGetQueueCharge(buf) <= charge,
               "reorder storage exceeded the canonical allowance or lost onward padding");
    if (sbufIsSplice(buf))
        ++f.application_splice[upload];
}

static input_result_t backendPayload(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRequire(t == f.backend && line == f.server_main, "upload reached wrong application line");
    const size_t length = sbufGetLength(buf);
    twfRequire(f.upload_length + length <= sizeof(f.upload), "upload capture overflow");
    checkApplicationStorage(buf, true);
    sbufReadRangeToMemory(buf, f.upload + f.upload_length, length);
    f.upload_length += length;
    lineReuseBuffer(line, buf);
    if (f.reject_backend_payload)
        tunnelCloseFrom(t, line);
    return kInputReady;
}

static input_result_t applicationPayload(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRequire(t == f.application && line == f.client_main, "download reached wrong application line");
    const size_t length = sbufGetLength(buf);
    twfRequire(f.download_length + length <= sizeof(f.download), "download capture overflow");
    checkApplicationStorage(buf, false);
    sbufReadRangeToMemory(buf, f.download + f.download_length, length);
    f.download_length += length;
    lineReuseBuffer(line, buf);
    if (f.reject_application_payload)
    {
        tunnelCloseFrom(t, line);
    }
    return kInputReady;
}

static void applicationReads(tunnel_t *t, line_t *line, bool stopped)
{
    twfRequire(t == f.application && line == f.client_main, "wrong stream producer");
    if (stopped)
    {
        ++f.app_pauses;
        return;
    }
    twfRequire(! f.retire_application_during_transport_finish || ! f.injected_finish, "late application restart");
    ++f.app_resumes;
    if (f.application_resume_payload)
    {
        f.application_resume_payload = false;
        tunnelNextUpstreamPayload(t, line, payload("sync", 4));
        if (f.finish_resume_payload)
        {
            tunnelCloseFrom(t, line);
        }
    }
}

static void backendReads(tunnel_t *t, line_t *line, bool stopped)
{
    twfRequire(t == f.backend && line == f.server_main, "wrong stream producer");
    if (stopped)
    {
        ++f.backend_pauses;
        return;
    }
    twfRequire(! f.retire_backend_during_transport_finish || ! f.injected_finish, "late backend restart");
    ++f.backend_resumes;
    if (f.backend_resume_payload)
    {
        f.backend_resume_payload = false;
        tunnelPrevDownstreamPayload(t, line, payload("sync", 4));
        if (f.finish_resume_payload)
        {
            tunnelCloseFrom(t, line);
        }
    }
}

static void clientTransportInit(tunnel_t *t, line_t *line)
{
    twfRequire(t == f.client_transport && f.lane_count < f.expected_lanes, "incorrect transport fanout");
    twfRequire(addresscontextClassifyTransport(lineGetSourceAddressContext(line)) == kAddressContextTransportTcp &&
                   addresscontextClassifyTransport(lineGetDestinationAddressContext(line)) ==
                       kAddressContextTransportTcp,
               "client transport Init needs an explicit stream protocol");
    lane_t *lane = &f.lanes[f.lane_count++];
    lane->client = line;
    lineRef(line);
    lane->server             = twfObservedLine(f.server_transport);
    routing_context_t *route = lineGetRoutingContext(lane->server);
    const char        *name  = f.lane_count == 1 ? "first.test" : "other.test";
    twfRequire(addresscontextSetIpAddressPortProtocol(&route->src_ctx, "192.0.2.31", kTestListenerPort, IP_PROTO_TCP) &&
                   addresscontextSetObservedDomain(&route->src_ctx, (const uint8_t *) name, strlen(name)),
               "failed to prepare Stripe member source metadata");
    route->src_ctx.port = route->local_listener_port = kTestListenerPort;
    route->peer_source_port                          = (uint16_t) (kTestFirstPeerPort + f.lane_count - 1);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(lane->server), IP_PROTO_TCP);
    tunnelNextUpstreamInit(f.server_transport, lane->server);
    if (lineIsAlive(line))
        tunnelPrevDownstreamEst(t, line);
}

static void installServerMiddle(void);

// Run only from the test owner between external submissions. No flow
// callback may pump either the event loop or the directional dispatcher.
static void ownerTurn(void)
{
    twfRequire(wloopProcessEvents(f.env.loop, 0) >= 0, "owner turn failed");
}

static void setupWithPolicy(unsigned count, bool disable_splice, bool small_window)
{
    memoryZero(&f, sizeof(f));
    twfWorkerEnvSetup(&f.env, 64 * 1024, 64);
    GSTATE.splice_disabled = disable_splice;
    f.expected_lanes       = count;
    f.client_node          = nodeConnectionStripeClientGet();
    f.server_node          = nodeConnectionStripeServerGet();
    f.client_node.name     = (char *) "stripe-client";
    f.server_node.name     = (char *) "stripe-server";
    f.client_node.next = f.server_node.next = (char *) "fixture-neighbor";
    f.client_node.node_settings_json        = cJSON_CreateObject();
    cJSON_AddNumberToObject(f.client_node.node_settings_json, "connections", count);
    if (small_window)
    {
        f.server_node.node_settings_json = cJSON_CreateObject();
        cJSON *settings[]                = {f.client_node.node_settings_json, f.server_node.node_settings_json};
        for (unsigned i = 0; i < ARRAY_SIZE(settings); ++i)
        {
            cJSON_AddNumberToObject(settings[i], "max-buffered-bytes", 65536);
            cJSON_AddNumberToObject(settings[i], "receive-window-bytes", kStripeMaxFrame);
        }
    }
#if WW_HAVE_SPLICE
    if (short_deadline)
        cJSON_AddNumberToObject(f.client_node.node_settings_json, "drain-timeout-ms", 1);
    if (short_setup_deadline)
        cJSON_AddNumberToObject(f.client_node.node_settings_json, "setup-timeout-ms", 1);
#endif
    f.client         = connectionstripeclientTunnelCreate(&f.client_node);
    f.server_wrapper = connectionstripeserverTunnelCreate(&f.server_node);
    twfRequire(f.client != NULL && f.server_wrapper != NULL, "valid stripe constructor failed");
    f.server = *(tunnel_t **) tunnelGetState(f.server_wrapper);
    twfRequire(f.server != NULL, "missing PipeTunnel child");
    f.endpoint         = (node_t) {.type = (char *) "StripeFixture", .flags = kNodeFlagSupportsSplice};
    f.application      = tunnelCreate(&f.endpoint, 0, 0);
    f.client_transport = tunnelCreate(&f.endpoint, 0, 0);
    f.server_transport = tunnelCreate(&f.endpoint, 0, 0);
    f.backend          = tunnelCreate(&f.endpoint, 0, 0);
    twfRequire(f.application && f.client_transport && f.server_transport && f.backend,
               "missing Stripe fixture endpoint");
    tunnelBind(f.application, f.client);
    tunnelBind(f.client, f.client_transport);
    installServerMiddle();
    tunnelBind(f.server_wrapper, f.server);
    tunnelBind(f.server, f.backend);
    tunnel_t *client[]       = {f.application, f.client, f.client_transport};
    tunnel_t *server[]       = {f.server_transport, f.server_middle, f.server_wrapper, f.server, f.backend};
    f.client_chain           = twfChainCreate(client, ARRAY_SIZE(client), false);
    f.server_chain           = twfChainCreate(server, ARRAY_SIZE(server), false);
    const bool expect_splice = WW_HAVE_SPLICE && ! disable_splice;
    twfRequire(f.client_chain->supports_splice == expect_splice && f.server_chain->supports_splice == expect_splice,
               "Stripe or its PipeTunnel wrapper lost finalized splice capability");

    f.application->onLineCleanup = f.backend->onLineCleanup = applicationCleanup;
    f.application->fnEstD          = applicationEst;
    f.application->fnPayloadD      = applicationPayload;
    f.application->fnFinishD                                                                  = applicationFinish;
    f.client_transport->fnInitU    = clientTransportInit;
    f.client_transport->fnPayloadU = clientTransportPayload;
    f.client_transport->fnFinishU                                                             = clientTransportFinish;
    f.server_transport->onLineCleanup                            = serverTransportCleanup;
    f.server_transport->fnPayloadD                               = serverTransportPayload;
    f.server_transport->fnFinishD                                = serverTransportFinish;
    f.server_transport->fnEstD                                                                = noop;
    f.backend->fnInitU                                                                        = backendInit;
    f.backend->fnPayloadU                                                                     = backendPayload;
    f.backend->fnFinishU                                                                      = backendFinish;

    for (unsigned i = 0; i < f.client_chain->tunnels.len; ++i)
    {
        tunnel_t *t = f.client_chain->tunnels.tuns[i];
        t->onPrepare(t);
        t->onStart(t);
    }
    for (unsigned i = 0; i < f.server_chain->tunnels.len; ++i)
    {
        tunnel_t *t = f.server_chain->tunnels.tuns[i];
        t->onPrepare(t);
        t->onStart(t);
    }
    f.client_main = twfObservedLine(f.application);

    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(f.client_main), IP_PROTO_TCP);
}

static void setup(unsigned count)
{
    setupWithPolicy(count, false, false);
}

static void startApplication(void)
{
    tunnelNextUpstreamInit(f.application, f.client_main);
    if (lineCanStartWork(f.client_main, f.application))
        twfOpenReader(&f.app_reader, f.application, f.client_main, true, applicationReads);
}

static bool deliver(unsigned lane_index, bool upload, size_t fragment)
{
    lane_t       *lane  = &f.lanes[lane_index];
    wire_queue_t *queue = upload ? &lane->upload : &lane->download;
    wire_piece_t *piece = queue->head;
    if (piece == NULL)
        return false;
    line_t      *line   = upload ? lane->server : lane->client;
    const bool   finish = piece->finish;
    const size_t amount = min(fragment, piece->length - piece->consumed);
    sbuf_t      *buf    = ! finish && lineIsAlive(line) ? payload(piece->bytes + piece->consumed, amount) : NULL;
    piece->consumed += amount;
    if (piece->consumed == piece->length)
    {
        queue->head = piece->next;
        if (queue->head == NULL)
            queue->tail = NULL;
        memoryFree(piece);
    }
    if (! lineIsAlive(line))
        return true;
    if (finish)
    {
        if (upload)
        {
            tunnelCloseFrom(f.server_transport, line);
        }
        else
            tunnelCloseFrom(f.client_transport, line);
    }
    else if (upload)
        tunnelNextUpstreamPayload(f.server_transport, line, buf);
    else
        tunnelPrevDownstreamPayload(f.client_transport, line, buf);
    return true;
}

static void pump(size_t fragment)
{
    for (unsigned iteration = 0; iteration < 100000; ++iteration)
    {
        bool progress = false;
        for (unsigned n = f.lane_count; n != 0; --n)
        {
            progress |= deliver(n - 1, true, fragment);
            progress |= deliver(n - 1, false, fragment);
        }
        if (! progress)
        {
            /* Owner-loop Finish delivery can put more records on the wire. */
            const int callbacks = wloopProcessEvents(f.env.loop, 2);
            twfRequire(callbacks >= 0, "owner loop failed while delivering Finish");
            if (callbacks == 0)
                return;
        }
    }
    twfRequire(false, "wire delivery failed to quiesce within a finite bound");
}

static void start(size_t fragment)
{
    startApplication();
    twfRequire(f.lane_count == f.expected_lanes, "client did not create the requested number of transports");
    pump(fragment);
}

static void requireDead(line_t *line, tunnel_chain_t *chain)
{
    if (line == NULL)
        return;
    twfRequire(! lineIsAlive(line), "striping cleanup left a normal line alive");
    for (unsigned i = 0; i < chain->tunnels.len; ++i)
        twfRequireLineStateZeroed(line, chain->tunnels.tuns[i], "striping cleanup left line state alive");
    twfRequire(twfLineRefCount(line) == 1, "striping cleanup leaked a physical line reference");
    twfReleaseObservedLine(line);
}

static void discardWire(wire_queue_t *queue)
{
    while (queue->head)
    {
        wire_piece_t *piece = queue->head;
        queue->head         = piece->next;
        memoryFree(piece);
    }
    queue->tail = NULL;
}

static void teardown(void)
{
    const ww_lifecycle_context_t *context = wwLifecycleProcessShutdown();
    tunnel_t                     *members[] = {f.client, f.server_wrapper, f.server};
    for (unsigned i = 0; i < ARRAY_SIZE(members); ++i)
        members[i]->onQuiesceRequest(members[i], context);
    discard wloopRequestQuiesce(f.env.loop);
    twfBeginWorkerQuiesce(&f.env.worker);
    for (unsigned i = 0; i < ARRAY_SIZE(members); ++i)
        members[i]->onWorkerQuiesce(members[i], 0, context);
    twfRequire(! wloopNTimers(f.env.loop), "Stripe left a deadline timer armed during quiescence");
    twfRequire(list_empty(&f.env.loop->deferred) && list_empty(&f.env.loop->deferred_ready),
               "Stripe left a pump or sibling notification for loop cleanup");
    twfDrainWorkerDispatch(&f.env.worker);
    for (unsigned i = 0; i < ARRAY_SIZE(members); ++i)
        members[i]->onWorkerStop(members[i], 0, context);

    // Fixture owners settle any remaining lines without dispatching more wire traffic.
    if (lineIsAlive(f.client_main))
        tunnelFailLine(f.application, f.client_main);
    for (unsigned i = 0; i < f.lane_count; ++i)
    {
        if (lineIsAlive(f.lanes[i].server))
            tunnelFailLine(f.server_transport, f.lanes[i].server);
        discardWire(&f.lanes[i].upload);
        discardWire(&f.lanes[i].download);
    }
    twfRequire(! wloopNTimers(f.env.loop), "Stripe rearmed a deadline during Stop");
    requireDead(f.client_main, f.client_chain);
    requireDead(f.server_main, f.server_chain);
    for (unsigned i = 0; i < f.lane_count; ++i)
    {
        requireDead(f.lanes[i].client, f.client_chain);
        requireDead(f.lanes[i].server, f.server_chain);
    }
    twfRequireNoLeakedBuffers();
    for (unsigned i = 0; i < ARRAY_SIZE(members); ++i)
        members[i]->onStop(members[i], context);
    twfChainDestroy(f.client_chain);
    twfChainDestroy(f.server_chain);
    f.client->onDestroy(f.client, context);
    f.server_wrapper->onDestroy(f.server_wrapper, context);
    tunnelDestroy(f.application);
    tunnelDestroy(f.client_transport);
    tunnelDestroy(f.server_transport);
    if (f.server_middle)
        tunnelDestroy(f.server_middle);
    tunnelDestroy(f.backend);
    cJSON_Delete(f.client_node.node_settings_json);
    cJSON_Delete(f.server_node.node_settings_json);
    memoryFree(f.client_node.type);
    memoryFree(f.server_node.type);
    twfWorkerEnvTeardown(&f.env);
}

static void sendPattern(bool upload, size_t length, uint8_t seed)
{
    uint8_t bytes[32749];
    for (size_t offset = 0; offset < length;)
    {
        const size_t amount = min(sizeof(bytes), length - offset);
        for (size_t i = 0; i < amount; ++i)
            bytes[i] = (uint8_t) ((offset + i) * 137U + seed);
        if (upload)
            tunnelNextUpstreamPayload(f.application, f.client_main, payload(bytes, amount));
        else
            tunnelPrevDownstreamPayload(f.backend, f.server_main, payload(bytes, amount));
        offset += amount;
    }
}

static void requirePattern(bool upload, size_t length, uint8_t seed)
{
    twfRequire((upload ? f.upload_length : f.download_length) == length, "striped stream lost or duplicated bytes");
    const uint8_t *bytes = upload ? f.upload : f.download;
    for (size_t i = 0; i < length; ++i)
        twfRequire(bytes[i] == (uint8_t) (i * 137U + seed), "striped stream reordered or corrupted application bytes");
}

static void caseDuplex(unsigned lanes, size_t fragment)
{
    twfSetCase("ConnectionStripe fragmented handshake and reordered duplex stream");
    setup(lanes);
    start(fragment);
    twfRequire(f.backend_inits == 1 && f.app_established != 0, "complete group did not establish exactly one backend");
    const size_t length = 3 * kTestWindow / 4 + 179;
    sendPattern(true, length, 11);
    sendPattern(false, length, 173);
    pump(fragment);
    requirePattern(true, length, 11);
    requirePattern(false, length, 173);
    for (unsigned i = 0; i < lanes; ++i)
        twfRequire(f.lanes[i].upload_bytes > 100 && f.lanes[i].download_bytes > 100,
                   "one of the configured transports never carried application data");
    teardown();
}

static void caseServerFirst(void)
{
    twfSetCase("ConnectionStripe introductions progress without application payload");
    setup(8);
    f.server_first = true;
    start(1);
    twfRequire(f.download_length == 12 && memoryEqual(f.download, "server first", 12),
               "server-first protocol waited for application upload");
    teardown();
}

static void pauseClientTransportDuringInit(tunnel_t *t, line_t *line)
{
    clientTransportInit(t, line);
    tunnelHoldPressure(t, line, true);
    if (line != f.lanes[0].client)
        tunnelReleaseUpstreamInput(t, line);
    twfRequire(findLane(line, true)->upload_bytes == 0, "client dispatched JOIN before transport Init returned");
}

static input_result_t resumeDuringFinalJoin(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf   = inputTake(input);
    t->fnPayloadU = clientTransportPayload;
    captureClientTransportPayload(t, line, buf);
    tunnelReleaseUpstreamInput(t, line);
    twfRequire(deliver(0, true, SIZE_MAX) && ! deliver(0, false, SIZE_MAX),
               "cross-line JOIN response ran inside the transport callback");
    return kInputReady;
}

static void casePausedClientJoin(void)
{
    twfSetCase("ConnectionStripe sends each member's JOIN once after its Init and Resume");
    setup(2);
    f.client_transport->fnInitU = pauseClientTransportDuringInit;
    start(SIZE_MAX);
    twfRequire(f.lanes[0].upload_bytes == 0 && f.lanes[1].upload_bytes == kStripeJoinSize && f.backend_inits == 0,
               "startup did not respect each member's Init pressure independently");

    f.client_transport->fnPayloadU = resumeDuringFinalJoin;
    tunnelReleaseUpstreamInput(f.client_transport, f.lanes[0].client);
    tunnelReleaseUpstreamInput(f.client_transport, f.lanes[0].client);
    pump(SIZE_MAX);
    twfRequire(f.lanes[0].upload_bytes == kStripeJoinSize && f.backend_inits == 1 && f.app_resumes == 1,
               "reentrant READY or duplicate Resume changed the final JOIN handoff");
    sendPattern(true, 59, 17);
    pump(SIZE_MAX);
    requirePattern(true, 59, 17);
    teardown();
}

static void caseServerFirstFinishDuringInit(void)
{
    twfSetCase("ConnectionStripe preserves a complete server-first response and Finish reentering next Init");
    setup(8);
    f.server_first        = true;
    f.finish_server_first = true;
    start(1);
    twfRequire(f.download_length == 12 && memoryEqual(f.download, "server first", 12),
               "synchronous server-first Finish discarded the response while group Init was active");
    twfRequire(f.app_finishes == 1 && ! lineIsAlive(f.client_main) && ! lineIsAlive(f.server_main),
               "synchronous server-first Finish did not complete orderly response closure");
    twfRequire(f.backend_finishes == 0, "server-first close reflected Finish toward its sender");
    teardown();
}

static void caseServerFirstDataBeforeReady(void)
{
    twfSetCase("ConnectionStripe retains server-first DATA arriving on another lane before READY");
    setup(8);
    f.server_first        = true;
    f.server_first_length = 3 * 16384 + 113;
    startApplication();
    ownerTurn();
    twfRequire(f.lane_count == 8, "delayed READY fixture did not receive eight transports");

    /* Holding lane zero's DATA writes makes the first application record use
     * lane one, while READY still waits in lane zero's independent FIFO. */
    tunnelHoldPressure(f.server_transport, f.lanes[0].server, false);
    for (unsigned i = 0; i < f.lane_count; ++i)
        while (deliver(i, true, SIZE_MAX))
            ;
    ownerTurn();
    twfRequire(f.backend_inits == 1 && f.lanes[0].download.head != NULL && f.lanes[0].download.head->bytes[0] == 2 &&
                   f.lanes[1].download.head != NULL && f.lanes[1].download.head->bytes[0] == 3,
               "delayed READY fixture did not separate readiness and first DATA onto different lanes");
    for (unsigned i = 1; i < f.lane_count; ++i)
        while (deliver(i, false, 313))
            ;
    twfRequire(f.app_finishes == 0 && f.backend_finishes == 0 && lineIsAlive(f.client_main) &&
                   lineIsAlive(f.server_main),
               "valid server-first DATA before READY aborted the group");
    twfRequire(f.download_length == 0, "server-first DATA bypassed the READY delivery barrier");
    pump(307);
    requirePattern(false, f.server_first_length, 211);
    teardown();
}

static void caseReceiveWindow(bool upload)
{
    twfSetCase("ConnectionStripe full aggregate receive window resumes without missing-byte deadlock");
    setup(8);
    start(SIZE_MAX);
    if (upload)
        tunnelHoldPressure(f.backend, f.server_main, true);
    else
        tunnelHoldPressure(f.application, f.client_main, false);
    const size_t length = 2 * kTestWindow + 113;
    sendPattern(upload, length, 37);
    pump(SIZE_MAX);
    twfRequire((upload ? f.upload_length : f.download_length) == 0, "paused application received striped payload");
    twfRequire((upload ? f.app_pauses : f.backend_pauses) != 0, "full receive window did not hold its producer");
    if (upload)
        tunnelReleaseUpstreamInput(f.backend, f.server_main);
    else
        tunnelReleaseDownstreamInput(f.application, f.client_main);
    pump(317);
    requirePattern(upload, length, 37);
    twfRequire((upload ? f.app_resumes : f.backend_resumes) != 0,
               "returned aggregate receive credit did not release its producer");
    teardown();
}

typedef enum
{
    kReadersPaused,
    kReadersBlocked,
    kClientClosesFirst,
    kServerClosesFirst,
    kBothReadersGone,
    kPausedReadersGone,
    kBlockedReadersGone,
    kReadersGoneBeforeReady
} reader_case_t;

static input_result_t parkApplication(tunnel_t *t, line_t *line, input_t *input)
{
    t->fnPayloadD = applicationPayload;
    return twfParkCurrentWrite(&f.application_gate, t, line, false, input);
}

static input_result_t parkBackend(tunnel_t *t, line_t *line, input_t *input)
{
    t->fnPayloadU = backendPayload;
    return twfParkCurrentWrite(&f.backend_gate, t, line, true, input);
}

static input_result_t parkFirstLane(tunnel_t *t, line_t *line, input_t *input)
{
    twfRequire(line == f.lanes[0].client, "the first record used an unexpected member");
    t->fnPayloadU = clientTransportPayload;
    return twfParkCurrentWrite(&f.transport_gate, t, line, true, input);
}

static void caseDepartedReader(reader_case_t mode)
{
    static const char *const names[] = {
        [kReadersPaused]          = "Stripe waits for Resume before granting credit",
        [kReadersBlocked]         = "Stripe waits for delivery before granting credit",
        [kClientClosesFirst]      = "client CLOSE cannot retire a pending backend write",
        [kServerClosesFirst]      = "server CLOSE cannot retire a pending client write",
        [kBothReadersGone]        = "Stripe preserves both final writes after simultaneous close",
        [kPausedReadersGone]      = "Stripe returns credit when paused readers close",
        [kBlockedReadersGone]     = "Stripe returns credit when blocked readers close",
        [kReadersGoneBeforeReady] = "Stripe preserves both final writes before READY",
    };
    twfSetCase(names[mode]);
    setupWithPolicy(1, false, true);
    f.check_transfers = true;
    if (mode == kReadersGoneBeforeReady)
    {
        startApplication();
        ownerTurn();
        twfRequire(deliver(0, true, SIZE_MAX) && f.backend_inits == 1 && ! f.lanes[0].download_bytes,
                   "expected a complete JOIN before the server's READY turn");
    }
    else
        start(SIZE_MAX);
    const bool paused  = mode == kReadersPaused || mode == kPausedReadersGone;
    const bool blocked = mode == kReadersBlocked || mode == kBlockedReadersGone;
    if (paused)
    {
        tunnelHoldPressure(f.application, f.client_main, false);
        tunnelHoldPressure(f.backend, f.server_main, true);
    }
    if (blocked)
    {
        f.application->fnPayloadD = parkApplication;
        f.backend->fnPayloadU     = parkBackend;
    }

    // The first write reaches the 64 KiB FIFO's high water. The second
    // arrives before Pause can reach the source and parks ahead of Finish.
    const bool full[] = {mode != kServerClosesFirst, mode != kClientClosesFirst};
    wloopEnterOperation();
    for (unsigned up = 0; up < 2; ++up)
    {
        const uint8_t seed = up ? 27 : 74;
        if (full[up])
        {
            uint8_t bytes[kHighWaterBytes];
            for (size_t i = 0; i < sizeof(bytes); ++i)
                bytes[i] = (uint8_t) (i * 137U + seed);
            if (up)
                tunnelNextUpstreamPayload(f.application, f.client_main, payload(bytes, sizeof(bytes)));
            else
                tunnelPrevDownstreamPayload(f.backend, f.server_main, payload(bytes, sizeof(bytes)));
        }
        sendPattern(up, 1, seed);
    }
    if (! paused && ! blocked)
    {
        tunnelCloseFrom(f.application, f.client_main);
        tunnelCloseFrom(f.backend, f.server_main);
    }
    wloopLeaveOperation(f.env.loop);
    twfRequire(lineQueuedPayloadCount(f.client_main, true) == full[true] &&
                   lineQueuedPayloadCount(f.server_main, false) == full[false],
               "expected exactly the last byte parked on each full sender");
    pump(SIZE_MAX);
    twfRequire(! f.upload_length && ! f.download_length, "DATA reached a departed or held reader");
    if (paused || blocked)
    {
        for (unsigned up = 0; up < 2; ++up)
            twfRequire(f.transfers[up].bytes == kStripeMaxFrame && ! f.transfers[up].credited,
                       "temporary backpressure lost the first record or granted credit");
        if (mode == kReadersPaused)
        {
            tunnelReleaseDownstreamInput(f.application, f.client_main);
            tunnelReleaseUpstreamInput(f.backend, f.server_main);
        }
        else if (mode == kReadersBlocked)
        {
            twfReleasePayload(&f.application_gate);
            twfReleasePayload(&f.backend_gate);
        }
        if (mode == kReadersPaused || mode == kReadersBlocked)
        {
            pump(SIZE_MAX);
            requirePattern(true, kHighWaterBytes + 1U, 27);
            requirePattern(false, kHighWaterBytes + 1U, 74);
        }
        tunnelCloseFrom(f.application, f.client_main);
        tunnelCloseFrom(f.backend, f.server_main);
        pump(SIZE_MAX);
        if (mode == kPausedReadersGone || mode == kBlockedReadersGone)
            twfRequire(! f.upload_length && ! f.download_length, "DATA reached a departed reader");
    }
    for (unsigned up = 0; up < 2; ++up)
    {
        const transfer_t *sent = &f.transfers[up];
        twfRequire(sent->bytes == (full[up] ? kHighWaterBytes + 1U : 1U) && sent->credited == sent->bytes &&
                       sent->closes == 1 && sent->acknowledgments == 1,
                   "application close stranded DATA, credit or terminal controls");
    }
    twfRequire(! lineIsAlive(f.client_main) && ! lineIsAlive(f.server_main) && ! f.client_main->aborting &&
                   ! f.server_main->aborting && ! f.app_finishes && ! f.backend_finishes,
               "Stripe retained, aborted or reflected a closing application");
    twfRequire(! lineIsAlive(f.lanes[0].client) && ! lineIsAlive(f.lanes[0].server),
               "Stripe retained a transport after both CLOSE acknowledgments");
    teardown();
}

static void caseBlockedApplication(bool upload)
{
    twfSetCase("a blocked application handoff earns no WINDOW and leaves reverse DATA eligible");
    setup(2);
    start(SIZE_MAX);
    const unsigned pauses   = upload ? f.app_pauses : f.backend_pauses;
    const unsigned resumes  = upload ? f.app_resumes : f.backend_resumes;
    const size_t   controls = upload ? f.lanes[0].download_bytes : f.lanes[0].upload_bytes;
    if (upload)
        f.backend->fnPayloadU = parkBackend;
    else
        f.application->fnPayloadD = parkApplication;
    sendPattern(upload, kTestWindow + 19, 51);
    pump(SIZE_MAX);
    twfRequire(! (upload ? f.upload_length : f.download_length) &&
                   (upload ? f.lanes[0].download_bytes : f.lanes[0].upload_bytes) == controls &&
                   (upload ? f.app_pauses : f.backend_pauses) == pauses + 1 &&
                   (upload ? f.app_resumes : f.backend_resumes) == resumes,
               "a parked application delivery returned credit or released its producer");
    sendPattern(! upload, 29, 86);
    pump(SIZE_MAX);
    requirePattern(! upload, 29, 86);
    if (upload)
        twfReleasePayload(&f.backend_gate);
    else
        twfReleasePayload(&f.application_gate);
    pump(SIZE_MAX);
    requirePattern(upload, kTestWindow + 19, 51);
    twfRequire((upload ? f.app_resumes : f.backend_resumes) == resumes + 1,
               "application delivery failed to restore WINDOW");
    teardown();
}

static void caseBlockedReceiveWindow(bool byte_limit)
{
    twfSetCase("a parked record cannot enlarge the advertised receive window");
    setup(1);
    start(SIZE_MAX);
    f.backend->fnPayloadU = parkBackend;
    sendPattern(true, 1, 21);
    pump(SIZE_MAX);
    twfRequire(! f.upload_length && tunnelPayloadPending(f.server_main, true), "first record was not parked");
    sendPattern(true, 1, 24);
    ownerTurn();
    wire_piece_t *data = f.lanes[0].upload.head;
    twfRequire(data && data->bytes[0] == kStripeData, "fixture did not capture the next record");
    // Each gap is representable. Neither the first byte nor its record
    // slot has returned to the sender's advertised allowance.
    PUT_BE64(data->bytes + 8, byte_limit ? kTestWindow : kStripeFrameWindow);
    PUT_BE64(data->bytes + 16, byte_limit ? 1 + kTestWindow / kStripeMaxFrame : kStripeFrameWindow);
    pump(SIZE_MAX);
    twfRequire(! f.upload_length && ! lineIsAlive(f.client_main) && ! lineIsAlive(f.server_main),
               "the receive window advanced while its first delivery was parked");
    teardown();
}

static void caseBlockedLane(unsigned count, bool cancel)
{
    twfSetCase("a blocked member holds only its own record while other lanes stay writable");
    setup(count);
    start(SIZE_MAX);
    const unsigned pauses  = f.app_pauses;
    const unsigned resumes = f.app_resumes;
    f.client_transport->fnPayloadU = parkFirstLane;
    // The fixture sends 32749 and 19 bytes. The last two records must
    // both use the second member even after the cursor wraps.
    sendPattern(true, 2 * kStripeMaxFrame, 44);
    pump(SIZE_MAX);
    twfRequire(f.lanes[0].upload_bytes == kStripeJoinSize && ! f.upload_length &&
                   f.app_pauses == pauses + (count == 1) && f.app_resumes == resumes,
               "parked record lost pressure or escaped before unblock");
    if (count == 2)
        twfRequire(f.lanes[1].upload_bytes == kStripeJoinSize + 2 * kStripeHeaderSize + kStripeMaxFrame,
                   "a blocked transport prevented a healthy lane from taking later records");
    if (! cancel)
    {
        twfReleasePayload(&f.transport_gate);
        pump(SIZE_MAX);
        requirePattern(true, 2 * kStripeMaxFrame, 44);
        twfRequire(f.app_resumes == resumes + (count == 1), "blocked member lost its resume");
    }
    teardown();
}

static void caseResumePayload(bool upload, bool finish)
{
    twfSetCase(upload ? "ConnectionStripe synchronous upload Resume drains without a later event"
                      : "ConnectionStripe synchronous download Resume drains without a later event");
    setup(2);
    start(SIZE_MAX);
    const unsigned pauses  = upload ? f.app_pauses : f.backend_pauses;
    const unsigned resumes = upload ? f.app_resumes : f.backend_resumes;
    for (unsigned i = 0; i < f.lane_count; ++i)
    {
        twfRequire(f.lanes[i].upload.head == NULL && f.lanes[i].download.head == NULL,
                   "Resume fixture still has a pending wire event after setup");
        if (upload)
            tunnelHoldPressure(f.client_transport, f.lanes[i].client, true);
        else
            tunnelHoldPressure(f.server_transport, f.lanes[i].server, false);
    }
    twfRequire((upload ? f.app_pauses : f.backend_pauses) == pauses + 1,
               "pausing every transport did not hold the empty producer");
    f.application_resume_payload = upload;
    f.backend_resume_payload     = ! upload;
    f.finish_resume_payload      = finish;
    if (upload)
        tunnelReleaseUpstreamInput(f.client_transport, f.lanes[1].client);
    else
        tunnelReleaseDownstreamInput(f.server_transport, f.lanes[1].server);
    ownerTurn();
    twfRequire((upload ? f.app_resumes : f.backend_resumes) == resumes + 1 && ! f.application_resume_payload &&
                   ! f.backend_resume_payload,
               "transport Resume did not restart its producer on the next owner turn");

    // The response to Resume queues a fresh pump. Give it one owner turn
    // without injecting a wire event that could rescue a lost request.
    ownerTurn();
    wire_piece_t *data = upload ? f.lanes[1].upload.head : f.lanes[1].download.head;
    twfRequire(data != NULL && ! data->finish && data->length == 28 && data->bytes[0] == 3 &&
                   memoryEqual(data->bytes + 24, "sync", 4),
               "synchronous Resume payload stalled without a subsequent event");
    pump(SIZE_MAX);
    twfRequire((upload ? f.upload_length : f.download_length) == 4 &&
                   memoryEqual(upload ? f.upload : f.download, "sync", 4),
               "synchronous Resume payload was lost, duplicated or corrupted");
    if (finish)
        twfRequire(! lineIsAlive(f.client_main) && ! lineIsAlive(f.server_main) &&
                       (upload ? f.app_finishes : f.backend_finishes) == 0 &&
                       (upload ? f.backend_finishes : f.app_finishes) == 1,
                   "Finish inside Resume failed to drain or reflected Finish toward its sender");
    else
        twfRequire(lineIsAlive(f.client_main) && lineIsAlive(f.server_main),
                   "synchronous Resume payload unexpectedly closed the session");
    teardown();
}

static void caseTransportFailure(bool upload, unsigned index)
{
    twfSetCase("ConnectionStripe losing a control or data transport closes the complete session");
    setup(8);
    start(SIZE_MAX);
    lane_t *lane = &f.lanes[index];
    if (upload)
    {
        tunnelCloseFrom(f.server_transport, lane->server);
        twfRequire(! lineIsAlive(lane->server), "server owner did not retire its transport");
    }
    else
    {
        tunnelCloseFrom(f.client_transport, lane->client);
        twfRequire(! lineIsAlive(lane->client), "client Stripe left its lost owned transport alive on return");
        twfRequire(f.lanes[(index + 1) % f.lane_count].client_finishes == 1,
                   "client Stripe deferred a sibling after settling its owned transport");
    }
    pump(SIZE_MAX);
    twfRequire(! lineIsAlive(f.client_main) && ! lineIsAlive(f.server_main),
               "unexpected transport loss left its application alive");
    twfRequire(! f.app_finishes && ! f.backend_finishes && f.app_aborts == 1 && f.backend_aborts == 1,
               "transport loss did not abort both applications exactly once");
    twfRequire((upload ? lane->server_finishes : lane->client_finishes) == 0,
               "transport loss reflected Finish to the source on the same line");
    teardown();
}

static void caseTruncatedMember(bool upload, bool joining, size_t bytes)
{
    twfSetCase("ConnectionStripe EOF fails a member with a retained JOIN or DATA prefix");
    setup(1);
    if (joining)
        startApplication();
    else
    {
        start(SIZE_MAX);
        sendPattern(upload, 9, 23);
    }
    ownerTurn();
    line_t *member = upload ? f.lanes[0].server : f.lanes[0].client;
    twfRequire(deliver(0, upload, bytes) && lineInputCost(member, upload).bytes == bytes &&
                   ! lineDrainableCost(member, upload).charge,
               "retained member prefix escaped its direction or became drainable before the next fragment");
    tunnelCloseFrom(upload ? f.server_transport : f.client_transport, member);
    ownerTurn();
    twfRequire(! lineIsAlive(member) && member->aborting && ! lineInputCost(member, upload).charge &&
                   ! f.upload_length && ! f.download_length,
               "truncated member input survived EOF or reached the application");
    twfRequire(joining ? ! f.backend_inits : (upload ? f.backend_aborts : f.app_aborts) == 1,
               "truncated input initialized a service or failed to abort an existing session");
    teardown();
}

static void caseSiblingFinishReentry(bool client)
{
    twfSetCase("ConnectionStripe siblings cannot resume the application after group failure");
    setup(8);
    start(SIZE_MAX);
    f.retire_application_during_transport_finish = client;
    f.retire_backend_during_transport_finish     = ! client;
    if (client)
        tunnelCloseFrom(f.client_transport, f.lanes[3].client);
    else
        tunnelCloseFrom(f.server_transport, f.lanes[3].server);
    pump(SIZE_MAX);
    twfRequire(f.injected_finish && ! lineIsAlive(f.client_main) && ! lineIsAlive(f.server_main),
               "sibling Finish did not complete reentrant application retirement");
    twfRequire((client ? f.app_finishes : f.backend_finishes) == 0,
               "outer transport cleanup reflected Finish toward the reentrantly finished application");
    teardown();
}

static void serverMiddleUpstreamFinish(tunnel_t *t, line_t *line)
{
    if (line == f.original_server_close)
    {
        /* This middle already sent Finish to Stripe on the original lane. */
        twfRequire(! f.server_close_active, "sibling Finish reentered the original transport close from its owner");
        return;
    }
    discard t;
}

typedef enum
{
    kSiblingNormal,
    kSiblingAdmissionClosed,
    kSiblingTimerQuiesced,
} server_sibling_mode_t;

static void installServerMiddle(void)
{
    f.server_middle = tunnelCreate(&f.endpoint, 0, 0);
    twfRequire(f.server_middle != NULL, "failed to create the test transport middle");
    f.server_middle->fnInitU    = tunnelNextUpstreamInit;
    f.server_middle->fnPayloadU = tunnelDefaultUpstreamPayload;
    f.server_middle->fnPayloadD = tunnelDefaultDownstreamPayload;
    f.server_middle->fnEstD     = tunnelPrevDownstreamEst;
    f.server_middle->fnFinishU  = serverMiddleUpstreamFinish;
    tunnelBind(f.server_transport, f.server_middle);
    tunnelBind(f.server_middle, f.server_wrapper);
}

static bool refuse_sibling;
bool        __real_wloopDefer(wloop_t *loop, wloop_deferred_t *item, WLoopDeferredFn run, void *userdata);
bool        __wrap_wloopDefer(wloop_t *loop, wloop_deferred_t *item, WLoopDeferredFn run, void *userdata);
bool        __wrap_wloopDefer(wloop_t *loop, wloop_deferred_t *item, WLoopDeferredFn run, void *userdata)
{
    if (refuse_sibling)
    {
        refuse_sibling = false;
        return false;
    }
    return __real_wloopDefer(loop, item, run, userdata);
}

static void caseServerSiblingFinish(server_sibling_mode_t mode)
{
    twfSetCase(mode == kSiblingNormal ? "server Stripe defers sibling Finish and skips an already-finished line"
               : mode == kSiblingAdmissionClosed ? "server Stripe drains siblings when close cannot queue a turn"
                                                 : "server Stripe drains siblings when an admitted turn is quiesced");
    setup(3);
    start(SIZE_MAX);

    f.original_server_close = f.lanes[1].server;
    f.server_close_active   = true;
    refuse_sibling          = mode == kSiblingAdmissionClosed;
    tunnelCloseFrom(f.server_middle, f.original_server_close);
    twfRequire(! refuse_sibling, "missing sibling deferral");
    f.server_close_active = false;
    twfRequire(! lineIsAlive(f.original_server_close) && f.lanes[1].server_finishes == 1 &&
                   f.lanes[0].server_finishes == 0 && f.lanes[2].server_finishes == 0,
               "the original owner must settle its line before Stripe notifies sibling transports");

    if (mode == kSiblingNormal)
    {
        tunnelCloseFrom(f.server_middle, f.lanes[2].server);
        twfRequire(! lineIsAlive(f.lanes[2].server) && f.lanes[2].server_finishes == 1,
                   "the second lane's owner must finish it before the deferred turn");
        for (unsigned turn = 0; turn < 10 && f.lanes[0].server_finishes == 0; ++turn)
            discard wloopProcessEvents(f.env.loop, 2);
        twfRequire(f.lanes[0].server_finishes == 1 && f.lanes[2].server_finishes == 1,
                   "deferred close must finish the remaining lane exactly once and skip the closed lane");
        twfRequire(f.backend_aborts == 1 && ! lineIsAlive(f.server_main),
                   "transport loss did not abort the owned service line");
    }
    teardown();
    if (mode != kSiblingNormal)
        twfRequire(f.lanes[0].server_aborts == 1 && f.lanes[2].server_aborts == 1 && ! f.backend_finishes,
                   "quiescence dispatched normal sibling notifications during shutdown");
    twfRequire(f.lanes[0].server_finishes + f.lanes[0].server_aborts == 1 &&
                   f.lanes[2].server_finishes + f.lanes[2].server_aborts == 1 && f.backend_aborts == 1,
               "sibling close did not settle the surviving lanes and service exactly once");
}

static void caseServerExpectedTransportFinish(bool close_control)
{
    twfSetCase(close_control
                   ? "server Stripe emits no pump callbacks and defers siblings when control lane closes after CLOSE"
                   : "server Stripe emits no pump callbacks when a non-control lane closes after CLOSE");
    setup(3);
    start(SIZE_MAX);

    const size_t up_length   = 3 * 16384 + 17;
    const size_t down_length = 2 * 16384 + 19;
    sendPattern(true, up_length, 41);
    sendPattern(false, down_length, 43);
    pump(SIZE_MAX);
    requirePattern(true, up_length, 41);
    requirePattern(false, down_length, 43);

    /* Deliver only the client's CLOSE so the server reaches remote_acked && close_sent
     * without having received the client's final CLOSE_ACK yet. */
    tunnelCloseFrom(f.application, f.client_main);

    ownerTurn();
    while (deliver(0, true, SIZE_MAX) || deliver(1, true, SIZE_MAX) || deliver(2, true, SIZE_MAX))
        ;
    ownerTurn();
    // The application submitted CLOSE_ACK. After it detaches, the
    // control lane sends the reciprocal CLOSE on its own turn.
    ownerTurn();
    wire_queue_t *controls = &f.lanes[0].download;
    twfRequire(controls->head && controls->head->bytes[0] == kStripeCloseAck && controls->tail &&
                   controls->tail->bytes[0] == kStripeClose,
               "the server must have sent CLOSE_ACK and CLOSE before transport Finish");
    twfRequire(f.backend_finishes == 1 && ! lineIsAlive(f.server_main) && f.lanes[0].server_finishes == 0 &&
                   f.lanes[1].server_finishes == 0 && f.lanes[2].server_finishes == 0,
               "fixture did not enter server expected transport Finish state");

    size_t         dl_bytes[3]     = {f.lanes[0].download_bytes, f.lanes[1].download_bytes, f.lanes[2].download_bytes};
    const unsigned backend_pauses  = f.backend_pauses;
    const unsigned backend_resumes = f.backend_resumes;
    const size_t   upload_length   = f.upload_length;

    line_t *target          = close_control ? f.lanes[0].server : f.lanes[2].server;
    f.original_server_close = close_control ? target : NULL;
    f.server_close_active   = close_control;
    tunnelCloseFrom(f.server_middle, target);
    twfRequire(! lineIsAlive(target), "middle close did not retire both directions");
    for (unsigned i = 0; i < f.lane_count; ++i)
        twfRequire(f.lanes[i].download_bytes == dl_bytes[i],
                   "expected transport Finish emitted wire bytes inside stripePump");
    twfRequire(f.backend_inits == 1 && f.backend_finishes == 1 && f.upload_length == upload_length &&
                   f.backend_pauses == backend_pauses && f.backend_resumes == backend_resumes,
               "expected transport Finish emitted backend callbacks inside stripePump");

    f.server_close_active = false;
    twfRequire(! lineIsAlive(target) && f.lanes[close_control ? 0 : 2].server_finishes == 1,
               "expected transport Finish did not settle the closing lane");
    if (close_control)
    {
        twfRequire(f.lanes[1].server_finishes == 0 && f.lanes[2].server_finishes == 0,
                   "expected control close notified siblings before its originating close unwound");
        for (unsigned turn = 0; turn < 10 && f.lanes[1].server_finishes == 0; ++turn)
            discard wloopProcessEvents(f.env.loop, 2);
        twfRequire(f.lanes[1].server_finishes == 1 && f.lanes[2].server_finishes == 1,
                   "deferred control abort did not notify surviving sibling transports");
    }
    else
    {
        twfRequire(f.lanes[0].server_finishes == 0 && f.lanes[1].server_finishes == 0,
                   "closing a non-control lane after CLOSE aborted the surviving control group");
        /* Let the client receive CLOSE and send its CLOSE_ACK on lane zero before transport Finishes arrive. */
        while (deliver(0, false, SIZE_MAX))
            ;
        ownerTurn();
        twfRequire(deliver(0, true, SIZE_MAX), "expected client CLOSE_ACK on surviving control lane");
        // Settle the server's acknowledgment before delivering the synthetic wire EOF.
        ownerTurn();
    }

    pump(SIZE_MAX);
    twfRequire(f.app_finishes == 0 && f.backend_finishes == 1 && ! lineIsAlive(f.client_main) &&
                   ! lineIsAlive(f.server_main),
               "expected transport close altered application settlement");
    for (unsigned i = 0; i < f.lane_count; ++i)
        twfRequire(f.lanes[i].server_finishes == 1 && ! lineIsAlive(f.lanes[i].server),
                   "expected transport Finish did not settle every transport lane once");
    teardown();
}

static void caseCloseOvertakesData(bool upload)
{
    twfSetCase("ConnectionStripe final offset prevents Close from overtaking another lane's data");
    setup(8);
    start(SIZE_MAX);
    const size_t length = 8 * 16384 + 113;
    sendPattern(upload, length, 91);
    if (upload)
    {
        tunnelCloseFrom(f.application, f.client_main);
    }
    else
    {
        tunnelCloseFrom(f.backend, f.server_main);
        twfRequire(! lineIsAlive(f.server_main), "owned backend remained alive after its Finish handler");
    }

    ownerTurn();
    twfRequire(deliver(0, upload, SIZE_MAX), "missing control lane before late DATA");
    while (deliver(0, upload, SIZE_MAX))
        ;
    ownerTurn();
    twfRequire((upload ? f.backend_finishes : f.app_finishes) == 0,
               "Close finished the destination before delayed lane data arrived");
    twfRequire(lineIsAlive(upload ? f.server_main : f.client_main),
               "Close destroyed its destination while earlier bytes remained in flight");
    const wire_piece_t *window = upload ? f.lanes[0].download.head : f.lanes[0].upload.head;
    twfRequire(window && ! window->finish && ! window->next && window->length == kStripeHeaderSize &&
                   window->bytes[0] == kStripeWindow && GET_BE64(window->bytes + 8) == kStripeMaxFrame &&
                   GET_BE64(window->bytes + 16) == 1,
               "CLOSE or out-of-order DATA granted credit across a gap");
    pump(311);
    requirePattern(upload, length, 91);
    twfRequire((upload ? f.backend_finishes : f.app_finishes) == 1,
               "complete final offset did not finish the destination exactly once");
    twfRequire((upload ? f.upload_at_finish : f.download_at_finish) == length,
               "destination received Finish before it had every accepted application byte");
    teardown();
}

static void caseCloseAtQuiescence(bool upload)
{
    twfSetCase("a parked Stripe CLOSE cannot start a drain after quiescence");
    setup(8);
    start(SIZE_MAX);
    tunnel_t *receiver = upload ? f.server : f.client;
    line_t       *lane     = upload ? f.lanes[0].server : f.lanes[0].client;
    wire_queue_t *controls = upload ? &f.lanes[0].upload : &f.lanes[0].download;
    tunnelHoldInput(receiver, lane, upload);
    tunnelCloseFrom(upload ? f.application : f.backend, upload ? f.client_main : f.server_main);
    ownerTurn();
    twfRequire(controls->head && controls->head->bytes[0] == kStripeClose && deliver(0, upload, SIZE_MAX) &&
                   tunnelReceiverPayloadPending(receiver, lane, upload),
               "peer CLOSE did not park at Stripe before shutdown");
    teardown();
    twfRequire((upload ? f.backend_aborts : f.app_aborts) == 1, "a parked CLOSE completed normally during shutdown");
}

static void caseJoinAtQuiescence(void)
{
    twfSetCase("the final Stripe JOIN cannot open a service during worker drain");
    setup(8);
    startApplication();
    ownerTurn();
    twfRequire(f.lane_count == 8 && ! f.backend_inits, "unexpected service before the first JOIN");
    for (unsigned i = 1; i < f.lane_count; ++i)
        twfRequire(deliver(i, true, SIZE_MAX), "missing Stripe introduction");
    line_t *lane = f.lanes[0].server;
    twfRequire(deliver(0, true, 11), "missing split JOIN prefix");
    tunnelHoldInput(f.server, lane, true);
    twfRequire(deliver(0, true, SIZE_MAX) && tunnelReceiverPayloadPending(f.server, lane, true),
               "final JOIN suffix did not park at Stripe before shutdown");
    teardown();
    twfRequire(! f.backend_inits && ! f.server_main && f.app_aborts == 1,
               "worker drain opened a service or left the incomplete group active");
}

static void caseDuplexReceiveWindow(void)
{
    twfSetCase("ConnectionStripe independently reopens simultaneously full upload and download windows");
    setup(8);
    start(SIZE_MAX);
    tunnelHoldPressure(f.backend, f.server_main, true);
    tunnelHoldPressure(f.application, f.client_main, false);
    const size_t length = 2 * kTestWindow + 71;
    sendPattern(true, length, 13);
    sendPattern(false, length, 193);
    pump(SIZE_MAX);
    twfRequire(f.upload_length == 0 && f.download_length == 0 && f.app_pauses != 0 && f.backend_pauses != 0,
               "simultaneously full windows failed to retain both streams and hold both producers");
    tunnelReleaseUpstreamInput(f.backend, f.server_main);
    pump(401);
    requirePattern(true, length, 13);
    twfRequire(f.download_length == 0, "upload Resume released the independent download hold");
    tunnelReleaseDownstreamInput(f.application, f.client_main);
    pump(401);
    requirePattern(false, length, 193);
    teardown();
}

static void caseFrameWindow(bool upload)
{
    twfSetCase("ConnectionStripe frame-count credit bounds many tiny out-of-order frames");
    setup(8);
    start(SIZE_MAX);
    if (upload)
        tunnelHoldPressure(f.backend, f.server_main, true);
    else
        tunnelHoldPressure(f.application, f.client_main, false);
    for (unsigned i = 0; i < 511; ++i)
    {
        const uint8_t byte = (uint8_t) (i * 137U + 51U);
        if (upload)
            tunnelNextUpstreamPayload(f.application, f.client_main, payload(&byte, 1));
        else
            tunnelPrevDownstreamPayload(f.backend, f.server_main, payload(&byte, 1));
    }
    pump(7);
    twfRequire((upload ? f.app_pauses : f.backend_pauses) != 0,
               "frame-count receive credit did not bound tiny-frame retention");
    twfRequire((upload ? f.upload_length : f.download_length) == 0,
               "tiny frames bypassed application receive pressure");
    if (upload)
        tunnelReleaseUpstreamInput(f.backend, f.server_main);
    else
        tunnelReleaseDownstreamInput(f.application, f.client_main);
    pump(7);
    requirePattern(upload, 511, 51);
    teardown();
}

static void caseInvalidJoin(unsigned mode)
{
    twfSetCase("ConnectionStripe rejects duplicate, inconsistent and malformed introductions");
    setup(8);
    startApplication();
    ownerTurn();
    twfRequire(f.lane_count == 8, "invalid introduction fixture did not receive eight transports");
    wire_piece_t *join = f.lanes[1].upload.head;
    twfRequire(join != NULL && join->length == 48 && join->bytes[0] == 1,
               "client introduction differs from the ConnectionStripe wire contract");
    switch (mode)
    {
    case 0:
        join->bytes[40] = join->bytes[41] = 0; /* Duplicate lane zero. */
        break;
    case 1:
        join->bytes[43] = 7; /* The same session announced a different group size. */
        break;
    case 2:
        join->bytes[41] = 8; /* Index outside the announced group. */
        break;
    case 3:
        join->bytes[43] = 33; /* Group exceeds the protocol's limit. */
        break;
    case 4:
        join->bytes[1] = 1; /* Reserved header bits. */
        break;
    case 5:
        memoryZero(join->bytes + 44, 4); /* Zero receive window. */
        break;
    default:
        twfRequire(false, "unknown malformed introduction fixture");
    }
    deliver(0, true, SIZE_MAX);
    deliver(1, true, SIZE_MAX);
    pump(SIZE_MAX);
    twfRequire(f.backend_inits == 0 && ! lineIsAlive(f.client_main),
               "invalid introduction opened an application or left its client alive");
    teardown();
}

static void caseInvalidData(unsigned mode)
{
    twfSetCase("ConnectionStripe rejects malformed DATA without delivering attacker-selected ranges");
    setup(8);
    start(SIZE_MAX);
    sendPattern(true, 16384, 23);
    ownerTurn();
    wire_piece_t *data = NULL;
    for (unsigned i = 0; i < f.lane_count && data == NULL; ++i)
        if (f.lanes[i].upload.head != NULL && f.lanes[i].upload.head->bytes[0] == 3)
            data = f.lanes[i].upload.head;
    twfRequire(data != NULL && data->length == 24 + 16384, "fixture did not capture a complete DATA frame");
    switch (mode)
    {
    case 0:
        data->bytes[7] = 1; /* 16385-byte declaration exceeds the frame bound. */
        break;
    case 1:
        memorySet(data->bytes + 8, 0xFF, 8); /* Offset cannot fit the receive window. */
        break;
    case 2:
        memorySet(data->bytes + 16, 0xFF, 8); /* Frame index cannot fit the receive window. */
        break;
    case 3:
        data->bytes[0] = 0xFF; /* Unknown frame type. */
        break;
    case 4:
        data->bytes[3] = 1; /* Nonzero reserved bits. */
        break;
    default:
        twfRequire(false, "unknown malformed DATA fixture");
    }
    pump(257);
    twfRequire(f.upload_length == 0 && ! lineIsAlive(f.client_main) && ! lineIsAlive(f.server_main),
               "malformed DATA escaped its bounds or failed to abort the session");
    teardown();
}

static wire_queue_t *captureTwoDataRecords(bool upload, uint8_t seed)
{
    sendPattern(upload, 32749, seed);
    // Both records use one lane. Its first cross-line handoff must
    // settle before the pump can submit the second.
    ownerTurn();
    ownerTurn();
    wire_queue_t *queue = upload ? &f.lanes[0].upload : &f.lanes[0].download;
    wire_piece_t *first = queue->head, *second = first ? first->next : NULL;
    twfRequire(second && ! second->next && first->bytes[0] == kStripeData && second->bytes[0] == kStripeData,
               "fixture did not capture two complete DATA frames");
    return queue;
}

static void caseDuplicateOrOverlap(bool upload, bool duplicate)
{
    twfSetCase("Stripe recycles rejected duplicate and overlapping DATA before session abort");
    setup(1);
    start(SIZE_MAX);
    if (upload)
        tunnelHoldPressure(f.backend, f.server_main, true);
    else
        tunnelHoldPressure(f.application, f.client_main, false);
    wire_piece_t *second = captureTwoDataRecords(upload, 23)->head->next;
    PUT_BE64(second->bytes + 8, duplicate ? 0 : 1);
    if (duplicate)
        PUT_BE64(second->bytes + 16, 0);
    pump(SIZE_MAX);
    twfRequire(f.upload_length == 0 && f.download_length == 0 && ! lineIsAlive(f.client_main) &&
                   ! lineIsAlive(f.server_main),
               "duplicate or overlapping DATA escaped rejection");
    teardown();
}

static void caseInvalidWindow(unsigned mode)
{
    twfSetCase("ConnectionStripe rejects WINDOW byte/frame boundaries which do not match sent records");
    setup(8);
    start(SIZE_MAX);
    sendPattern(true, 16384, 23);
    ownerTurn();
    for (unsigned i = 0; i < f.lane_count; ++i)
        while (deliver(i, true, SIZE_MAX))
            ;
    ownerTurn();
    wire_piece_t *window = f.lanes[0].download.head;
    twfRequire(window != NULL && window->length == 24 && window->bytes[0] == 4 && window->bytes[23] == 1,
               "fixture did not capture credit for exactly one transmitted record");
    switch (mode)
    {
    case 0:
        memoryZero(window->bytes + 8, 8);
        window->bytes[15] = 1; /* Within the sent range, but not the record end. */
        break;
    case 1:
        window->bytes[23] = 0; /* Advances bytes without acknowledging a record. */
        break;
    case 2:
        window->bytes[23] = 2; /* Acknowledges a record that has never been sent. */
        break;
    case 3:
        memorySet(window->bytes + 8, 0xFF, 8); /* Advances beyond every sent byte. */
        break;
    default:
        twfRequire(false, "unknown malformed WINDOW fixture");
    }
    pump(7);
    twfRequire(! lineIsAlive(f.client_main) && ! lineIsAlive(f.server_main) && f.app_aborts == 1 &&
                   f.backend_aborts == 1,
               "inconsistent receive credit did not terminate the invalid session");
    teardown();
}

static void caseReentrant(unsigned mode)
{
    twfSetCase("ConnectionStripe synchronous application rejection settles every line");
    setup(8);
    f.reject_backend_init        = mode == 0;
    f.reject_application_est     = mode == 1;
    f.reject_backend_payload     = mode == 2;
    f.reject_application_payload = mode == 3;
    f.reject_upload_output       = mode == 4;
    f.reject_download_output     = mode == 5;
    start(SIZE_MAX);
    if (mode == 2 || mode == 4)
        sendPattern(true, 32749, 71);
    else if (mode == 3 || mode == 5)
        sendPattern(false, 32749, 71);
    pump(SIZE_MAX);
    twfRequire(! lineIsAlive(f.client_main), "synchronous rejection left the client application alive");
    if (f.server_main != NULL)
        twfRequire(! lineIsAlive(f.server_main), "synchronous rejection left the owned backend line alive");
    teardown();
}

static void caseSettings(void)
{
    twfSetCase("ConnectionStripe rejects malformed connection counts and resource limits");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 64 * 1024, 64);
    const struct
    {
        const char *settings;
        bool        client, server;
        bool        add_connections;
    } cases[] = {
        {"{}", false, true, false},
        {"{\"connections\":1}", true, false, false},
        {"{\"connections\":8}", true, false, false},
        {"{\"connections\":32}", true, false, false},
        {"{\"connections\":0}", false, false, false},
        {"{\"connections\":33}", false, false, false},
        {"{\"connections\":-1}", false, false, false},
        {"{\"connections\":1.5}", false, false, false},
        {"{\"connections\":null}", false, false, false},
        {"{\"connections\":true}", false, false, false},
        {"{\"connections\":\"8\"}", false, false, false},
        {"{\"connections\":8,\"connections\":8}", false, false, false},
        {"{\"max-connections\":1}", false, true, true},
        {"{\"max-connections\":32}", false, true, true},
        {"{\"max-connections\":33}", false, false, true},
        {"{\"max-connections\":null}", false, false, true},
        {"{\"receive-window-bytes\":16384}", true, true, true},
        {"{\"receive-window-bytes\":16777216}", true, true, true},
        {"{\"receive-window-bytes\":16383}", false, false, true},
        {"{\"receive-window-bytes\":16777217}", false, false, true},
        {"{\"receive-window-bytes\":null}", false, false, true},
        {"{\"receive-window-bytes\":16384.5}", false, false, true},
        {"{\"max-buffered-bytes\":65536}", true, true, true},
        {"{\"max-buffered-bytes\":67108864}", true, true, true},
        {"{\"max-buffered-bytes\":65535}", false, false, true},
        {"{\"max-buffered-bytes\":67108865}", false, false, true},
        {"{\"max-buffered-bytes\":\"4194304\"}", false, false, true},
        {"{\"setup-timeout-ms\":1,\"drain-timeout-ms\":600000}", true, true, true},
        {"{\"setup-timeout-ms\":0}", false, false, true},
        {"{\"drain-timeout-ms\":600001}", false, false, true},
        {"{\"max-sessions\":1}", true, true, true},
        {"{\"max-sessions\":65536}", true, true, true},
        {"{\"max-sessions\":65537}", false, false, true},
        {"{\"max-pending-connections\":1}", false, true, true},
        {"{\"max-pending-connections\":65536}", false, true, true},
        {"{\"max-pending-connections\":65537}", false, false, true},
        {"{\"connection\":8}", false, false, true},
        {"{\"connections\\u0000suffix\":8}", false, false, false},
        {"{\"max-sessions\\u0000suffix\":1}", false, false, true},
        {"[]", false, false, false},
        {"null", false, false, false},
    };
    for (unsigned role = 0; role < 2; ++role)
        for (unsigned i = 0; i < ARRAY_SIZE(cases); ++i)
        {
            twfSetCase(cases[i].settings);
            node_t node             = role == 0 ? nodeConnectionStripeClientGet() : nodeConnectionStripeServerGet();
            node.name               = (char *) "configuration-fixture";
            node.next               = (char *) "fixture-neighbor";
            node.node_settings_json = cJSON_Parse(cases[i].settings);
            twfRequire(node.node_settings_json != NULL, "fixture settings failed to parse");
            if (role == 0 && cases[i].add_connections)
                cJSON_AddNumberToObject(node.node_settings_json, "connections", 8);
            tunnel_t *instance = node.createHandle(&node);
            twfRequire((instance != NULL) == (role == 0 ? cases[i].client : cases[i].server),
                       "stripe constructor accepted an invalid setting or rejected a valid boundary");
            if (instance != NULL)
                instance->onDestroy(instance, wwLifecycleStartupRollback());
            cJSON_Delete(node.node_settings_json);
            memoryFree(node.type);
        }
    twfWorkerEnvTeardown(&env);
}

static unsigned timers_until_quiesce, timers_until_refusal;

wtimer_t *__real_wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t timeout_ms, uint32_t repeat);
wtimer_t *__wrap_wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t timeout_ms, uint32_t repeat);
wtimer_t *__wrap_wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t timeout_ms, uint32_t repeat)
{
    if (timers_until_refusal != 0 && --timers_until_refusal == 0)
        return NULL;
    if (timers_until_quiesce != 0 && --timers_until_quiesce == 0)
        discard wloopRequestQuiesce(loop);
    return __real_wtimerAdd(loop, cb, timeout_ms, repeat);
}

static void caseStripeTimerRefused(bool client)
{
    twfSetCase(client ? "Stripe client timer allocation refused" : "Stripe server timer allocation refused");
    setup(1);
    timers_until_refusal = client ? 1 : 2;
    startApplication();
    pump(SIZE_MAX);
    twfRequire(timers_until_refusal == 0 && f.backend_inits == 0 && (client ? f.app_finishes : f.app_aborts) == 1 &&
                   ! lineIsAlive(f.client_main),
               "timer refusal retained the group or reached the backend");
    twfRequire(f.lane_count == (client ? 0U : 1U), "timer refusal published a new lane");
    teardown();
}

static void caseDelayedTransportPressure(bool last)
{
    twfSetCase("Stripe checks yielded pressure between records and before final producer Resume");
    setup(1);
    start(SIZE_MAX);
    const unsigned resumes = f.app_resumes;
    const size_t   length  = last ? kStripeMaxFrame : kStripeMaxFrame + 1;
    tunnelHoldPressure(f.client_transport, f.lanes[0].client, true);
    sendPattern(true, length, 42);
    f.delayed_pause = true;
    tunnelReleaseUpstreamInput(f.client_transport, f.lanes[0].client);
    ownerTurn();
    twfRequire(! f.delayed_pause && lineRunnableEventCount(f.lanes[0].client) != 0,
               "transport feedback did not cross a dispatcher yield");
    twfRequire(f.lanes[0].upload_bytes == kStripeJoinSize + kStripeHeaderSize + kStripeMaxFrame &&
                   f.app_resumes == resumes,
               "pending feedback allowed a second record or producer Resume");
    ownerTurn();
    twfRequire(f.lanes[0].upload_bytes == kStripeJoinSize + kStripeHeaderSize + kStripeMaxFrame &&
                   f.app_resumes == resumes,
               "late Pause was overwritten by a queued producer release");
    tunnelReleaseUpstreamInput(f.client_transport, f.lanes[0].client);
    pump(SIZE_MAX);
    requirePattern(true, length, 42);
    twfRequire(f.app_resumes == resumes + 1, "deferred feedback lost producer Resume");
    teardown();
}

static void caseIndependentTransportPressure(void)
{
    twfSetCase("a pending Pause on one Stripe lane leaves its sibling writable across a yield");
    setup(2);
    start(SIZE_MAX);
    const unsigned pauses = f.app_pauses;
    f.delayed_pause       = true;
    sendPattern(true, kStripeMaxFrame + 1U, 55);
    ownerTurn();
    twfRequire(! f.delayed_pause && lineRunnableEventCount(f.lanes[0].client) &&
                   f.lanes[0].upload_bytes == kStripeJoinSize + kStripeHeaderSize + kStripeMaxFrame &&
                   f.lanes[1].upload_bytes == kStripeJoinSize + kStripeHeaderSize + 1U && f.app_pauses == pauses,
               "pending pressure on one lane stalled its healthy sibling");
    pump(SIZE_MAX);
    requirePattern(true, kStripeMaxFrame + 1U, 55);
    twfRequire(tunnelConsumerPaused(f.client, f.lanes[0].client, true) &&
                   ! tunnelConsumerPaused(f.client, f.lanes[1].client, true) &&
                   ! tunnelConsumerPaused(f.client, f.client_main, false),
               "one lane's Pause reached a sibling or the opposite application direction");
    teardown();
}

static void caseApplicationDeadline(bool upload)
{
    twfSetCase("Stripe cannot send DATA after an attached application's closing deadline");
    setup(1);
    start(SIZE_MAX);
    line_t   *source = upload ? f.client_main : f.server_main;
    tunnel_t *member = upload ? f.client : f.server;
    // Fill the default 4 MiB queue to high water, then park input ahead of Finish.
    sendPattern(upload, 3U << 20, 33);
    sendPattern(upload, 1, 47);
    GSTATE.line_close_timeout_ms = 25;
    twfSetTimeMS(twfRealTimeMS());
    tunnelCloseFrom(upload ? f.application : f.backend, source);
    twfRequire(lineHasCloseDeadline(source) && tunnelReceiverPayloadPending(member, source, upload) &&
                   ! tunnelDispatchHasRunnableEntries(source),
               "Stripe did not hold application Finish behind input");
    twfSetTimeMS(twfCloseDeadlineMS(source));
    ownerTurn();
    twfRequire(! f.wire_ordinary[upload] && ! f.wire_splice[upload] && source->aborting && ! lineIsAlive(source),
               "an expired application started another lane write");
    twfSetTimeMS(0);
    teardown();
}

static void caseStripeTimerAdmission(bool client)
{
    twfSetCase(client ? "stop request during the first Stripe client timer registration"
                      : "stop request during the first Stripe server timer registration");
    setup(1);
    /* Client Init registers its timer first, then initializes the server carrier. */
    timers_until_quiesce = client ? 1 : 2;
    startApplication();
    twfRequire(timers_until_quiesce == 0 && wloopQuiesceRequested(f.env.loop) && ! wloopIsQuiescing(f.env.loop),
               "selected timer registration did not leave a pending request in the active owner phase");
    twfRequire(f.lane_count == 1 && f.backend_inits == 0 && f.app_finishes == 0 && lineIsAlive(f.client_main) &&
                   wloopNTimers(f.env.loop) != 0,
               "stop request interrupted the admitted Stripe Init or its timer publication");
    teardown();
    twfRequire(f.app_aborts == 1 && f.backend_inits == 0,
               "worker Stop failed to settle the final-turn Stripe group before backend admission");
}

static void caseStripePreReadyFinish(void)
{
    twfSetCase("Stripe drains accepted bytes after the client application finishes before READY");
    setup(2);
    startApplication();
    twfRequire(f.app_established == 1 && f.backend_inits == 0, "fixture already completed group setup");
    const size_t length = 32749;
    sendPattern(true, length, 31);
    tunnelCloseFrom(f.application, f.client_main);

    pump(211);
    requirePattern(true, length, 31);
    twfRequire(f.app_finishes == 0 && f.app_resumes == 0 && f.backend_inits == 1 && f.backend_finishes == 1 &&
                   ! lineIsAlive(f.server_main),
               "pre-READY Finish failed to complete orderly closure on the attached backend");
    teardown();
}

#if WW_HAVE_SPLICE
static void casePausedClientJoinDeadline(void)
{
    twfSetCase("ConnectionStripe setup deadline closes a member still waiting for its JOIN");
    short_setup_deadline = true;
    setup(2);
    short_setup_deadline        = false;
    f.client_transport->fnInitU = pauseClientTransportDuringInit;
    start(SIZE_MAX);
    wwSleepMS(1100);
    discard wloopProcessEvents(f.env.loop, 0);
    twfRequire(f.lanes[0].upload_bytes == 0 && f.backend_inits == 0 && f.app_aborts == 1 &&
                   ! lineIsAlive(f.lanes[0].client) && ! lineIsAlive(f.lanes[1].client),
               "setup timeout did not retire the incomplete group");
    teardown();
}

static void caseStripePreReadyDeadline(void)
{
    twfSetCase("READY leaves the pre-existing client drain deadline armed");
    short_deadline = true;
    setup(1);
    short_deadline = false;
    startApplication();
    sendPattern(true, 17, 23);
    tunnelCloseFrom(f.application, f.client_main);

    /* Deliver JOIN and READY, then withhold the peer's close acknowledgment. */
    ownerTurn();
    twfRequire(deliver(0, true, SIZE_MAX), "missing JOIN before client drain");
    ownerTurn();
    twfRequire(deliver(0, false, SIZE_MAX) && lineIsAlive(f.lanes[0].client),
               "client did not keep its detached group through READY");
    wwSleepMS(1100);
    discard wloopProcessEvents(f.env.loop, 0);
    twfRequire(! lineIsAlive(f.lanes[0].client), "READY canceled the drain deadline");
    teardown();
}
#endif

static void continueJoinFrameDuringInit(tunnel_t *t, line_t *line)
{
    backendInit(t, line);
    tunnelNextUpstreamPayload(f.server_transport, f.lanes[0].server, payload("llo", 3));
}

static input_result_t continueJoinFrameDuringReady(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t    *buf   = inputTake(input);
    const bool ready = sbufGetResidentView(buf).data[0] == kStripeReady;
    captureServerTransportPayload(t, line, buf);
    if (ready)
        tunnelNextUpstreamPayload(f.server_transport, line, payload("llo", 3));
    return kInputReady;
}

static void caseCompletingJoinWithFramePrefix(bool during_init)
{
    twfSetCase(during_init ? "ConnectionStripe JOIN suffix precedes payload reentering backend Init"
                           : "ConnectionStripe JOIN suffix precedes payload reentering READY");
    setup(1);
    if (during_init)
        f.backend->fnInitU = continueJoinFrameDuringInit;
    else
        f.server_transport->fnPayloadD = continueJoinFrameDuringReady;
    startApplication();

    ownerTurn();
    wire_queue_t *wire = &f.lanes[0].upload;
    twfRequire(wire->head != NULL && wire->head == wire->tail && wire->head->length == kStripeJoinSize,
               "expected a single client JOIN");
    uint8_t batch[kStripeJoinSize + kStripeHeaderSize + 2] = {0};
    memoryCopy(batch, wire->head->bytes, kStripeJoinSize);
    memoryFree(wire->head);
    *wire         = (wire_queue_t) {0};
    uint8_t *data = batch + kStripeJoinSize;
    data[0]       = kStripeData;
    PUT_BE32(data + 4, 5);
    memoryCopy(data + kStripeHeaderSize, "he", 2);

    tunnelNextUpstreamPayload(f.server_transport, f.lanes[0].server, payload(batch, sizeof(batch)));
    ownerTurn();
    if (! during_init)
    {
        wire_piece_t *ready = f.lanes[0].download.head;
        twfRequire(ready && ready->length == kStripeHeaderSize && ready->bytes[0] == kStripeReady,
                   "the first owner turn did not submit READY");
        ownerTurn(); // The reply to READY schedules its own pump.
    }
    twfRequire(f.backend_inits == 1 && f.server_main != NULL && lineIsAlive(f.server_main) && f.upload_length == 5 &&
                   memoryEqual(f.upload, "hello", 5),
               "final JOIN and reentrant continuation failed to deliver one ordered frame");
    teardown();
}

static void caseRecordGapBoundaries(void)
{
    twfSetCase("ConnectionStripe missing DATA counts cover exactly the possible byte gaps");
    twfRequire(connectionstripeRecordGapFits(4, 100, 4, 100) && ! connectionstripeRecordGapFits(4, 100, 4, 101),
               "adjacent record boundaries must have equal byte offsets");
    twfRequire(connectionstripeRecordGapFits(4, 100, 6, 102) &&
                   connectionstripeRecordGapFits(4, 100, 6, 100 + 2 * kStripeMaxFrame) &&
                   ! connectionstripeRecordGapFits(4, 100, 6, 101) &&
                   ! connectionstripeRecordGapFits(4, 100, 6, 101 + 2 * kStripeMaxFrame),
               "missing record sizes must include both exact boundaries");
    twfRequire(connectionstripeRecordGapFits(UINT64_MAX - 1, UINT64_MAX - 1, UINT64_MAX, UINT64_MAX) &&
                   ! connectionstripeRecordGapFits(UINT64_MAX, UINT64_MAX, 0, 0) &&
                   ! connectionstripeRecordGapFits(0, 0, UINT64_MAX, UINT64_MAX),
               "record or byte counts wrapped while computing a gap");
}

static void runCases(void)
{
    caseBlockedApplication(true);
    caseBlockedApplication(false);
    caseBlockedReceiveWindow(true);
    caseBlockedReceiveWindow(false);
    caseBlockedLane(1, false);
    caseBlockedLane(2, false);
    caseBlockedLane(1, true);
    caseDelayedTransportPressure(false);
    caseDelayedTransportPressure(true);
    caseIndependentTransportPressure();
    caseStripeTimerRefused(true);
    caseStripeTimerRefused(false);
    caseDuplex(1, SIZE_MAX);
    caseDuplex(8, 317);
    caseDuplex(32, SIZE_MAX);
    caseStripePreReadyFinish();
    caseCompletingJoinWithFramePrefix(true);
    caseCompletingJoinWithFramePrefix(false);
    caseServerFirst();
    casePausedClientJoin();
    caseServerFirstFinishDuringInit();
    caseServerFirstDataBeforeReady();
    caseResumePayload(true, false);
    caseResumePayload(false, false);
    caseResumePayload(true, true);
    caseResumePayload(false, true);
    caseReceiveWindow(true);
    caseReceiveWindow(false);
    caseDuplexReceiveWindow();
    caseDuplicateOrOverlap(true, true);
    caseDuplicateOrOverlap(false, true);
    caseDuplicateOrOverlap(true, false);
    caseDuplicateOrOverlap(false, false);
    caseFrameWindow(true);
    caseFrameWindow(false);
    caseCloseOvertakesData(true);
    caseCloseOvertakesData(false);
    caseCloseAtQuiescence(true);
    caseCloseAtQuiescence(false);
    caseJoinAtQuiescence();
    caseTransportFailure(true, 0);
    caseTransportFailure(false, 0);
    caseTransportFailure(true, 3);
    caseTransportFailure(false, 3);
    caseTruncatedMember(true, true, kStripeJoinSize - 1);
    caseTruncatedMember(true, false, kStripeHeaderSize - 1);
    caseTruncatedMember(false, false, kStripeHeaderSize);
    caseTruncatedMember(true, false, kStripeHeaderSize + 1);
    caseSiblingFinishReentry(true);
    caseSiblingFinishReentry(false);
    caseServerSiblingFinish(kSiblingNormal);
    caseServerSiblingFinish(kSiblingAdmissionClosed);
    caseServerSiblingFinish(kSiblingTimerQuiesced);
    caseServerExpectedTransportFinish(false);
    caseServerExpectedTransportFinish(true);
    for (unsigned mode = 0; mode < 6; ++mode)
        caseInvalidJoin(mode);
    for (unsigned mode = 0; mode < 5; ++mode)
        caseInvalidData(mode);
    for (unsigned mode = 0; mode < 4; ++mode)
        caseInvalidWindow(mode);
    for (unsigned mode = 0; mode < 6; ++mode)
        caseReentrant(mode);
}

#if WW_HAVE_SPLICE
static void caseSpliceDisabled(void)
{
    twfSetCase("Stripe emits ordinary DATA on splice-disabled chains with pipe-backed input");
    setupWithPolicy(2, true, false);
    start(SIZE_MAX);
    const size_t length = 2 * 16384 + 179;
    sendPattern(true, length, 19);
    sendPattern(false, length, 27);
    pump(SIZE_MAX);
    requirePattern(true, length, 19);
    requirePattern(false, length, 27);
    for (unsigned dir = 0; dir < 2; ++dir)
        twfRequire(f.wire_ordinary[dir] != 0 && f.wire_splice[dir] == 0 && f.application_splice[dir] == 0,
                   "a splice-disabled chain forwarded pipe-backed DATA");
    teardown();
}

static void caseSplicePreservation(bool exhausted)
{
    twfSetCase(exhausted ? "Stripe immediate ordinary fallback on pipe refusal" : "Stripe preserves actual DATA pipes");
    setup(2);
    start(SIZE_MAX);
    test_splice_inventory_hold_t held = {0};
    if (exhausted)
        held = testSpliceInventoryHoldAvailable(f.env.pool);
    /* Empty, 1-byte, resident-only, full frame, multi-frame and short tail. */
    sendPattern(true, 0, 19);
    tunnelNextUpstreamPayload(f.application, f.client_main, payload(NULL, 0));
    const size_t length = 2 * 16384 + 179;
    sendPattern(true, length, 19);
    sendPattern(false, length, 27);
    // The test transport supplies its own private pipes. Split every
    // DATA body to require an extraction when the pool has none left.
    pump(exhausted ? 100 : SIZE_MAX);
    requirePattern(true, length, 19);
    requirePattern(false, length, 27);
    for (unsigned dir = 0; dir < 2; ++dir)
        twfRequire(exhausted ? (f.wire_splice[dir] == 0 && f.application_splice[dir] == 0 && f.wire_ordinary[dir] != 0)
                             : (f.wire_splice[dir] != 0 && f.application_splice[dir] != 0),
                   "DATA representation disagrees with available pipes before capture consumption");
    testSpliceInventoryReleaseHeld(&held);
    if (exhausted)
    {
        sendPattern(true, 16384, 31);
        sendPattern(false, 16384, 33);
        pump(SIZE_MAX);
        twfRequire(f.wire_splice[0] && f.wire_splice[1] && f.application_splice[0] && f.application_splice[1],
                   "Stripe did not reuse destination pipes after fallback");
    }
    teardown();
}

static void caseSpliceBatch(bool upload)
{
    twfSetCase("Stripe drains several complete frames from one mixed input");
    setup(1);
    start(SIZE_MAX);
    wire_queue_t *queue = captureTwoDataRecords(upload, 61);
    wire_piece_t *first = queue->head, *second = first->next;
    uint8_t bytes[32749 + 48];
    memoryCopy(bytes, first->bytes, first->length);
    memoryCopy(bytes + first->length, second->bytes, second->length);
    queue->head = queue->tail = NULL;
    memoryFree(first);
    memoryFree(second);
    if (upload)
        tunnelNextUpstreamPayload(f.server_transport, f.lanes[0].server, payload(bytes, sizeof(bytes)));
    else
        tunnelPrevDownstreamPayload(f.client_transport, f.lanes[0].client, payload(bytes, sizeof(bytes)));
    pump(SIZE_MAX);
    requirePattern(upload, 32749, 61);
    teardown();
}

static void caseSpliceCanonicalInput(void)
{
    twfSetCase("Stripe canonicalizes oversized source charge and preserves resident-only input");
    setup(1);
    start(SIZE_MAX);
    /* A tiny logical payload cannot retain arbitrary logical pipe capacity. */
    input_serial = 1;
    sbuf_t *buf  = payload("tiny", 4);
    buf->capacity += 1024 * 1024;
    tunnelNextUpstreamPayload(f.application, f.client_main, buf);
    ownerTurn();
    twfRequire(f.wire_ordinary[1] == 1 && f.wire_splice[1] == 0,
               "oversized splice input bypassed canonical transmit storage");
    /* All bytes are resident padding, even though the wrapper has a pipe flag. */
    input_serial = 0;
    tunnelPrevDownstreamPayload(f.backend, f.server_main, payload("prefix", 6));
    ownerTurn();
    twfRequire(f.wire_ordinary[0] == 1 && f.wire_splice[0] == 0,
               "resident-only input unnecessarily became a pipe body");
    pump(SIZE_MAX);
    twfRequire(f.upload_length == 4 && memoryEqual(f.upload, "tiny", 4) && f.download_length == 6 &&
                   memoryEqual(f.download, "prefix", 6),
               "canonical or resident-only fallback changed bytes");
    teardown();
}

static void caseSpliceRetentionCleanup(unsigned mode)
{
    twfSetCase("Stripe settles retained private pipes on session failure and shutdown");
    short_deadline = mode == 1;
    setup(2);
    short_deadline = false;
    start(SIZE_MAX);
    /* Leave queued transmit source, an incomplete parser body and
     * an out-of-order receive record alive together on both endpoints. */
    tunnelHoldPressure(f.backend, f.server_main, true);
    tunnelHoldPressure(f.application, f.client_main, false);
    sendPattern(true, 32749, 7);
    sendPattern(false, 32749, 9);
    ownerTurn();
    deliver(1, true, SIZE_MAX);
    deliver(1, false, SIZE_MAX);
    deliver(0, true, 25);
    deliver(0, false, 25);
    for (unsigned i = 0; i < f.lane_count; ++i)
    {
        tunnelHoldPressure(f.client_transport, f.lanes[i].client, true);
        tunnelHoldPressure(f.server_transport, f.lanes[i].server, false);
    }
    sendPattern(true, 32749, 13);
    sendPattern(false, 32749, 15);
    if (mode == 0)
        tunnelCloseFrom(f.client_transport, f.lanes[1].client);
    else if (mode == 1)
    {
        tunnelCloseFrom(f.application, f.client_main);

        wwSleepMS(1100);
        discard wloopProcessEvents(f.env.loop, 0);
        for (unsigned i = 0; i < f.lane_count; ++i)
            twfRequire(! lineIsAlive(f.lanes[i].client), "drain timeout did not settle retained pipe input");
    }
    teardown();
}
#endif

int main(void)
{
    twfRequire(globalstateInitializeSecureRandom(), "secure random initialization failed");
    twfRequire(frandGlobalInit(), "fast random global initialization failed");
    frandInit();
    caseSettings();
    caseRecordGapBoundaries();
    caseStripeTimerAdmission(true);
    caseStripeTimerAdmission(false);
    caseApplicationDeadline(true);
    caseApplicationDeadline(false);
    for (reader_case_t mode = kReadersPaused; mode <= kReadersGoneBeforeReady; ++mode)
        caseDepartedReader(mode);
    runCases();
#if WW_HAVE_SPLICE
    splice_inputs = true;
    caseSpliceDisabled();
    caseStripePreReadyDeadline();
    casePausedClientJoinDeadline();
    caseSplicePreservation(false);
    caseSplicePreservation(true);
    caseSpliceBatch(true);
    caseSpliceBatch(false);
    caseSpliceCanonicalInput();
    alternate_ordinary = true;
    runCases();
    caseSpliceRetentionCleanup(0);
    caseSpliceRetentionCleanup(1);
    caseSpliceRetentionCleanup(2);
#endif
    frandThreadCleanup();
    frandGlobalCleanup();
    globalstateDestroySecureRandom();
    puts("connectionstripe_session_test: all cases passed");
    return 0;
}
