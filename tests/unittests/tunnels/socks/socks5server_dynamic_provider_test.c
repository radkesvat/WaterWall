/*
 * Covers: socks5server dynamic provider; the explicit inputs, callbacks and expected results below
 * define this suite.
 * Cases: testUdpAssociateSuccessFlow, testUdpAssociateActivationFailure, testExpiredControl,
 * testUdpClientDynamicLineValidation, testValidUdpClientAssociationOnNonzeroWorker,
 * testUdpAssociateRejectsForeignPeerHint,
 * testWrongWorkerCallbacksAbortBeforeLineStateAccess, testUdpReplyReentry
 * CTest: waterwall.socks5server_dynamic_provider_unit
 */
#include "Socks5Server/internal.h"
#include "TcpUdpListener/interface.h"
#include "UdpListener/interface.h"
#include "fixtures/failure/tunnel_orderly_shutdown_harness.h"
#include "fixtures/protocols/proxy_deadline.h"
#include "fixtures/raw_line.h"
#include "socks5server_lines.h"

#if defined(OS_UNIX)
#include <sys/mman.h>
#endif

enum
{
    kTestLargeBuffer = 8192,
    kTestLinePoolCap = 8,
};

typedef struct dynamic_mock_provider_s
{
    uint32_t                              open_calls;
    tunnel_t                             *owner;
    udplistener_endpoint_retire_fn        on_retire;
    uint32_t                              activate_calls;
    uint32_t                              close_calls;
    uint32_t                              get_line_info_calls;
    uint64_t                              next_generation;
    uint16_t                              mock_port;
    udplistener_dynamic_endpoint_handle_t last_closed_handle;
    udplistener_dynamic_line_info_t       mock_line_info;
    bool                                  mock_line_is_dynamic;
    bool                                  open_should_fail;
    bool                                  activate_should_fail;
} dynamic_mock_provider_t;

static bool mockOpen(tunnel_t *instance, wid_t worker_wid, const udplistener_dynamic_endpoint_open_request_t *request,
                     udplistener_dynamic_endpoint_open_result_t *result_out)
{
    dynamic_mock_provider_t *mock = *(dynamic_mock_provider_t **) tunnelGetState(instance);
    ++mock->open_calls;
    mock->owner     = request->owner;
    mock->on_retire = request->on_retire;
    if (mock->open_should_fail)
    {
        return false;
    }

    uint64_t gen = ++mock->next_generation;
    *result_out  = (udplistener_dynamic_endpoint_open_result_t) {
         .handle           = {.owner_wid = worker_wid, .generation = gen},
         .bound_local_port = mock->mock_port != 0 ? mock->mock_port : 25000,
    };
    twfRequire(sockaddrSetIpAddressPort(&result_out->bound_local_addr, "127.0.0.1", result_out->bound_local_port) == 0,
               "failed to build mock dynamic endpoint address");
    return true;
}

static bool mockActivate(tunnel_t *instance, udplistener_dynamic_endpoint_handle_t handle)
{
    dynamic_mock_provider_t *mock = *(dynamic_mock_provider_t **) tunnelGetState(instance);
    const socks5server_assoc_entry_t *entry = socks5serverFindWorkerAssociation(mock->owner, handle);
    twfRequire(entry && entry->control, "activation preceded association publication");
    const socks5server_lstate_t *ls = lineGetState(entry->control, mock->owner);
    twfRequire(udplistenerDynamicEndpointHandleEquals(ls->dynamic_handle, handle),
               "activation preceded control handle publication");
    ++mock->activate_calls;
    return ! mock->activate_should_fail;
}

static void mockClose(tunnel_t *instance, udplistener_dynamic_endpoint_handle_t handle)
{
    dynamic_mock_provider_t *mock = *(dynamic_mock_provider_t **) tunnelGetState(instance);
    if (mock->owner)
        twfRequire(! socks5serverFindWorkerAssociation(mock->owner, handle),
                   "provider close preceded association removal");
    ++mock->close_calls;
    mock->last_closed_handle = handle;
}

static bool mockGetLineInfo(tunnel_t *instance, const line_t *line, udplistener_dynamic_line_info_t *info_out)
{
    (void) line;
    dynamic_mock_provider_t *mock = *(dynamic_mock_provider_t **) tunnelGetState(instance);
    ++mock->get_line_info_calls;
    if (info_out != NULL)
    {
        *info_out = mock->mock_line_info;
    }
    return mock->mock_line_is_dynamic;
}

typedef struct test_env_s
{
    twf_worker_env_t        env;
    tunnel_chain_t         *chain;
    tunnel_t               *server;
    tunnel_t               *client_peer;
    tunnel_t               *mock_listener_tunnel;
    line_t                 *control_line;
    dynamic_mock_provider_t mock_provider;
    sbuf_t                 *last_received_payload;
    uint32_t                client_payload_calls;
    uint32_t                client_finish_calls;
} test_env_t;

static unsigned udp_reply_reentry;

static input_result_t clientPeerPayloadD(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t     *buf  = inputTake(input);
    test_env_t *test = *(test_env_t **) tunnelGetState(t);
    (void) l;
    ++test->client_payload_calls;
    if (test->last_received_payload != NULL)
    {
        sbufDestroy(test->last_received_payload);
    }
    test->last_received_payload = buf;
    if (udp_reply_reentry && sbufGetLength(buf) == 10)
    {
        const unsigned action     = udp_reply_reentry;
        udp_reply_reentry         = 0;
        socks5server_lstate_t *ls = lineGetState(l, test->server);
        twfRequire(ls->phase == kSocks5ServerPhaseUdpControl && ls->dynamic_handle.generation,
                   "UDP reply preceded control phase or handle publication");
        const uint8_t request[] = {5, 1, 0, 1, 127, 0, 0, 1, 0, 80};
        sbuf_t       *nested    = bufferpoolGetSmallBuffer(lineGetBufferPool(l));
        sbufSetLength(nested, sizeof(request));
        memoryCopy(sbufGetMutablePtr(nested), request, sizeof(request));
        tunnelNextUpstreamPayload(t, l, nested);
        if (action == 2)
        {
            dynamic_mock_provider_t *provider = &test->mock_provider;
            twfRequire(provider->owner == test->server && provider->on_retire,
                       "provider lacked its terminal loss notification");
            udplistener_dynamic_endpoint_handle_t stale = ls->dynamic_handle;
            ++stale.generation;
            provider->on_retire(provider->owner, stale);
            twfRequire(! l->aborting && socks5serverFindWorkerAssociation(test->server, ls->dynamic_handle),
                       "a stale provider callback retired the live control");
            udplistener_dynamic_endpoint_handle_t handle = ls->dynamic_handle;
            provider->on_retire(provider->owner, handle);
            twfRequire(l->aborting && ! socks5serverFindWorkerAssociation(test->server, handle),
                       "terminal endpoint loss left control admission open before first ingress");
            provider->on_retire(provider->owner, handle);
        }
        if (action == 3)
        {
            tunnelCloseFrom(t, l);
        }
    }
    return kInputReady;
}

static void clientPeerFinishD(tunnel_t *t, line_t *l)
{
    test_env_t *test = *(test_env_t **) tunnelGetState(t);
    (void) l;
    ++test->client_finish_calls;
}

static line_t *createControlLine(test_env_t *test, uint16_t peer_port)
{
    const socks5server_tstate_t *ts   = tunnelGetState(test->server);
    line_t                      *line = twfObservedLine(test->client_peer);
    addresscontextSetIpPortProtocol(lineGetSourceAddressContext(line), &ts->udp_reply_ip, peer_port, IP_PROTO_TCP);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(line), kAddressContextTransportBoth);
    user_handle_t empty_handle = userHandleEmpty();
    lineAddUser(line, &empty_handle, NULL, NULL);

    tunnelNextUpstreamInit(test->client_peer, line);
    twfRequire(addresscontextGetTransportOffer(lineGetDestinationAddressContext(line)) == kAddressContextTransportTcp,
               "a flexible offer on a TCP control line must become TCP");
    return line;
}

static void setupTestEnv(test_env_t *test)
{
    memoryZero(test, sizeof(*test));
    twfWorkerEnvSetup(&test->env, kTestLargeBuffer, 288);

    test->client_peer          = tunnelCreate(NULL, sizeof(test_env_t *), 0);
    test->server               = twfSocks5Server();
    test->mock_listener_tunnel = tunnelCreate(NULL, sizeof(dynamic_mock_provider_t *), 0);
    twfRequire(test->client_peer != NULL && test->server != NULL && test->mock_listener_tunnel != NULL,
               "failed to create test tunnels");

    *(test_env_t **) tunnelGetState(test->client_peer)                       = test;
    test->client_peer->fnPayloadD                                            = clientPeerPayloadD;
    test->client_peer->fnFinishD                                             = clientPeerFinishD;
    *(dynamic_mock_provider_t **) tunnelGetState(test->mock_listener_tunnel) = &test->mock_provider;
    tunnelBind(test->client_peer, test->server);

    tunnel_t *path[]   = {test->client_peer, test->server};
    test->chain        = twfChainCreate(path, ARRAY_SIZE(path), false);

    socks5server_tstate_t *ts = tunnelGetState(test->server);
    ts->allow_connect         = true;
    ts->allow_udp             = true;
    ts->no_auth               = true;
    ts->workers_count         = 1;
    ts->worker_associations   = memoryAllocateZero(sizeof(socks5server_assoc_map_t) * ts->workers_count);
    for (wid_t wid = 0; wid < ts->workers_count; ++wid)
    {
        ts->worker_associations[wid] = socks5server_assoc_map_t_init();
    }
    ts->dynamic_provider = (udplistener_dynamic_provider_t) {
        .instance      = test->mock_listener_tunnel,
        .open          = mockOpen,
        .activate      = mockActivate,
        .close         = mockClose,
        .get_line_info = mockGetLineInfo,
    };
    ts->udp_reply_ip = (ip_addr_t) {.type = IPADDR_TYPE_V4, .u_addr.ip4 = {.addr = 0x0100007F}}; // 127.0.0.1

    test->control_line = createControlLine(test, 12345);
}

static void teardownTestEnv(test_env_t *test)
{
    if (test->last_received_payload != NULL)
    {
        sbufDestroy(test->last_received_payload);
        test->last_received_payload = NULL;
    }

    if (lineIsAlive(test->control_line))
        tunnelCloseFrom(test->client_peer, test->control_line);
    twfReleaseObservedLine(test->control_line);

    socks5server_tstate_t *ts = tunnelGetState(test->server);
    socks5serverTunnelstateDestroy(ts);

    twfChainDestroy(test->chain);
    tunnelDestroy(test->mock_listener_tunnel);
    tunnelDestroy(test->server);
    tunnelDestroy(test->client_peer);
    twfWorkerEnvTeardown(&test->env);
}

static void testUdpAssociateSuccessFlow(void)
{
    twfSetCase("socks5server UDP ASSOCIATE success flow allocates dynamic endpoint");
    test_env_t test;
    setupTestEnv(&test);

    // Method selection handshake
    const uint8_t method_req[] = {0x05, 0x01, 0x00};
    sbuf_t       *req_buf      = bufferpoolGetSmallBuffer(lineGetBufferPool(test.control_line));
    sbufSetLength(req_buf, sizeof(method_req));
    memoryCopy(sbufGetMutablePtr(req_buf), method_req, sizeof(method_req));

    tunnelNextUpstreamPayload(test.client_peer, test.control_line, req_buf);

    twfRequireEqualU32(test.client_payload_calls, 1, "method reply not received");
    twfRequire(test.last_received_payload != NULL, "method reply buffer is null");
    const uint8_t *method_rep = sbufGetRawPtr(test.last_received_payload);
    twfRequireEqualU32(method_rep[0], 0x05, "version mismatch in method reply");
    twfRequireEqualU32(method_rep[1], 0x00, "no-auth method must be accepted");

    // UDP ASSOCIATE command: 05 03 00 01 00 00 00 00 00 00
    const uint8_t assoc_req[] = {0x05, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    req_buf                   = bufferpoolGetSmallBuffer(lineGetBufferPool(test.control_line));
    sbufSetLength(req_buf, sizeof(assoc_req));
    memoryCopy(sbufGetMutablePtr(req_buf), assoc_req, sizeof(assoc_req));

    tunnelNextUpstreamPayload(test.client_peer, test.control_line, req_buf);

    twfRequireEqualU32(test.client_payload_calls, 2, "UDP ASSOCIATE reply not received");
    twfRequireEqualU32(test.mock_provider.open_calls, 1, "provider.open was not called");
    twfRequireEqualU32(test.mock_provider.activate_calls, 1, "provider.activate was not called");

    const uint8_t *assoc_rep = sbufGetRawPtr(test.last_received_payload);
    twfRequireEqualU32(assoc_rep[0], 0x05, "version mismatch in assoc reply");
    twfRequireEqualU32(assoc_rep[1], 0x00, "REP must be 0x00 (success)");

    socks5server_lstate_t *ls = lineGetState(test.control_line, test.server);
    twfRequireEqualU32(ls->phase, kSocks5ServerPhaseUdpControl, "phase must be kSocks5ServerPhaseUdpControl");
    twfRequire(ls->dynamic_handle.generation > 0, "dynamic_handle generation must be set");

    const socks5server_assoc_entry_t *entry = socks5serverFindWorkerAssociation(test.server, ls->dynamic_handle);
    twfRequire(entry && entry->control == test.control_line, "control handle did not identify its association");
    twfRequireEqualU32(entry->assigned_port, 25000, "assigned_port mismatch");

    // Close control line and verify dynamic endpoint cleanup
    line_t *closing_line = test.control_line;
    tunnelCloseFrom(test.server, closing_line);
    twfRequireEqualU32(test.mock_provider.close_calls, 1, "provider.close must be called on control line close");
    twfRequireEqualU32(
        test.mock_provider.last_closed_handle.generation, 1, "closed handle generation must match association");

    twfRequire(! lineIsAlive(closing_line), "local control close left a participant");
    teardownTestEnv(&test);
}

static line_t *createUdpIngressLine(test_env_t *test, uint16_t peer_port)
{
    line_t                      *l  = twfObservedLine(test->client_peer);
    const socks5server_tstate_t *ts = tunnelGetState(test->server);
    addresscontextSetIpPortProtocol(lineGetSourceAddressContext(l), &ts->udp_reply_ip, peer_port, IP_PROTO_UDP);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), IP_PROTO_UDP);
    return l;
}

static void requestUdpAssociation(test_env_t *test, line_t *line)
{
    const uint8_t request[] = {5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0};
    sbuf_t       *buf       = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
    sbufSetLength(buf, sizeof(request));
    memoryCopy(sbufGetMutablePtr(buf), request, sizeof(request));
    tunnelNextUpstreamPayload(test->client_peer, line, buf);
}

static void testUdpAssociateActivationFailure(void)
{
    twfSetCase("socks5server removes only the refused UDP association before provider close");
    test_env_t test;
    setupTestEnv(&test);
    requestUdpAssociation(&test, test.control_line);
    const socks5server_lstate_t                *sibling = lineGetState(test.control_line, test.server);
    const udplistener_dynamic_endpoint_handle_t live    = sibling->dynamic_handle;
    twfRequire(live.generation == 1, "the first association did not activate");

    line_t *refused                         = createControlLine(&test, 12346);
    test.mock_provider.mock_port            = 25001;
    test.mock_provider.activate_should_fail = true;
    requestUdpAssociation(&test, refused);
    twfRequire(test.mock_provider.activate_calls == 2 && test.mock_provider.close_calls == 1 &&
                   test.mock_provider.last_closed_handle.generation == 2,
               "activation refusal did not close its own endpoint exactly once");
    twfRequire(! lineIsAlive(refused) && test.client_finish_calls == 1 && test.client_payload_calls == 4 &&
                   sbufGetLength(test.last_received_payload) == 10 &&
                   sbufGetRawPtr(test.last_received_payload)[1] == kSocks5ReplyGeneralFailure,
               "activation refusal did not send one failure reply and finish its control");
    twfReleaseObservedLine(refused);
    const socks5server_assoc_entry_t *entry = socks5serverFindWorkerAssociation(test.server, live);
    twfRequire(entry && entry->control == test.control_line && lineCanStartWork(test.control_line, test.server),
               "activation refusal retired the sibling association");
    teardownTestEnv(&test);
}

static void testExpiredControl(void)
{
    twfSetCase("a published UDP endpoint rejects new ingress after its TCP control deadline");
    twfSetTimeMS(twfRealTimeMS());
    test_env_t test;
    setupTestEnv(&test);
    requestUdpAssociation(&test, test.control_line);
    const socks5server_lstate_t *control = lineGetState(test.control_line, test.server);
    twfRequire(control->phase == kSocks5ServerPhaseUdpControl && test.mock_provider.activate_calls == 1,
               "UDP control fixture did not publish an endpoint");
    test.mock_provider.mock_line_is_dynamic = true;
    test.mock_provider.mock_line_info       = (udplistener_dynamic_line_info_t) {
              .is_dynamic       = true,
              .expected_wid     = 0,
              .generation       = control->dynamic_handle.generation,
              .handle           = control->dynamic_handle,
              .bound_local_port = 25000,
    };
    line_t *ingress                                     = createUdpIngressLine(&test, 30000);
    lineGetRoutingContext(ingress)->local_listener_port = 25000;
    twfExpireProxyInput(test.client_peer, test.server, test.control_line, true);
    tunnelNextUpstreamInit(test.client_peer, ingress);
    const socks5server_lstate_t *ls = lineGetState(ingress, test.server);
    twfRequire(ls->kind == kSocks5ServerLineKindRejected && test.control_line->aborting &&
                   ! lineIsAlive(test.control_line) && test.mock_provider.close_calls == 1,
               "published endpoint outlived its expired TCP control");
    tunnelCloseFrom(test.client_peer, ingress);
    twfReleaseObservedLine(ingress);
    teardownTestEnv(&test);
    twfSetTimeMS(0);
}

static void requireRejectedMetadata(test_env_t *test, uint16_t port, const char *reason)
{
    line_t *line                                     = createUdpIngressLine(test, 30006);
    lineGetRoutingContext(line)->local_listener_port = port;
    tunnelNextUpstreamInit(test->client_peer, line);
    const socks5server_lstate_t *ls = lineGetState(line, test->server);
    twfRequire(ls->kind == kSocks5ServerLineKindRejected, reason);
    tunnelCloseFrom(test->client_peer, line);
    twfReleaseObservedLine(line);
}

static void testUdpClientDynamicLineValidation(void)
{
    twfSetCase("socks5server validates dynamic UDP line info against worker-local associations");
    test_env_t test;
    setupTestEnv(&test);

    // Setup an association in worker 0 map
    socks5server_tstate_t     *ts    = tunnelGetState(test.server);
    uint64_t                   gen   = 42;
    socks5server_assoc_entry_t assoc = {
        .assigned_port = 25000,
        .user_handle   = userHandleEmpty(),
        .control       = test.control_line,
    };
    socks5server_lstate_t *control = lineGetState(test.control_line, test.server);
    control->phase                 = kSocks5ServerPhaseUdpControl;
    control->dynamic_handle        = (udplistener_dynamic_endpoint_handle_t) {.owner_wid = 0, .generation = gen};
    socks5server_assoc_map_t_insert(&ts->worker_associations[0], gen, assoc);

    // 1. Line with matching dynamic info
    line_t *valid_udp_line = createUdpIngressLine(&test, 30000);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(valid_udp_line), kAddressContextTransportBoth);
    lineGetRoutingContext(valid_udp_line)->local_listener_port = 25000;
    test.mock_provider.mock_line_is_dynamic                    = true;
    test.mock_provider.mock_line_info                          = (udplistener_dynamic_line_info_t) {
                                 .is_dynamic       = true,
                                 .expected_wid     = 0,
                                 .generation       = gen,
                                 .handle           = {.owner_wid = 0, .generation = gen},
                                 .bound_local_port = 25000,
    };

    tunnelNextUpstreamInit(test.client_peer, valid_udp_line);
    socks5server_lstate_t *valid_ls = lineGetState(valid_udp_line, test.server);
    twfRequireEqualU32(
        valid_ls->kind, kSocks5ServerLineKindUdpClient, "valid dynamic UDP line must be accepted as UdpClient");
    twfRequire(addresscontextGetTransportOffer(lineGetDestinationAddressContext(valid_udp_line)) ==
                   kAddressContextTransportUdp,
               "a flexible offer on a UDP relay line must become UDP");
    twfRequireEqualU32(valid_ls->dynamic_handle.generation, gen, "dynamic handle generation must match");

    /* Delimited malformed addresses are discarded, never joined across datagrams. */
    const uint8_t malformed[][10] = {{0, 0, 0, 3, 0, 0, 80}, {0, 0, 0, 1, 127, 0, 0, 1, 0}, {0, 0, 0, 3, 3, 'a'}};
    const size_t  lengths[]       = {7, 9, 6};
    for (unsigned i = 0; i < 3; ++i)
    {
        sbuf_t *datagram = bufferpoolGetSmallBuffer(lineGetBufferPool(valid_udp_line));
        sbufSetLength(datagram, (uint32_t) lengths[i]);
        memoryCopy(sbufGetMutablePtr(datagram), malformed[i], lengths[i]);
        tunnelNextUpstreamPayload(test.client_peer, valid_udp_line, datagram);
        twfRequire(lineIsAlive(valid_udp_line) && valid_ls->kind == kSocks5ServerLineKindUdpClient &&
                       socks5server_remote_map_t_size(&valid_ls->udp_remote_lines) == 0,
                   "malformed address closed association or created a backend");
    }

    tunnelCloseFrom(test.client_peer, valid_udp_line);
    twfReleaseObservedLine(valid_udp_line);
    valid_udp_line                                             = createUdpIngressLine(&test, 30000);
    lineGetRoutingContext(valid_udp_line)->local_listener_port = 25000;
    tunnelNextUpstreamInit(test.client_peer, valid_udp_line);
    valid_ls = lineGetState(valid_udp_line, test.server);

    /* A matching handle alone never authorizes inconsistent provider metadata
     * or a different listener port. Vary one condition at a time. */
    test.mock_provider.mock_line_info.expected_wid = 1;
    requireRejectedMetadata(&test, 25000, "a local handle masked a different expected worker");
    test.mock_provider.mock_line_info.expected_wid = 0;
    test.mock_provider.mock_line_info.generation   = gen + 1;
    requireRejectedMetadata(&test, 25000, "a local handle masked a different provider generation");
    test.mock_provider.mock_line_info.generation       = gen;
    test.mock_provider.mock_line_info.bound_local_port = 25001;
    requireRejectedMetadata(&test, 25000, "provider port disagreed with the listener");
    requireRejectedMetadata(&test, 25001, "listener and provider used another association's port");

    // 2. Line with unknown / rogue generation
    line_t *rogue_udp_line            = createUdpIngressLine(&test, 30001);
    lineGetRoutingContext(rogue_udp_line)->local_listener_port = 25000;
    test.mock_provider.mock_line_info = (udplistener_dynamic_line_info_t) {
        .is_dynamic       = true,
        .expected_wid     = 0,
        .generation       = 999, // unknown generation
        .handle           = {.owner_wid = 0, .generation = 999},
        .bound_local_port = 25000,
    };

    tunnelNextUpstreamInit(test.client_peer, rogue_udp_line);
    socks5server_lstate_t *rogue_ls = lineGetState(rogue_udp_line, test.server);
    twfRequireEqualU32(rogue_ls->kind,
                       kSocks5ServerLineKindRejected,
                       "rogue dynamic UDP line must be marked kSocks5ServerLineKindRejected");

    line_t *mixed_source = twfObservedLine(test.client_peer);
    addresscontextSetProtocol(lineGetSourceAddressContext(mixed_source), IP_PROTO_TCP);
    addresscontextSetProtocol(lineGetSourceAddressContext(mixed_source), IP_PROTO_UDP);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(mixed_source), kAddressContextTransportBoth);
    tunnelNextUpstreamInit(test.client_peer, mixed_source);
    const socks5server_lstate_t *mixed_ls = lineGetState(mixed_source, test.server);
    twfRequireEqualU32(mixed_ls->kind, kSocks5ServerLineKindRejected, "mixed source admitted an exact ingress role");
    tunnelCloseFrom(test.client_peer, mixed_source);
    twfReleaseObservedLine(mixed_source);

    // Sending payload on rejected line drops safely
    sbuf_t *dummy_buf = bufferpoolGetSmallBuffer(lineGetBufferPool(rogue_udp_line));
    sbufSetLength(dummy_buf, 10);
    tunnelNextUpstreamPayload(test.client_peer, rogue_udp_line, dummy_buf);

    /* An endpoint can be syntactically dynamic yet belong to another (or an
     * unregistered) worker. This is an ordinary fail-closed association
     * mismatch, not a cross-worker control-line operation. */
    line_t *wrong_wid_udp_line                                     = createUdpIngressLine(&test, 30002);
    lineGetRoutingContext(wrong_wid_udp_line)->local_listener_port = 25000;
    test.mock_provider.mock_line_is_dynamic                        = true;
    test.mock_provider.mock_line_info                              = (udplistener_dynamic_line_info_t) {
                                     .is_dynamic       = true,
                                     .expected_wid     = 1,
                                     .generation       = gen,
                                     .handle           = {.owner_wid = 1, .generation = gen},
                                     .bound_local_port = 25000,
    };
    tunnelNextUpstreamInit(test.client_peer, wrong_wid_udp_line);
    socks5server_lstate_t *wrong_wid_ls = lineGetState(wrong_wid_udp_line, test.server);
    twfRequireEqualU32(wrong_wid_ls->kind,
                       kSocks5ServerLineKindRejected,
                       "foreign expected WID must reject UDP without touching the control association");

    line_t *unregistered_wid_udp_line                                     = createUdpIngressLine(&test, 30003);
    lineGetRoutingContext(unregistered_wid_udp_line)->local_listener_port = 25000;
    test.mock_provider.mock_line_info                                     = (udplistener_dynamic_line_info_t) {
                                            .is_dynamic       = true,
                                            .expected_wid     = 2,
                                            .generation       = gen,
                                            .handle           = {.owner_wid = 2, .generation = gen},
                                            .bound_local_port = 25000,
    };
    tunnelNextUpstreamInit(test.client_peer, unregistered_wid_udp_line);
    socks5server_lstate_t *unregistered_wid_ls = lineGetState(unregistered_wid_udp_line, test.server);
    twfRequireEqualU32(unregistered_wid_ls->kind,
                       kSocks5ServerLineKindRejected,
                       "unregistered expected WID must reject UDP without indexing a foreign map");
    twfRequireEqualU32(test.mock_provider.close_calls,
                       0,
                       "ordinary expected-WID mismatch must not close or message the TCP association");
    twfRequireEqualU32(
        test.client_payload_calls, 0, "ordinary expected-WID mismatch must not access the TCP client peer");

    /* A static listener line cannot impersonate one of the dynamically bound
     * association endpoints, even when its source tuple looks plausible. */
    line_t *static_udp_line                                     = createUdpIngressLine(&test, 30004);
    lineGetRoutingContext(static_udp_line)->local_listener_port = 25000;
    test.mock_provider.mock_line_is_dynamic                     = false;
    tunnelNextUpstreamInit(test.client_peer, static_udp_line);
    socks5server_lstate_t *static_ls = lineGetState(static_udp_line, test.server);
    twfRequireEqualU32(static_ls->kind,
                       kSocks5ServerLineKindRejected,
                       "static listener metadata must not authorize a SOCKS UDP client line");
    twfRequireEqualU32(
        test.mock_provider.close_calls, 0, "static listener metadata must not close the TCP association");

    /* A line that passed Init must validate the local association again before
     * its first payload. Removing the old generation models endpoint close
     * followed by a later handle allocation on the same worker. */
    line_t *stale_udp_line                                     = createUdpIngressLine(&test, 30005);
    lineGetRoutingContext(stale_udp_line)->local_listener_port = 25000;
    test.mock_provider.mock_line_is_dynamic                    = true;
    test.mock_provider.mock_line_info                          = (udplistener_dynamic_line_info_t) {
                                 .is_dynamic       = true,
                                 .expected_wid     = 0,
                                 .generation       = gen,
                                 .handle           = {.owner_wid = 0, .generation = gen},
                                 .bound_local_port = 25000,
    };
    tunnelNextUpstreamInit(test.client_peer, stale_udp_line);
    socks5server_lstate_t *stale_ls = lineGetState(stale_udp_line, test.server);
    twfRequireEqualU32(stale_ls->kind,
                       kSocks5ServerLineKindUdpClient,
                       "active association did not accept the stale-generation fixture line at Init");
    socks5server_assoc_map_t_erase(&ts->worker_associations[0], gen);
    dummy_buf = bufferpoolGetSmallBuffer(lineGetBufferPool(stale_udp_line));
    sbufSetLength(dummy_buf, 10);
    tunnelNextUpstreamPayload(test.client_peer, stale_udp_line, dummy_buf);
    twfRequireEqualU32(stale_ls->kind,
                       kSocks5ServerLineKindRejected,
                       "removed association generation did not reject the first UDP payload");
    twfRequireEqualU32(
        test.mock_provider.close_calls, 0, "removed association generation must not close the TCP control line");
    twfRequire(socks5server_assoc_map_t_insert(&ts->worker_associations[0], gen, assoc).inserted,
               "failed to restore the active association for the metadata-mutation case");

    /* Provider metadata is checked again on first payload. A mutable/stale
     * handle therefore rejects only this UDP line and creates no remote. */
    test.mock_provider.mock_line_is_dynamic = false;
    dummy_buf                               = bufferpoolGetSmallBuffer(lineGetBufferPool(valid_udp_line));
    sbufSetLength(dummy_buf, 10);
    tunnelNextUpstreamPayload(test.client_peer, valid_udp_line, dummy_buf);
    twfRequireEqualU32(valid_ls->kind,
                       kSocks5ServerLineKindRejected,
                       "provider metadata changed after Init must reject first UDP payload");
    twfRequireEqualU32(test.mock_provider.close_calls, 0, "stale provider metadata must not close the TCP association");

    line_t *ingress[] = {
        valid_udp_line, rogue_udp_line, wrong_wid_udp_line, unregistered_wid_udp_line, static_udp_line, stale_udp_line};
    for (unsigned i = 0; i < ARRAY_SIZE(ingress); ++i)
    {
        tunnelCloseFrom(test.client_peer, ingress[i]);
        twfReleaseObservedLine(ingress[i]);
    }

    teardownTestEnv(&test);
}

static void testValidUdpClientAssociationOnNonzeroWorker(void)
{
    twfSetCase("socks5server accepts a valid dynamic UDP client on its nonzero owner worker");
    tos_worker_env_t env;
    tosWorkerEnvSetup(&env, 2, kTestLargeBuffer, kTwfDefaultSmallBufferSize);

    dynamic_mock_provider_t mock   = {0};
    tunnel_t               *server          = twfSocks5Server();
    tunnel_t               *provider_tunnel = tunnelCreate(NULL, sizeof(dynamic_mock_provider_t *), 0);
    twfRequire(server != NULL && provider_tunnel != NULL, "failed to allocate nonzero-worker SOCKS fixture tunnels");
    *(dynamic_mock_provider_t **) tunnelGetState(provider_tunnel) = &mock;

    socks5server_tstate_t *ts = tunnelGetState(server);
    ts->workers_count         = 2;
    ts->worker_associations   = memoryAllocateZero(sizeof(socks5server_assoc_map_t) * ts->workers_count);
    twfRequire(ts->worker_associations != NULL, "failed to allocate nonzero-worker SOCKS association maps");
    for (wid_t wid = 0; wid < ts->workers_count; ++wid)
    {
        ts->worker_associations[wid] = socks5server_assoc_map_t_init();
    }
    ts->dynamic_provider = (udplistener_dynamic_provider_t) {
        .instance      = provider_tunnel,
        .open          = mockOpen,
        .activate      = mockActivate,
        .close         = mockClose,
        .get_line_info = mockGetLineInfo,
    };

    const uint64_t                   generation  = 91;
    socks5server_assoc_entry_t       association = {.assigned_port = 25000, .user_handle = userHandleEmpty()};
    mock.mock_line_is_dynamic = true;
    mock.mock_line_info       = (udplistener_dynamic_line_info_t) {
              .is_dynamic       = true,
              .expected_wid     = 1,
              .generation       = generation,
              .handle           = {.owner_wid = 1, .generation = generation},
              .bound_local_port = 25000,
    };

    tunnelBind(provider_tunnel, server);
    tunnel_t       *path[] = {provider_tunnel, server};
    tunnel_chain_t *chain  = twfChainCreateForWorkers(path, ARRAY_SIZE(path), false, 2);
    testWorkerBindWID(1);
    association.control = twfSocks5Control(provider_tunnel, server, mock.mock_line_info.handle);
    twfRequire(socks5server_assoc_map_t_insert(&ts->worker_associations[1], generation, association).inserted,
               "failed to install nonzero-worker SOCKS association");
    line_t   *udp_line = twfObservedLine(provider_tunnel);
    ip_addr_t peer_ip = {.type = IPADDR_TYPE_V4};
    twfRequire(ip4AddrAddressToNetwork("127.0.0.1", &peer_ip.u_addr.ip4) != 0,
               "failed to parse nonzero-worker UDP peer");
    addresscontextSetIpPortProtocol(lineGetSourceAddressContext(udp_line), &peer_ip, 34000, IP_PROTO_UDP);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(udp_line), IP_PROTO_UDP);
    lineGetRoutingContext(udp_line)->local_listener_port = 25000;

    tunnelNextUpstreamInit(provider_tunnel, udp_line);
    socks5server_lstate_t *ls = lineGetState(udp_line, server);
    twfRequireEqualU32(ls->kind,
                       kSocks5ServerLineKindUdpClient,
                       "valid nonzero-worker endpoint metadata did not authorize the UDP client line");
    twfRequireEqualU32(ls->dynamic_handle.owner_wid, 1, "UDP client line lost its nonzero owner WID");
    tunnelCloseFrom(provider_tunnel, udp_line);
    twfReleaseObservedLine(udp_line);
    tunnelCloseFrom(provider_tunnel, association.control);
    twfReleaseObservedLine(association.control);
    twfChainDestroy(chain);

    socks5serverTunnelstateDestroy(ts);
    tunnelDestroy(provider_tunnel);
    tunnelDestroy(server);
    testWorkerBindWID(0);
    tosWorkerEnvTeardown(&env);
}

static void testUdpAssociateRejectsForeignPeerHint(void)
{
    twfSetCase("socks5server rejects UDP ASSOCIATE with a foreign peer IP hint");
    test_env_t test;
    setupTestEnv(&test);

    const uint8_t method_req[] = {0x05, 0x01, 0x00};
    sbuf_t       *req_buf      = bufferpoolGetSmallBuffer(lineGetBufferPool(test.control_line));
    sbufSetLength(req_buf, sizeof(method_req));
    memoryCopy(sbufGetMutablePtr(req_buf), method_req, sizeof(method_req));
    tunnelNextUpstreamPayload(test.client_peer, test.control_line, req_buf);

    /* UDP ASSOCIATE 127.0.0.2:53000 from a control connection at 127.0.0.1. */
    const uint8_t assoc_req[] = {0x05, 0x03, 0x00, 0x01, 0x7F, 0x00, 0x00, 0x02, 0xCF, 0x08};
    req_buf                   = bufferpoolGetSmallBuffer(lineGetBufferPool(test.control_line));
    sbufSetLength(req_buf, sizeof(assoc_req));
    memoryCopy(sbufGetMutablePtr(req_buf), assoc_req, sizeof(assoc_req));
    tunnelNextUpstreamPayload(test.client_peer, test.control_line, req_buf);

    twfRequireEqualU32(test.mock_provider.open_calls, 0, "foreign peer hint must not open a UDP endpoint");
    twfRequireEqualU32(test.client_payload_calls, 2, "foreign peer hint must receive a command failure reply");
    twfRequireEqualU32(
        sbufGetMutablePtr(test.last_received_payload)[1], 0x01, "foreign peer hint must receive general failure");

    twfRequire(! lineIsAlive(test.control_line), "rejected association retained its control line");
    teardownTestEnv(&test);
}

typedef enum socks5server_wrong_worker_entry_e
{
    kSocks5ServerWrongWorkerInit,
    kSocks5ServerWrongWorkerPayload,
} socks5server_wrong_worker_entry_t;

#if defined(OS_UNIX)
static tunnel_t *makeWrongWorkerProtectedTunnel(uint32_t tstate_size, uint32_t lstate_size)
{
    const long page_size_long = sysconf(_SC_PAGESIZE);
    twfRequire(page_size_long > 0, "failed to determine page size for SOCKS wrong-worker tunnel guard test");
    const size_t page_size = (size_t) page_size_long;
    const size_t state_at  = offsetof(tunnel_t, state);
    twfRequire(state_at < page_size, "tunnel header does not fit before SOCKS wrong-worker state guard page");

    uint8_t *mapping = mmap(NULL, page_size * 2U, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    twfRequire(mapping != MAP_FAILED, "failed to allocate SOCKS wrong-worker tunnel guard pages");

    tunnel_t *t    = (tunnel_t *) (mapping + page_size - state_at);
    t->tstate_size = tstate_size;
    t->lstate_size = lstate_size;
    twfRequire(mprotect(mapping + page_size, page_size, PROT_NONE) == 0,
               "failed to protect SOCKS wrong-worker tunnel state page");
    return t;
}

static line_t *makeWrongWorkerProtectedLine(void)
{
    const long page_size_long = sysconf(_SC_PAGESIZE);
    twfRequire(page_size_long > 0, "failed to determine page size for SOCKS wrong-worker guard test");
    const size_t page_size     = (size_t) page_size_long;
    const size_t line_state_at = sizeof(line_t);
    twfRequire(line_state_at < page_size, "line header does not fit before SOCKS wrong-worker guard page");

    uint8_t *mapping = mmap(NULL, page_size * 2U, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    twfRequire(mapping != MAP_FAILED, "failed to allocate SOCKS wrong-worker guard pages");

    line_t *line = (line_t *) (mapping + page_size - line_state_at);
    twfRequire(mprotect(mapping + page_size, page_size, PROT_NONE) == 0,
               "failed to protect SOCKS wrong-worker line state page");
    testRawLineInit(line, 0);
    return line;
}
#endif

static void wrongWorkerEntryBody(void *argument)
{
    const socks5server_wrong_worker_entry_t entry = (socks5server_wrong_worker_entry_t) (uintptr_t) argument;
    test_env_t                              test;
    setupTestEnv(&test);

#if defined(OS_UNIX)
    tunnel_t *server = makeWrongWorkerProtectedTunnel(sizeof(socks5server_tstate_t), sizeof(socks5server_lstate_t));
    line_t   *line   = makeWrongWorkerProtectedLine();
#else
    tunnel_t *server = test.server;
    line_t   *line   = twfLineCreate(server->lstate_size);
#endif

    if (entry == kSocks5ServerWrongWorkerInit)
    {
        testWorkerUnbindWID();
        socks5serverTunnelUpstreamInit(server, line);
        return;
    }

    testWorkerUnbindWID();
    socks5serverTunnelUpstreamPayload(server, line, NULL);
}

static void testWrongWorkerCallbacksAbortBeforeLineStateAccess(void)
{
    twfSetCase("socks5server rejects foreign-worker UDP callbacks before line state access");
    tosResetProcessApi(true);
    tosRequireChildExit("upstream Init from a foreign worker",
                        wrongWorkerEntryBody,
                        (void *) (uintptr_t) kSocks5ServerWrongWorkerInit,
                        kTosChildDirectAbort);
    tosRequireChildExit("upstream Payload from a foreign worker",
                        wrongWorkerEntryBody,
                        (void *) (uintptr_t) kSocks5ServerWrongWorkerPayload,
                        kTosChildDirectAbort);
    tosResetProcessApi(true);
}

static void testUdpReplyReentry(void)
{
    for (unsigned action = 1; action <= 3; ++action)
    {
        twfSetCase("UDP reply reentry discards TCP tail and closes exactly once");
        test_env_t test;
        setupTestEnv(&test);
        line_t *line = test.control_line;
        const uint8_t request[] = {5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0, 'T'};
        sbuf_t       *buf       = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
        sbufSetLength(buf, sizeof(request));
        memoryCopy(sbufGetMutablePtr(buf), request, sizeof(request));
        udp_reply_reentry = action;
        tunnelNextUpstreamPayload(test.client_peer, line, buf);
        twfRequire(test.client_payload_calls == 2 && test.mock_provider.open_calls == 1,
                   "UDP reentry repeated reply or association");
        if (lineIsAlive(line))
        {
            twfRequire(! tunnelInputHasItem(test.server, line, true) && lineRunnableEventCount(line) == 0,
                       "UDP control retained unused TCP tail");
            tunnelCloseFrom(test.client_peer, line);
        }
        twfRequire(test.mock_provider.close_calls == (action != 2) && line->aborting == (action == 2) &&
                       ! test.client_finish_calls,
                   "UDP reentry did not unregister exactly once");
        teardownTestEnv(&test);
    }
}

int main(void)
{
    testUdpReplyReentry();
    testUdpAssociateSuccessFlow();
    testUdpAssociateActivationFailure();
    testExpiredControl();
    testUdpClientDynamicLineValidation();
    testValidUdpClientAssociationOnNonzeroWorker();
    testUdpAssociateRejectsForeignPeerHint();
    testWrongWorkerCallbacksAbortBeforeLineStateAccess();

    puts("socks5server_dynamic_provider_test: all cases passed");
    return 0;
}
