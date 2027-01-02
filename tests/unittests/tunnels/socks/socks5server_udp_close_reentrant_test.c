/*
 * Covers: socks5server udp close reentrant; the explicit inputs, callbacks and expected results below
 * define this suite.
 * Cases: caseClientPayloadCloseDrainsCurrentRemoteSafely, caseRemoteInitCanCloseProviderClientSafely,
 * caseProviderCloseAllowsIndependentRemoteFinish, caseMalformedUdpDetachesClientAndRemote,
 * caseInactiveAssociationReplyClosesOnlyItsRemote,
 * caseOwnerCloseRejectsNextLineDestruction
 * CTest: waterwall.socks5server_udp_close_reentrant_unit
 */
/* A receiver can close a provider, its control line or a sibling while
 * handling a queued response. Confirm no stale association or double
 * notification remains after the dispatcher settles the group. */
#include "Socks5Server/internal.h"

#include "fixtures/failure/tunnel_orderly_shutdown_harness.h"

#include "socks5server_lines.h"

enum
{
    kSocks5ServerCloseTestLargeBuffer = 8192,
    kSocks5ServerCloseRemoteKey       = 0x5A17,
    kSocks5ServerCloseClientPort      = 24000,
    kSocks5ServerCloseListenerPort    = 1080,
    kSocks5ServerCloseRemotePort      = 53,
};

typedef struct socks5server_close_fixture_s
{
    twf_worker_env_t env;
    tunnel_t        *prev;
    tunnel_t        *server;
    tunnel_t        *next;
    tunnel_t        *provider;
    tunnel_chain_t  *chain;
    line_t          *client;
    line_t          *remote;
    line_t          *remote_second;
    line_t          *control;
    uint32_t         client_payload_calls;
    uint32_t         upstream_finish_calls;
    uint32_t         remote_payload_calls;
    uint32_t         remote_init_calls;
    uint32_t         provider_close_calls;
    uint32_t         remote_registry_count_on_finish;
    uint32_t         client_finish_calls;
    bool             provider_closed;
} socks5server_close_fixture_t;

static socks5server_remote_key_t *fixtureKey(hash_t tag)
{
    socks5server_remote_key_t *key = memoryAllocate(sizeof(*key));
    *key                           = (socks5server_remote_key_t) {
                                  .address = {.kind = kSocksAddressIpv4, .length = 4, .bytes = {127, 0, 0, 1}, .port = (uint16_t) tag},
                                  .hash    = tag};
    return key;
}

static ip_addr_t fixtureIpv4(const char *text)
{
    ip_addr_t ip = {.type = IPADDR_TYPE_V4};
    twfRequire(ip4AddrAddressToNetwork(text, &ip.u_addr.ip4) != 0, "failed to parse fixture IPv4 address");
    return ip;
}

static void countNextFinish(tunnel_t *t, line_t *l)
{
    socks5server_close_fixture_t *fixture = *(socks5server_close_fixture_t **) tunnelGetState(t);

    twfRequire(l == fixture->remote, "Socks5Server finished the wrong UDP remote line");
    ++fixture->upstream_finish_calls;
    twfRequireLineStateZeroed(l, fixture->server, "remote state survived into Finish");
    if (fixture->client != NULL && lineIsAlive(fixture->client))
    {
        socks5server_lstate_t *client_ls = lineGetState(fixture->client, fixture->server);
        fixture->remote_registry_count_on_finish =
            (uint32_t) socks5server_remote_map_t_size(&client_ls->udp_remote_lines);
    }
}

static input_result_t closeClientFromPrevPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t                       *buf     = inputTake(input);
    socks5server_close_fixture_t *fixture = *(socks5server_close_fixture_t **) tunnelGetState(t);

    twfRequire(l == fixture->client, "Socks5Server delivered the remote response on the wrong client line");
    ++fixture->client_payload_calls;
    lineReuseBuffer(l, buf);

    tunnelCloseFrom(t, l);
    twfRequire(lineIsAlive(l) && ! lineCanStartWork(l, t), "owner close interrupted its own payload");
    return kInputReady;
}

static void finishClientFromLocalClose(tunnel_t *t, line_t *l)
{
    socks5server_close_fixture_t *fixture = *(socks5server_close_fixture_t **) tunnelGetState(t);
    twfRequire(l == fixture->client && ++fixture->client_finish_calls == 1,
               "local client teardown notified the wrong owner or notified it twice");
    twfRequire(! lineCanStartWork(fixture->remote, fixture->server),
               "client notified its owner before detaching its remote");
    twfRequireLineStateZeroed(l, fixture->server, "local client teardown notified its owner before detaching");
}

static void illegalNextFinishDestroysRemote(tunnel_t *t, line_t *l)
{
    socks5server_close_fixture_t *fixture = *(socks5server_close_fixture_t **) tunnelGetState(t);

    twfRequire(l == fixture->remote, "Socks5Server finished the wrong UDP remote line");
    ++fixture->upstream_finish_calls;

    /* Deliberate invariant violation: next borrows this line and is forbidden
     * to destroy it. The owner close helper must diagnose this rather than
     * accepting the death as a normal re-entrant outcome. */
    lineReleaseUnregistered(l);
}

static bool providerGetDynamicLineInfo(tunnel_t *t, const line_t *line, udplistener_dynamic_line_info_t *info_out)
{
    socks5server_close_fixture_t *fixture = *(socks5server_close_fixture_t **) tunnelGetState(t);

    if (line != fixture->client || ! lineIsAlive((line_t *) line))
    {
        return false;
    }

    *info_out = (udplistener_dynamic_line_info_t) {
        .handle           = {.owner_wid = 0, .generation = 1},
        .expected_wid     = 0,
        .generation       = 1,
        .bound_local_port = kSocks5ServerCloseListenerPort,
        .is_dynamic       = true,
    };
    return true;
}

static void providerCloseDynamicClient(tunnel_t *t, udplistener_dynamic_endpoint_handle_t handle)
{
    socks5server_close_fixture_t *fixture = *(socks5server_close_fixture_t **) tunnelGetState(t);

    twfRequire(udplistenerDynamicEndpointHandleEquals(
                   handle, (udplistener_dynamic_endpoint_handle_t) {.owner_wid = 0, .generation = 1}),
               "provider close received the wrong dynamic endpoint handle");
    twfRequire(! fixture->provider_closed, "provider closed the dynamic endpoint more than once");
    twfRequire(fixture->client != NULL && lineIsAlive(fixture->client), "provider close lost its UDP client line");

    fixture->provider_closed = true;
    ++fixture->provider_close_calls;

    /* The real provider owns the close. Ask its callback to retire the
     * line after this control frame has returned. */
    tunnelDownstreamEst(fixture->prev, fixture->client);
}

static void ownerClose(tunnel_t *t, line_t *l)
{
    tunnelCloseFrom(t, l);
}

static void ready(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
}

static input_result_t receiveDatagram(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t                       *buf     = inputTake(input);
    socks5server_close_fixture_t *fixture = *(socks5server_close_fixture_t **) tunnelGetState(t);
    twfRequire(l == fixture->remote && ! fixture->upstream_finish_calls && sbufGetLength(buf) == 0,
               "first empty datagram crossed the wrong role or followed Finish");
    ++fixture->remote_payload_calls;
    lineReuseBuffer(l, buf);
    return kInputReady;
}

static void closeControlDuringRemoteInit(tunnel_t *t, line_t *l)
{
    socks5server_close_fixture_t *fixture = *(socks5server_close_fixture_t **) tunnelGetState(t);

    twfRequire(l != fixture->client, "remote Init received the UDP client line");
    fixture->remote = l;
    ++fixture->remote_init_calls;
    lineRef(l);
    tunnelDownstreamEst(fixture->prev, fixture->control);
    twfRequire(lineIsAlive(fixture->control) && ! fixture->provider_closed,
               "control close nested in a different line’s Init");
}

static void finishSiblingDuringRemoteFinish(tunnel_t *t, line_t *l)
{
    socks5server_close_fixture_t *fixture = *(socks5server_close_fixture_t **) tunnelGetState(t);
    twfRequire(l == fixture->remote || l == fixture->remote_second,
               "client drain finished an unregistered UDP remote line");
    twfRequire(fixture->provider_closed, "remote notification preceded provider admission close");
    twfRequireLineStateZeroed(fixture->client, fixture->server, "remote observed published client state during close");
    if (++fixture->upstream_finish_calls != 1)
        return;

    line_t                *sibling    = l == fixture->remote ? fixture->remote_second : fixture->remote;
    socks5server_lstate_t *sibling_ls = lineGetState(sibling, fixture->server);
    twfRequire(sibling_ls->client_line == NULL, "second UDP remote retained the closing client association");
    tunnelCloseFrom(t, sibling);
    twfRequire(lineIsAlive(sibling) && ! lineCanStartWork(sibling, t), "sibling close reentered remote Finish");
}

static line_t *fixtureAddUdpRemote(socks5server_close_fixture_t *fixture, hash_t remote_key)
{
    line_t                *remote    = twfObservedLine(fixture->server);
    socks5server_lstate_t *remote_ls = lineGetState(remote, fixture->server);
    socks5server_lstate_t *client_ls = lineGetState(fixture->client, fixture->server);
    socks5serverLinestateInitialize(remote_ls, fixture->server, remote, kSocks5ServerLineKindUdpRemote);
    lineRef(fixture->client);
    remote_ls->client_line          = fixture->client;
    remote_ls->remote_key           = fixtureKey(remote_key);
    remote_ls->dynamic_handle       = client_ls->dynamic_handle;
    const ip_addr_t remote_ip       = fixtureIpv4("198.51.100.20");
    addresscontextSetIpPortProtocol(
        lineGetDestinationAddressContext(remote), &remote_ip, kSocks5ServerCloseRemotePort, IP_PROTO_UDP);
    twfRequire(socks5server_remote_map_t_insert(&client_ls->udp_remote_lines, remote_ls->remote_key, remote).inserted,
               "failed to register fixture UDP remote");
    tunnelNextUpstreamInit(fixture->server, remote);
    return remote;
}

static line_t *fixtureAddAssociation(socks5server_close_fixture_t         *fixture,
                                     udplistener_dynamic_endpoint_handle_t handle, uint16_t port)
{
    socks5server_tstate_t           *ts    = tunnelGetState(fixture->server);
    const socks5server_assoc_entry_t entry = {
        .assigned_port = port,
        .user_handle   = userHandleEmpty(),
        .control       = twfSocks5Control(fixture->prev, fixture->server, handle),
    };
    socks5server_assoc_map_t *map = &ts->worker_associations[handle.owner_wid];
    twfRequire(socks5server_assoc_map_t_insert(map, handle.generation, entry).inserted,
               "failed to register association");
    return entry.control;
}

static void fixtureSetupGroup(socks5server_close_fixture_t *fixture, bool close_on_init)
{
    memoryZero(fixture, sizeof(*fixture));
    twfWorkerEnvSetup(&fixture->env, kSocks5ServerCloseTestLargeBuffer, 288);
    fixture->prev     = tunnelCreate(NULL, sizeof(socks5server_close_fixture_t *), 0);
    fixture->server   = twfSocks5Server();
    fixture->next     = tunnelCreate(NULL, sizeof(socks5server_close_fixture_t *), 0);
    fixture->provider = tunnelCreate(NULL, sizeof(socks5server_close_fixture_t *), 0);
    twfRequire(fixture->prev && fixture->next && fixture->provider, "could not create fixture peers");
    *(socks5server_close_fixture_t **) tunnelGetState(fixture->provider) = fixture;
    *(socks5server_close_fixture_t **) tunnelGetState(fixture->next)     = fixture;
    *(socks5server_close_fixture_t **) tunnelGetState(fixture->prev)     = fixture;
    fixture->prev->fnEstD                                                = ownerClose;
    fixture->prev->fnPayloadD                                            = closeClientFromPrevPayload;
    fixture->next->fnInitU    = close_on_init ? closeControlDuringRemoteInit : ready;
    fixture->next->fnPayloadU = receiveDatagram;
    fixture->next->fnFinishU  = countNextFinish;
    tunnelBind(fixture->prev, fixture->server);
    tunnelBind(fixture->server, fixture->next);
    tunnel_t *path[] = {fixture->prev, fixture->server, fixture->next};
    fixture->chain   = twfChainCreate(path, ARRAY_SIZE(path), false);

    socks5server_tstate_t *ts = tunnelGetState(fixture->server);
    ts->workers_count         = 1;
    ts->allow_udp = ts->no_auth = true;
    ts->worker_associations     = memoryAllocateZero(sizeof(socks5server_assoc_map_t));
    ts->dynamic_provider        = (udplistener_dynamic_provider_t) {
               .instance      = fixture->provider,
               .get_line_info = providerGetDynamicLineInfo,
               .close         = providerCloseDynamicClient,
    };
    const udplistener_dynamic_endpoint_handle_t handle = {.owner_wid = 0, .generation = 1};
    fixture->control             = fixtureAddAssociation(fixture, handle, kSocks5ServerCloseListenerPort);
    fixture->client              = twfObservedLine(fixture->prev);
    const ip_addr_t    client_ip = fixtureIpv4("192.0.2.10");
    routing_context_t *route     = lineGetRoutingContext(fixture->client);
    addresscontextSetIpPortProtocol(&route->src_ctx, &client_ip, kSocks5ServerCloseClientPort, IP_PROTO_UDP);
    addresscontextSetOnlyProtocol(&route->dest_ctx, IP_PROTO_UDP);
    route->peer_source_port    = kSocks5ServerCloseClientPort;
    route->local_listener_port = kSocks5ServerCloseListenerPort;
    tunnelNextUpstreamInit(fixture->prev, fixture->client);

    if (! close_on_init)
        fixture->remote = fixtureAddUdpRemote(fixture, kSocks5ServerCloseRemoteKey);
}

static void fixtureSetup(socks5server_close_fixture_t *fixture)
{
    fixtureSetupGroup(fixture, false);
}

static void fixtureTeardown(socks5server_close_fixture_t *fixture)
{
    if (lineIsAlive(fixture->client))
        tunnelCloseFrom(fixture->prev, fixture->client);
    twfReleaseObservedLine(fixture->client);
    twfReleaseObservedLine(fixture->remote);
    if (fixture->remote_second != NULL)
        twfReleaseObservedLine(fixture->remote_second);
    if (lineIsAlive(fixture->control))
    {
        /* These cases already retired the mock endpoint independently. */
        discard socks5serverDetachUdpAssociation(fixture->server, lineGetState(fixture->control, fixture->server));
        tunnelCloseFrom(fixture->prev, fixture->control);
    }
    twfReleaseObservedLine(fixture->control);
    socks5server_tstate_t *ts = tunnelGetState(fixture->server);
    socks5server_assoc_map_t_drop(ts->worker_associations);
    memoryFree(ts->worker_associations);
    twfChainDestroy(fixture->chain);
    tunnelDestroy(fixture->provider);
    tunnelDestroy(fixture->next);
    tunnelDestroy(fixture->server);
    tunnelDestroy(fixture->prev);
    twfWorkerEnvTeardown(&fixture->env);
}

static void caseClientPayloadCloseDrainsCurrentRemoteSafely(void)
{
    twfSetCase("socks5server client Payload close safely drains the current UDP remote");
    tosResetProcessApi(true);

    socks5server_close_fixture_t fixture;
    fixtureSetup(&fixture);

    sbuf_t *payload = bufferpoolGetSmallBuffer(lineGetBufferPool(fixture.remote));
    sbufSetLength(payload, 1);
    sbufGetMutablePtr(payload)[0] = UINT8_C(0xA5);

    tunnelPrevDownstreamPayload(fixture.next, fixture.remote, payload);

    twfRequireEqualU32(fixture.client_payload_calls, 1, "the remote response did not reach the client owner");
    twfRequireEqualU32(fixture.upstream_finish_calls, 1, "nested client teardown did not finish the remote once");
    twfRequire(! lineIsAlive(fixture.client) && ! lineIsAlive(fixture.remote), "queued close stranded a line");
    twfRequireNoLeakedBuffers();
    tosRequireNoProcessApiCall();
    fixtureTeardown(&fixture);
}

static void caseRemoteInitCanCloseProviderClientSafely(void)
{
    twfSetCase("socks5server remote Init can close the provider-owned UDP client safely");
    tosResetProcessApi(true);

    socks5server_close_fixture_t fixture;
    fixtureSetupGroup(&fixture, true);

    const uint8_t first_datagram[] = {0x00, 0x00, 0x00, 0x01, 198, 51, 100, 20, 0x00, 0x35};
    sbuf_t       *payload          = bufferpoolGetSmallBuffer(lineGetBufferPool(fixture.client));
    sbufSetLength(payload, sizeof(first_datagram));
    memoryCopy(sbufGetMutablePtr(payload), first_datagram, sizeof(first_datagram));
    const uint32_t recycle_count_before = twfRecycleCount();

    tunnelNextUpstreamPayload(fixture.prev, fixture.client, payload);
    twfRequire(fixture.remote_payload_calls == 1, "queued control loss overtook the accepted first datagram");
    twfRequireEqualU32(fixture.remote_init_calls, 1, "the first datagram did not initialize one remote line");
    twfRequireEqualU32(fixture.provider_close_calls, 1, "the provider endpoint did not close exactly once");
    twfRequireEqualU32(fixture.upstream_finish_calls, 1, "the newly-created remote did not finish exactly once");
    twfRequireEqualU32(
        fixture.remote_registry_count_on_finish, 0, "remote Init close left the remote registered on the dead client");
    twfRequireEqualU32(twfRecycleCount(),
                       recycle_count_before + 1U,
                       "the pending first UDP datagram was not recycled exactly once through the captured pool");

    twfRequire(! lineIsAlive(fixture.control) && ! lineIsAlive(fixture.client) && ! lineIsAlive(fixture.remote),
               "control loss stranded a line");
    twfRequireNoLeakedBuffers();
    tosRequireNoProcessApiCall();
    fixtureTeardown(&fixture);
}

static void caseProviderCloseAllowsIndependentRemoteFinish(void)
{
    twfSetCase("socks5server provider close allows an independent sibling Finish");
    tosResetProcessApi(true);

    socks5server_close_fixture_t fixture;
    fixtureSetup(&fixture);
    fixture.remote_second = fixtureAddUdpRemote(&fixture, kSocks5ServerCloseRemoteKey + 1U);
    fixture.next->fnFinishU = finishSiblingDuringRemoteFinish;

    providerCloseDynamicClient(fixture.provider,
                               (udplistener_dynamic_endpoint_handle_t) {.owner_wid = 0, .generation = 1});

    twfRequireEqualU32(fixture.provider_close_calls, 1, "provider endpoint did not finish its client exactly once");
    twfRequireEqualU32(
        fixture.upstream_finish_calls, 1, "the peer should receive only the remote Finish it did not initiate");
    twfRequire(! lineIsAlive(fixture.client) && ! lineIsAlive(fixture.remote) && ! lineIsAlive(fixture.remote_second),
               "multi-remote provider close retained a line");
    twfRequireNoLeakedBuffers();
    tosRequireNoProcessApiCall();
    fixtureTeardown(&fixture);
}

static void caseMalformedUdpDetachesClientAndRemote(void)
{
    twfSetCase("socks5server local UDP failure detaches both roles before notification");
    tosResetProcessApi(true);

    socks5server_close_fixture_t fixture;
    fixtureSetup(&fixture);
    fixture.prev->fnFinishD                = finishClientFromLocalClose;
    fixture.server->fnPayloadU             = socks5serverTunnelUpstreamPayload;
    socks5server_lstate_t *client_ls       = lineGetState(fixture.client, fixture.server);
    client_ls->udp_first_payload_validated = true;

    sbuf_t *payload = bufferpoolGetSmallBuffer(lineGetBufferPool(fixture.client));
    sbufSetLength(payload, 1);
    tunnelNextUpstreamPayload(fixture.prev, fixture.client, payload);

    twfRequireEqualU32(fixture.client_finish_calls, 1, "local client teardown failed to notify its owner");
    twfRequireEqualU32(fixture.upstream_finish_calls, 1, "local client teardown failed to finish its remote");
    twfRequire(! lineIsAlive(fixture.client) && ! lineIsAlive(fixture.remote), "local close retained a line");
    twfRequireNoLeakedBuffers();
    tosRequireNoProcessApiCall();
    fixtureTeardown(&fixture);
}

static void caseInactiveAssociationReplyClosesOnlyItsRemote(void)
{
    twfSetCase("socks5server drops a late UDP remote reply after its association becomes inactive");
    tosResetProcessApi(true);

    socks5server_close_fixture_t fixture;
    fixtureSetup(&fixture);

    const udplistener_dynamic_endpoint_handle_t other = {.owner_wid = 0, .generation = 2};
    line_t *sibling = fixtureAddAssociation(&fixture, other, kSocks5ServerCloseListenerPort + 1);

    discard        socks5serverDetachUdpAssociation(fixture.server, lineGetState(fixture.control, fixture.server));
    const uint32_t recycle_count_before = twfRecycleCount();
    sbuf_t        *payload              = bufferpoolGetSmallBuffer(lineGetBufferPool(fixture.remote));
    sbufSetLength(payload, 1);
    sbufGetMutablePtr(payload)[0] = UINT8_C(0x5A);
    tunnelPrevDownstreamPayload(fixture.next, fixture.remote, payload);

    twfRequireEqualU32(fixture.client_payload_calls,
                       0,
                       "late inactive-association reply emitted UDP client payload or touched its TCP control path");
    twfRequireEqualU32(fixture.upstream_finish_calls,
                       1,
                       "late inactive-association reply did not finish its Socks5Server-owned remote exactly once");
    twfRequireEqualU32(twfRecycleCount(),
                       recycle_count_before + 1U,
                       "late inactive-association reply buffer was not recycled exactly once");
    socks5server_lstate_t *client_ls = lineGetState(fixture.client, fixture.server);
    twfRequireEqualU32((uint32_t) socks5server_remote_map_t_size(&client_ls->udp_remote_lines),
                       0,
                       "late inactive-association reply left its remote registered on the client line");
    const socks5server_assoc_entry_t *unrelated = socks5serverFindWorkerAssociation(fixture.server, other);
    twfRequire(unrelated && unrelated->control == sibling && lineCanStartWork(sibling, fixture.server),
               "late inactive-association reply touched an unrelated live association");
    discard socks5serverDetachUdpAssociation(fixture.server, lineGetState(sibling, fixture.server));
    tunnelCloseFrom(fixture.prev, sibling);
    twfReleaseObservedLine(sibling);
    twfRequire(lineIsAlive(fixture.client) && ! lineIsAlive(fixture.remote),
               "late inactive-association reply retired the wrong line");
    twfRequireNoLeakedBuffers();
    tosRequireNoProcessApiCall();
    fixtureTeardown(&fixture);
}

typedef enum illegal_remote_finish_case_e
{
    kIllegalRemoteFinishDirectClose,
    kIllegalRemoteFinishClientDrain,
} illegal_remote_finish_case_t;

static void illegalRemoteFinishBody(void *argument)
{
    const illegal_remote_finish_case_t close_case = (illegal_remote_finish_case_t) (uintptr_t) argument;

    socks5server_close_fixture_t fixture;
    fixtureSetup(&fixture);
    fixture.next->fnFinishU = illegalNextFinishDestroysRemote;

    if (close_case == kIllegalRemoteFinishClientDrain)
    {
        tunnelCloseFrom(fixture.prev, fixture.client);
        return;
    }

    socks5serverCloseUdpRemoteLine(fixture.server, fixture.remote);
}

/* The dispatcher diagnoses releasing a live participant in every build. */
static void requireOwnedLineDestructionFailure(const char *what, void (*body)(void *), void *argument)
{
    tosRequireChildExit(what, body, argument, kTosChildDirectAbort);
}

static void caseOwnerCloseRejectsNextLineDestruction(void)
{
    twfSetCase("socks5server UDP remote owner rejects next/upstream line destruction");
    tosResetProcessApi(true);

    requireOwnedLineDestructionFailure("next/upstream destruction during direct remote close",
                                       illegalRemoteFinishBody,
                                       (void *) (uintptr_t) kIllegalRemoteFinishDirectClose);
    requireOwnedLineDestructionFailure("next/upstream destruction during client remote drain",
                                       illegalRemoteFinishBody,
                                       (void *) (uintptr_t) kIllegalRemoteFinishClientDrain);

    tosResetProcessApi(true);
}

int main(void)
{
    caseClientPayloadCloseDrainsCurrentRemoteSafely();
    caseRemoteInitCanCloseProviderClientSafely();
    caseProviderCloseAllowsIndependentRemoteFinish();
    caseMalformedUdpDetachesClientAndRemote();
    caseInactiveAssociationReplyClosesOnlyItsRemote();
    caseOwnerCloseRejectsNextLineDestruction();

    puts("socks5server_udp_close_reentrant_test: all cases passed");
    return 0;
}
