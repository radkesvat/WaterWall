/*
 * Covers: socks5server resources.
 * Cases: optionalSettings, roles, queuedBody, remoteReuse
 * CTest: waterwall.socks5server_resources_unit
 */
#include "Socks5Server/interface.h"
#include "Socks5Server/internal.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "socks5server_lines.h"

static bool             measuring;
static unsigned         allocations, inits;
static tunnel_t        *server, *prev, *next;
static tunnel_chain_t  *chain;
static twf_worker_env_t env;
static line_t          *client;

void       *__real_memoryAllocate(size_t size);
void       *__real_memoryCalloc(size_t n, size_t size);
void       *__real_memoryReAllocate(void *p, size_t size);
void       *__wrap_memoryAllocate(size_t size);
void       *__wrap_memoryCalloc(size_t n, size_t size);
void       *__wrap_memoryReAllocate(void *p, size_t size);
static void countAllocation(void)
{
    if (measuring)
        ++allocations;
}

void *__wrap_memoryAllocate(size_t size)
{
    countAllocation();
    return __real_memoryAllocate(size);
}
void *__wrap_memoryCalloc(size_t n, size_t size)
{
    countAllocation();
    return __real_memoryCalloc(n, size);
}
void *__wrap_memoryReAllocate(void *p, size_t size)
{
    countAllocation();
    return __real_memoryReAllocate(p, size);
}
static void noop(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
}
static void initNext(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    ++inits;
}
static input_result_t payload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *b = inputTake(input);
    discard t;
    lineReuseBuffer(l, b);
    return kInputReady;
}
static bool lineInfo(tunnel_t *t, const line_t *l, udplistener_dynamic_line_info_t *out)
{
    discard t;
    discard l;
    *out = (udplistener_dynamic_line_info_t) {.is_dynamic       = true,
                                              .expected_wid     = 0,
                                              .generation       = 1,
                                              .handle           = {.owner_wid = 0, .generation = 1},
                                              .bound_local_port = 1080};
    return true;
}
static void setup(void)
{
    twfWorkerEnvSetup(&env, 8192, 300);
    server = twfSocks5Server();
    prev   = tunnelCreate(NULL, 0, 0);
    next   = tunnelCreate(NULL, 0, 0);
    tunnelBind(prev, server);
    tunnelBind(server, next);
    prev->fnFinishD  = noop;
    prev->fnPayloadD = payload;
    prev->fnEstD                                    = noop;
    next->fnInitU                                   = initNext;
    next->fnPayloadU                                = payload;
    next->fnFinishU                                 = noop;
    tunnel_t *path[]                                = {prev, server, next};
    chain                                           = twfChainCreate(path, ARRAY_SIZE(path), false);
    client                                          = twfObservedLine(prev);
    inits = 0;
}
static void teardown(void)
{
    measuring = false;
    if (lineIsAlive(client))
    {
        tunnelCloseFrom(prev, client);
    }
    twfRequire(twfLineRefCount(client) == 1, "client reference leak");
    twfReleaseObservedLine(client);
    socks5server_tstate_t *ts = tunnelGetState(server);
    if (ts->worker_associations)
    {
        socks5server_assoc_map_t_drop(ts->worker_associations);
        memoryFree(ts->worker_associations);
    }
    twfChainDestroy(chain);
    tunnelDestroy(server);
    tunnelDestroy(prev);
    tunnelDestroy(next);
    twfWorkerEnvTeardown(&env);
}
static void optionalSettings(void)
{
    twfSetCase("server constructor validates optional settings before reserving UDP resources");
    twfWorkerEnvSetup(&env, 8192, 300);
    static const char *const invalid[] = {
        "{\"connect\":\"false\"}",
        "{\"udp\":0}",
        "{\"verbose\":null}",
        "{\"udp\":false,\"connect\":false}",
        "{\"udp\":true}",
        "{\"udp\":true,\"udp-ipv4\":\"127.0.0.1\\u0000more\"}",
        "{\"ipv4\":false}",
        "{\"sweep-interval-ms\":0}",
        "{\"sweep-interval-ms\":12.5}",
        "{\"sweep-interval-ms\":\"1000\"}",
    };
    char   outbound[] = "outbound";
    node_t node       = nodeSocks5ServerGet();
    node.next         = outbound;
    for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i)
    {
        node.node_settings_json = cJSON_Parse(invalid[i]);
        twfRequire(node.node_settings_json != NULL, "invalid constructor JSON fixture");
        cJSON_AddBoolToObject(node.node_settings_json, "no-auth", true);
        twfRequire(socks5serverTunnelCreate(&node) == NULL, invalid[i]);
        cJSON_Delete(node.node_settings_json);
    }

    node.node_settings_json = cJSON_Parse("{\"no-auth\":true}");
    tunnel_t *instance      = socks5serverTunnelCreate(&node);
    twfRequire(instance != NULL, "omitted server options rejected");
    const socks5server_tstate_t *ts = tunnelGetState(instance);
    twfRequire(ts->allow_connect && ! ts->allow_udp && ! ts->verbose, "server defaults changed");
    twfRequire(instance->required_input_upstream == 3 + kSocksAddressMaxEncoded,
               "no-auth server reserved a username/password prefix");
    twfRequire(node.required_padding_left == 0 && ts->worker_associations == NULL,
               "TCP-only server reserved UDP resources");
    socks5serverTunnelDestroy(instance, wwLifecycleStartupRollback());
    cJSON_Delete(node.node_settings_json);
    memoryFree(node.type);

    node      = nodeSocks5ServerGet();
    node.next = outbound;
    node.node_settings_json =
        cJSON_Parse("{\"no-auth\":true,\"connect\":false,\"udp\":true,\"udp-ipv4\":\"127.0.0.1\",\"verbose\":true}");
    instance = socks5serverTunnelCreate(&node);
    twfRequire(instance != NULL, "valid UDP-only settings rejected");
    ts = tunnelGetState(instance);
    twfRequire(! ts->allow_connect && ts->allow_udp && ts->verbose, "server options ignored");
    twfRequire(node.required_padding_left == kSocks5ServerUdpHeaderMaxLen && ts->worker_associations != NULL,
               "UDP server missing header allowance or worker maps");
    socks5serverTunnelDestroy(instance, wwLifecycleStartupRollback());
    cJSON_Delete(node.node_settings_json);
    memoryFree(node.type);
    twfWorkerEnvTeardown(&env);
}

static void roles(bool measure_only)
{
    for (unsigned kind = 0; kind <= kSocks5ServerLineKindRejected; ++kind)
    {
        twfSetCase("role backing allocations and empty destruction");
        setup();
        /* These allocation-only measurements have no flow callbacks. */
        socks5server_lstate_t *ls = lineGetState(client, server);
        allocations = 0;
        measuring   = true;
        socks5serverLinestateInitialize(ls, server, client, (socks5server_line_kind_t) kind);
        measuring = false;
        printf("role %u: %u optional allocations (base line allocated before measurement)\n", kind, allocations);
        if (! measure_only)
            twfRequire(! allocations, "unused role reserved backing storage");
        /* Bare role fixtures have no neighbouring ownership to Finish. */
        socks5serverLinestateDestroy(ls);
        teardown();
    }
}
static sbuf_t *queued_body;
static input_result_t receiveBody(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *b = inputTake(input);
    discard t;
    twfRequire(tunnelIsTransparentForLine(server, l) && b == queued_body, "queued body changed during handoff");
    queued_body = NULL;
    lineReuseBuffer(l, b);
    return kInputReady;
}
static void queueDuringInit(tunnel_t *t, line_t *l)
{
    initNext(t, l);
    const uint32_t length = 1024U * 1024U + 1;
    queued_body           = bufferpoolGetBestFit(env.pool, length, 0);
    sbufSetLength(queued_body, length);
    tunnelNextUpstreamPayload(prev, l, queued_body);
    twfRequire(lineCanStartWork(l, server) && queued_body, "large body interrupted CONNECT Init");
}

static void queuedBody(void)
{
    twfSetCase("large body queued during CONNECT Init");
    setup();
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(client), IP_PROTO_TCP);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(client), IP_PROTO_TCP);
    tunnelNextUpstreamInit(prev, client);
    socks5server_lstate_t *ls                                         = lineGetState(client, server);
    ls->phase                                                         = kSocks5ServerPhaseWaitRequest;
    ((socks5server_tstate_t *) tunnelGetState(server))->allow_connect = true;
    next->fnInitU                                                     = queueDuringInit;
    next->fnPayloadU                                                  = receiveBody;
    const uint8_t request[]                                           = {5, 1, 0, 1, 127, 0, 0, 1, 0, 80};
    sbuf_t       *b                                                   = bufferpoolGetSmallBuffer(env.pool);
    sbufSetLength(b, sizeof(request));
    sbufWrite(b, request, sizeof(request));
    tunnelNextUpstreamPayload(prev, client, b);
    twfRequire(inits == 1 && lineIsAlive(client) && ! queued_body && tunnelIsTransparentForLine(server, client),
               "queued body did not complete through the transparent slot");
    teardown();
}
static void remoteReuse(void)
{
    twfSetCase("remote registry insertion and reuse");
    setup();
    socks5server_tstate_t *ts = tunnelGetState(server);
    ts->workers_count         = 1;
    ts->worker_associations   = memoryAllocateZero(sizeof(*ts->worker_associations));
    ts->dynamic_provider =
        (udplistener_dynamic_provider_t) {.instance = prev, .get_line_info = lineInfo, .close = twfSocks5CloseEndpoint};
    socks5server_lstate_t *ls = lineGetState(client, server);
    udplistener_dynamic_endpoint_handle_t handle       = {.owner_wid = 0, .generation = 1};
    lineGetRoutingContext(client)->local_listener_port = 1080;
    socks5server_assoc_entry_t entry                   = {
                          .generation = 1, .owner_wid = 0, .dynamic_handle = handle, .assigned_port = 1080, .active = true};
    entry.control = twfSocks5Control(prev, server, entry.dynamic_handle);
    twfRequire(socks5server_assoc_map_t_insert(ts->worker_associations, 1, entry).inserted,
               "fixture association insert");
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(client), IP_PROTO_UDP);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(client), IP_PROTO_UDP);
    tunnelNextUpstreamInit(prev, client);
    const uint8_t datagram[] = {0, 0, 0, 1, 127, 0, 0, 1, 0, 80, 'X'};
    for (unsigned attempt = 0; attempt < 2; ++attempt)
    {
        sbuf_t *b = bufferpoolGetSmallBuffer(env.pool);
        sbufSetLength(b, sizeof(datagram));
        memoryCopy(sbufGetMutablePtr(b), datagram, sizeof(datagram));
        tunnelNextUpstreamPayload(prev, client, b);
        twfRequire(lineIsAlive(client), "remote reuse destroyed borrowed client");
        twfRequire(inits == 1 && socks5server_remote_map_t_size(&ls->udp_remote_lines) == 1,
                   "remote registry duplicated an existing backend");
        twfRequire(twfLineRefCount(client) == 3, "remote reuse changed parent reference ownership");
    }
    tunnelCloseFrom(prev, client);
    tunnelCloseFrom(prev, entry.control);
    twfReleaseObservedLine(entry.control);
    teardown();
}
int main(int argc, char **argv)
{
    bool           measure_only = argc > 1 && stringCompare(argv[1], "measure") == 0;
    const uint32_t profiles[]   = {kRamProfileS1Memory,
                                   kRamProfileS2Memory,
                                   kRamProfileM1Memory,
                                   kRamProfileM2Memory,
                                   kRamProfileL1Memory,
                                   kRamProfileL2Memory};
    for (size_t i = 0; i < sizeof(profiles) / sizeof(profiles[0]); ++i)
    {
        GSTATE.ram_profile = profiles[i];
        roles(measure_only);
    }
    if (! measure_only)
    {
        optionalSettings();
        queuedBody();
        remoteReuse();
    }
    return 0;
}
