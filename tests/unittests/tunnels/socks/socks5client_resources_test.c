/*
 * Covers: socks5client resources.
 * CTest: waterwall.socks5client_resources_unit
 */
#include "Socks5Client/interface.h"
#include "Socks5Client/internal.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "socks5client_lines.h"

static bool     measuring;
static unsigned allocations;
void           *__real_memoryAllocate(size_t size);
void           *__real_memoryReAllocate(void *p, size_t size);
void           *__wrap_memoryAllocate(size_t size);
void           *__wrap_memoryReAllocate(void *p, size_t size);
static void     countAllocation(void)
{
    if (measuring)
        ++allocations;
}

void *__wrap_memoryAllocate(size_t size)
{
    countAllocation();
    return __real_memoryAllocate(size);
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
static sbuf_t *queued_reply;
static bool    reply_delivered;
static input_result_t receiveReply(tunnel_t *prev, line_t *l, input_t *input)
{
    sbuf_t *b = inputTake(input);
    twfRequire(lineTunnelIsAttached(l, prev->next) && b == queued_reply, "queued reply changed during handoff");
    queued_reply    = NULL;
    reply_delivered = true;
    lineReuseBuffer(l, b);
    return kInputReady;
}
static input_result_t queueDuringTail(tunnel_t *prev, line_t *l, input_t *input)
{
    sbuf_t *tail = inputTake(input);
    lineReuseBuffer(l, tail);
    prev->fnPayloadD      = receiveReply;
    const uint32_t length = 2U * 1024U * 1024U;
    queued_reply          = bufferpoolGetBestFit(lineGetBufferPool(l), length, 0);
    sbufSetLength(queued_reply, length);
    tunnelDownstreamPayload(prev->next, l, queued_reply);
    twfRequire(lineCanStartWork(l, prev->next) && queued_reply, "large reply interrupted the tail callback");
    return kInputReady;
}
static void waitingForCommand(tunnel_t *t, line_t *l)
{
    socks5client_lstate_t *ls = lineGetState(l, t);
    socks5clientLinestateInitialize(ls, t, l, kSocks5ClientLineKindDirect);
    ls->phase = kSocks5ClientPhaseWaitCommand;
    tunnelStartupHold(t, l);
    tunnelNextUpstreamInit(t, l);
}

static void targetAddressLengths(void)
{
    const size_t lengths[] = {0, 255, 256, 257};
    for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); ++i)
    {
        char domain[258];
        memorySet(domain, 'd', lengths[i]);
        domain[lengths[i]]      = '\0';
        node_t node             = nodeSocks5ClientGet();
        node.node_settings_json = cJSON_CreateObject();
        cJSON_AddStringToObject(node.node_settings_json, "target-address", domain);
        cJSON_AddNumberToObject(node.node_settings_json, "port", 80);
        tunnel_t *client = socks5clientTunnelCreate(&node);
        twfRequire((client != NULL) == (lengths[i] == 255), "constructor accepted an invalid domain length");
        if (client != NULL)
        {
            const socks5client_tstate_t *ts = tunnelGetState(client);
            twfRequire(addresscontextIsDomain(&ts->target_addr) && ts->target_addr.domain_len == 255 &&
                           stringLength(ts->target_addr.domain) == 255 &&
                           memoryEqual(ts->target_addr.domain, domain, 255),
                       "constructor truncated the maximum-length domain");
            socks5clientTunnelDestroy(client, wwLifecycleStartupRollback());
        }
        cJSON_Delete(node.node_settings_json);
        memoryFree(node.type);
    }
}

static void optionalSettings(void)
{
    static const char *const invalid[] = {
        "{\"udp-startup-datagrams\":0}",
        "{\"udp-startup-datagrams\":1025}",
        "{\"udp-startup-datagrams\":1.5}",
        "{\"udp-startup-bytes\":0}",
        "{\"udp-startup-bytes\":1048577}",
        "{\"udp-startup-bytes\":false}",
        "{\"protocol\":3}",
        "{\"proto\":null}",
        "{\"proto\":\"udp\\u0000more\"}",
        "{\"verbose\":\"false\"}",
        "{\"user\":false,\"pass\":42}",
        "{\"username\":null,\"password\":null}",
        "{\"user\":\"alice\"}",
        "{\"user\":\"alice\",\"pass\":\"\"}",
        "{\"username\":\"alice\",\"password\":\"a\\u0000b\"}",
    };
    node_t node = nodeSocks5ClientGet();
    for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i)
    {
        node.node_settings_json = cJSON_Parse(invalid[i]);
        twfRequire(node.node_settings_json != NULL, "invalid constructor JSON fixture");
        cJSON_AddStringToObject(node.node_settings_json, "target", "example.com");
        cJSON_AddNumberToObject(node.node_settings_json, "port", 80);
        twfRequire(socks5clientTunnelCreate(&node) == NULL, invalid[i]);
        cJSON_Delete(node.node_settings_json);
    }

    node.node_settings_json = cJSON_Parse("{\"target\":\"example.com\",\"port\":80}");
    tunnel_t *client        = socks5clientTunnelCreate(&node);
    twfRequire(client != NULL, "omitted client options rejected");
    const socks5client_tstate_t *ts = tunnelGetState(client);
    twfRequire(ts->protocol == kSocks5ClientProtocolTcp && ! ts->verbose && ! ts->username && ! ts->password,
               "client defaults changed");
    twfRequire(ts->udp_startup_datagrams == 64 && ts->udp_startup_bytes == 65536, "UDP burst defaults changed");
    socks5clientTunnelDestroy(client, wwLifecycleStartupRollback());

    cJSON_AddStringToObject(node.node_settings_json, "proto", "Udp-Associate");
    cJSON_AddStringToObject(node.node_settings_json, "username", "alice");
    cJSON_AddStringToObject(node.node_settings_json, "password", "test");
    cJSON_AddBoolToObject(node.node_settings_json, "verbose", true);
    cJSON_AddNumberToObject(node.node_settings_json, "udp-startup-datagrams", 1);
    cJSON_AddNumberToObject(node.node_settings_json, "udp-startup-bytes", 1048576);
    client = socks5clientTunnelCreate(&node);
    twfRequire(client != NULL, "valid client aliases rejected");
    ts = tunnelGetState(client);
    twfRequire(ts->protocol == kSocks5ClientProtocolUdp && ts->verbose && ts->username_len == 5 &&
                   ts->password_len == 4 && stringCompare(ts->username, "alice") == 0 &&
                   stringCompare(ts->password, "test") == 0,
               "client aliases ignored");
    twfRequire(ts->udp_startup_datagrams == 1 && ts->udp_startup_bytes == 1048576, "UDP burst settings ignored");
    socks5clientTunnelDestroy(client, wwLifecycleStartupRollback());
    cJSON_Delete(node.node_settings_json);
    memoryFree(node.type);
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
    for (size_t profile = 0; profile < sizeof(profiles) / sizeof(profiles[0]); ++profile)
    {
        GSTATE.ram_profile = profiles[profile];
        twf_worker_env_t env;
        twfWorkerEnvSetup(&env, 8192, 300);
        if (profile == 0 && ! measure_only)
        {
            TEST_RUN_CASE(targetAddressLengths);
            TEST_RUN_CASE(optionalSettings);
        }
        twfSetCase("client role allocations and empty destruction");
        tunnel_t *client = twfSocks5Client();
        tunnel_t *prev = tunnelCreate(NULL, 0, 0), *next = tunnelCreate(NULL, 0, 0);
        tunnelBind(prev, client);
        tunnelBind(client, next);
        prev->fnFinishD = next->fnInitU = next->fnFinishU = noop;
        client->fnInitU                             = waitingForCommand;
        tunnel_t       *path[]                      = {prev, client, next};
        tunnel_chain_t *chain                       = twfChainCreate(path, ARRAY_SIZE(path), false);
        for (unsigned kind = 0; kind <= kSocks5ClientLineKindUdpRelay; ++kind)
        {
            line_t                *l  = twfLineCreate(client->lstate_size);
            socks5client_lstate_t *ls = lineGetState(l, client);
            allocations               = 0;
            measuring                 = true;
            socks5clientLinestateInitialize(ls, client, l, (socks5client_line_kind_t) kind);
            measuring = false;
            printf("profile %u role %u: %u optional allocations (base line excluded)\n",
                   profiles[profile],
                   kind,
                   allocations);
            if (! measure_only)
                twfRequire(allocations == 0, "unused client role reserved storage");
            socks5clientLinestateDestroy(ls);
            twfLineDestroy(l);
        }
        if (! measure_only)
        {
            for (unsigned downstream = 0; downstream < 2; ++downstream)
            {
                twfSetCase(downstream ? "large reply queued during CONNECT" : "client application queue storage limit");
                line_t *l = twfObservedLine(prev);
                addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), IP_PROTO_TCP);
                tunnelNextUpstreamInit(prev, l);
                if (downstream)
                {
                    reply_delivered       = false;
                    prev->fnPayloadD      = queueDuringTail;
                    const uint8_t reply[] = {5, 0, 0, 1, 127, 0, 0, 1, 0, 80, 'x'};
                    sbuf_t       *b       = bufferpoolGetSmallBuffer(env.pool);
                    sbufSetLength(b, sizeof(reply));
                    sbufWrite(b, reply, sizeof(reply));
                    tunnelPrevDownstreamPayload(next, l, b);
                    twfRequire(lineIsAlive(l) && reply_delivered && tunnelIsTransparentForLine(client, l),
                               "queued reply did not complete through the transparent slot");
                    tunnelCloseFrom(prev, l);
                }
                else
                {
                    sbuf_t *b = bufferpoolGetBestFit(env.pool, kSocks5ClientMaxPendingUpBytes + 1, 0);
                    sbufSetLength(b, kSocks5ClientMaxPendingUpBytes + 1);
                    tunnelNextUpstreamPayload(prev, l, b);
                    twfRequire(lineCanStartWork(l, client) &&
                                   lineQueuedCost(l, true).bytes == kSocks5ClientMaxPendingUpBytes + 1,
                               "an in-budget TCP upload hit the separate UDP byte limit");
                    b = twfTrackAcquired(sbufCreateWithPadding(kLinePayloadLimit, 64));
                    sbufSetLength(b, 1);
                    tunnelNextUpstreamPayload(prev, l, b);
                    twfRequire(l->aborting && ! lineQueuedCost(l, true).charge,
                               "queued storage overflow missed abort or charge release");
                }
                twfRequire(! lineIsAlive(l) && twfLineRefCount(l) == 1,
                           "client teardown leaked ownership or left flow alive");
                twfReleaseObservedLine(l);
            }
        }
        twfChainDestroy(chain);
        tunnelDestroy(client);
        tunnelDestroy(prev);
        tunnelDestroy(next);
        twfWorkerEnvTeardown(&env);
    }
    return 0;
}
