/*
 * Exercise the TunDevice write wrapper with a refusing lower layer. One
 * attempted write produces one warning and returns the packet to its pool
 * once. Explicit checksum repairs still apply in both trusted modes.
 * CTest: waterwall.tundevice_writer_refusal_log_unit
 */
#include "TunDevice/structure.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

#include "devices/tun/tun.h"
#include "fixtures/managed_lines.h"
#include "fixtures/worker_registry_fixture.h"
#include "loggers/network_logger.h"

typedef struct test_env_s
{
    master_pool_t         *large_master;
    master_pool_t         *small_master;
    master_pool_t         *medium_master;
    master_pool_t         *splice_master;
    buffer_pool_t         *worker_pool;
    buffer_pool_t         *buffer_pools[1];
    wloop_t               *loops[1];
    test_worker_registry_t worker_registry;
} test_env_t;

static bool           device_up = true;
static unsigned       reads;
static unsigned int   refusal_warnings;
static buffer_pool_t *tracked_pool;
static sbuf_t        *tracked_buffer;
static unsigned int   tracked_reuse_count;
static unsigned int   write_calls;
static uint8_t        written_packet[28];

void        __real_bufferpoolReuseBuffer(buffer_pool_t *pool, sbuf_t *buf);
void        __wrap_bufferpoolReuseBuffer(buffer_pool_t *pool, sbuf_t *buf);
static void fillValidIpv4(sbuf_t *buf);

static void countWarnings(int level, const char *buf, int len)
{
    discard buf;
    discard len;
    if (level >= LOG_LEVEL_WARN)
        ++refusal_warnings;
}

void __wrap_bufferpoolReuseBuffer(buffer_pool_t *pool, sbuf_t *buf)
{
    if (pool == tracked_pool && buf == tracked_buffer)
    {
        ++tracked_reuse_count;
    }
    __real_bufferpoolReuseBuffer(pool, buf);
}

/* Lower-layer stand-ins: this test is about the tunnel wrapper's ownership and
 * logging contract, not an OS-specific TUN implementation. */
bool tundeviceIsUp(const tun_device_t *tdev)
{
    return device_up && tdev != NULL;
}

bool tundeviceWrite(tun_device_t *tdev, sbuf_t *buf)
{
    discard tdev;
    require(sbufGetLength(buf) == sizeof(written_packet), "writer fixture packet length changed");
    require(! sbufGetRecalculateChecksum(buf), "writer received an unconsumed checksum request");
    memoryCopy(written_packet, sbufGetRawPtr(buf), sizeof(written_packet));
    ++write_calls;
    LOGW("TunDevice: lower write refusal");
    return false;
}

static uint32_t checksumWords(const uint8_t *bytes, size_t length, uint32_t sum)
{
    for (size_t offset = 0; offset < length; offset += 2)
        sum += GET_BE16(bytes + offset);
    while (sum >> 16)
        sum = (sum & UINT32_C(0xffff)) + (sum >> 16);
    return sum;
}

static void testTrustedRepair(tunnel_t *tunnel, line_t *line, buffer_pool_t *pool)
{
    node_t        *node  = tunnel->node;
    const unsigned saved = node->flags;
    for (unsigned mode = 0; mode < 2; ++mode)
    {
        node->flags = mode == 0 ? kNodeFlagTrustedPacketReceiveChecksumsActive : kNodeFlagTrustedPacketChecksumsActive;
        require(packettunnelTrustedReceiveChecksumsActive(tunnel), "trusted repair fixture did not activate trust");
        for (unsigned requested = 0; requested < 2; ++requested)
        {
            sbuf_t *buf = bufferpoolGetSmallBuffer(pool);
            fillValidIpv4(buf);
            uint8_t original[sizeof(written_packet)];
            memoryCopy(original, sbufGetRawPtr(buf), sizeof(original));
            sbufSetRecalculateChecksum(buf, requested == 0);
            const unsigned calls = write_calls;
            tunnelNextUpStreamPayload(tunnel->prev, line, buf);
            require(write_calls == calls + 1, "trusted repair packet did not reach the writer");
            if (requested == 0)
            {
                require(checksumWords(written_packet, 20, 0) == UINT32_C(0xffff),
                        "trusted mode suppressed explicit IPv4 checksum repair");
                const uint32_t pseudo = checksumWords(written_packet + 12, 8, IP_PROTO_UDP + 8);
                require(GET_BE16(written_packet + 26) != 0 &&
                            checksumWords(written_packet + 20, 8, pseudo) == UINT32_C(0xffff),
                        "trusted mode suppressed explicit UDP checksum repair");
            }
            else
                require(memoryEqual(written_packet, original, sizeof(original)),
                        "a previous marked packet changed the next unrequested packet's checksum bytes");
        }
    }
    node->flags = saved;
}

static void fillValidIpv4(sbuf_t *buf)
{
    enum
    {
        kPacketBytes = 28
    };

    sbufSetLength(buf, kPacketBytes);
    uint8_t *packet = sbufGetMutablePtr(buf);
    memoryZero(packet, kPacketBytes);
    packet[0] = 0x45;
    packet[8] = 64;
    packet[9] = IP_PROTO_UDP;
    PUT_BE16(packet + 2, kPacketBytes);
    PUT_BE32(packet + 12, UINT32_C(0x0A000001));
    PUT_BE32(packet + 16, UINT32_C(0xC0000201));
    PUT_BE16(packet + 20, 5900);
    PUT_BE16(packet + 22, 53);
    PUT_BE16(packet + 24, 8);
}

static void envSetup(test_env_t *env)
{
    memoryZero(env, sizeof(*env));
    env->large_master  = masterpoolCreateWithCapacity(8);
    env->small_master  = masterpoolCreateWithCapacity(8);
    env->medium_master = masterpoolCreateWithCapacity(8);
    env->splice_master = masterpoolCreateWithCapacity(8);
    env->worker_pool   = bufferpoolCreate(env->large_master,
                                        env->medium_master,
                                        env->small_master,
                                        8,
                                        1024,
                                        MEDIUM_BUFFER_SIZE_RAM_HIGH,
                                        256,
                                        1024,
                                        1024);
    require(env->large_master != NULL && env->small_master != NULL && env->worker_pool != NULL,
            "failed to create test pools");

    env->buffer_pools[0]                  = env->worker_pool;
    env->loops[0]                         = (wloop_t *) (void *) env;
    GSTATE.workers_count                  = 1;
    GSTATE.shortcut_buffer_pools          = env->buffer_pools;
    GSTATE.shortcut_loops                 = env->loops;
    GSTATE.masterpool_buffer_pools_large  = env->large_master;
    GSTATE.masterpool_buffer_pools_small  = env->small_master;
    GSTATE.masterpool_buffer_pools_medium = env->medium_master;

    testWorkerRegistryInstall(&env->worker_registry);
    testWorkerBindWID(0);
}

static void envTeardown(test_env_t *env)
{
    testWorkerUnbindWID();
    GSTATE.shortcut_buffer_pools          = NULL;
    GSTATE.shortcut_loops                 = NULL;
    GSTATE.masterpool_buffer_pools_large  = NULL;
    GSTATE.masterpool_buffer_pools_small  = NULL;
    GSTATE.masterpool_buffer_pools_medium = NULL;

    GSTATE.workers_count = 0;
    testWorkerRegistryRestore(&env->worker_registry);

    bufferpoolDestroy(env->worker_pool);
    masterpoolMakeEmpty(env->large_master);
    masterpoolMakeEmpty(env->small_master);
    masterpoolMakeEmpty(env->medium_master);
    masterpoolMakeEmpty(env->splice_master);
    masterpoolDestroy(env->large_master);
    masterpoolDestroy(env->small_master);
    masterpoolDestroy(env->medium_master);
    masterpoolDestroy(env->splice_master);
}

static void receiveFromDevice(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    require(tunnelchainIsWorkerPacketLine(t->chain, line) && lineIsOnCurrentWorker(line),
            "TUN publication missed its chain packet line");
    require(line->routing_context.peer_source_port == 0, "TUN read inherited stale UDP routing metadata");
    ++reads;
    line->routing_context.peer_source_port = 4015;
    lineReuseBuffer(line, buf);
}

int main(void)
{
    testCaseSet("tundevice_writer_refusal_log_test");
    test_env_t env;
    envSetup(&env);

    logger_t *logger = loggerCreate();
    require(logger != NULL, "failed to create network logger");
    loggerSetHandler(logger, countWarnings);
    setNetworkLogger(logger);

    node_t    node   = {.type = (char *) "TunDevice"};
    tunnel_t *tunnel = packettunnelCreate(&node, sizeof(tundevice_tstate_t), 0);
    tunnel_t *peer   = tunnelCreate(NULL, 0, 0);
    require(tunnel != NULL && peer != NULL, "failed to allocate tunnel wrapper fixture");
    peer->fnPayloadD = receiveFromDevice;
    tunnelBind(peer, tunnel);
    tunnel_t       *path[] = {peer, tunnel};
    tunnel_chain_t *chain  = twfChainCreate(path, ARRAY_SIZE(path), true);
    line_t         *line   = tunnelchainGetWorkerPacketLine(chain, 0);
    require(packettunnelConfigureLifecycleAnchor(
                tunnel, "TunDevice", tundeviceTunnelWritePayload, kPacketLifecycleAnchorPublishDownstream) &&
                packettunnelLifecycleAnchorBind(tunnel),
            "TUN publication did not bind to previous");
    line->routing_context.peer_source_port = 3107;

    int                 dummy_tun_device;
    tundevice_tstate_t *state = tunnelGetState(tunnel);
    state->tdev               = (tun_device_t *) &dummy_tun_device;

    sbuf_t *buf = bufferpoolGetSmallBuffer(env.worker_pool);
    fillValidIpv4(buf);
    tracked_pool        = env.worker_pool;
    tracked_buffer      = buf;
    tracked_reuse_count = 0;

    const unsigned int before = refusal_warnings;
    tunnelNextUpStreamPayload(tunnel->prev, line, buf);

    require(write_calls == 1, "TunDevice wrapper did not attempt exactly one lower-layer write");
    require(refusal_warnings == before + 1, "a refused write should emit only the lower-layer warning");
    require(tracked_reuse_count == 1, "TunDevice wrapper did not recycle the refused buffer exactly once");

    tracked_pool   = NULL;
    tracked_buffer = NULL;
    testTrustedRepair(tunnel, line, env.worker_pool);
    tracked_pool        = env.worker_pool;
    tracked_reuse_count = 0;
    for (unsigned i = 0; i < 2; ++i)
    {
        device_up      = i == 0;
        tracked_buffer = bufferpoolGetSmallBuffer(env.worker_pool);
        fillValidIpv4(tracked_buffer);
        tundeviceOnIPPacketReceived(state->tdev, tunnel, tracked_buffer, 0);
        require(tracked_reuse_count == i + 1 && reads == 1, "TUN callback crossed stop or lost a packet");
        require(lineIsAlive(line) && line->routing_context.peer_source_port == 3107,
                "TUN publication replaced the live packet route");
    }
    tracked_pool = NULL;
    twfChainDestroy(chain);
    tunnelDestroy(peer);
    tunnelDestroy(tunnel);
    networkloggerDestroy();
    envTeardown(&env);
    puts("TunDevice writer refusal logging tests passed");
    return 0;
}
