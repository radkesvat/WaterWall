/* Actual Encryption constructors and packet callbacks: credential and crypto
 * diagnostics, explicit L3 selection, L4 defaults, both directions, independent
 * packets, and bad-input drops that leave the chain-owned packet line alive.
 * CTest: waterwall.encryption_packet_nodes_unit. */
#include "EncryptionClient/interface.h"
#include "EncryptionCommon/packet.h"
#include "EncryptionCommon/record.h"
#include "EncryptionServer/interface.h"
#include "fixtures/callback_trace.h"
#include "fixtures/managed_lines.h"
#include "fixtures/worker_lines.h"
#include "loggers/network_logger.h"
#include "test_assert.h"

#define require(c, m) TEST_REQUIRE(TEST_FAILURE_EXIT, c, m)

static sbuf_t        *received;
static buffer_pool_t *packet_pool;
static unsigned       deliveries;
static char           last_log[512];

static void captureLog(int level, const char *text, int length)
{
    discard level;
    snprintf(last_log, sizeof(last_log), "%.*s", length, text);
}

static tunnel_t *createNode(bool server, const char *settings)
{
    node_t *node             = memoryAllocateZero(sizeof(*node));
    *node                    = server ? nodeEncryptionServerGet() : nodeEncryptionClientGet();
    node->node_settings_json = cJSON_Parse(settings);
    require(node->node_settings_json != NULL, "invalid test settings");
    tunnel_t *t = node->createHandle(node);
    if (t == NULL)
    {
        cJSON_Delete(node->node_settings_json);
        memoryFree(node->type);
        memoryFree(node);
    }
    return t;
}

static void destroyNode(tunnel_t *t)
{
    node_t *node = tunnelGetNode(t);
    t->onDestroy(t, wwLifecycleStartupRollback());
    cJSON_Delete(node->node_settings_json);
    memoryFree(node->type);
    memoryFree(node);
}

static input_result_t recordPayload(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    require(lineIsAlive(line), "delivered on a dead packet line");
    require(received == NULL, "delivery overwrote an owned buffer");
    received = buf;
    ++deliveries;
    return kInputReady;
}

static sbuf_t *takeReceived(void)
{
    sbuf_t *buf = received;
    require(buf != NULL, "expected packet delivery");
    received = NULL;
    return buf;
}

static sbuf_t *packet(void)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(packet_pool);
    sbufSetLength(buf, 96);
    uint8_t *p = sbufGetMutablePtr(buf);
    memoryZero(p, 96);
    p[0] = 0x45;
    PUT_BE16(p + 2, 96);
    p[8] = 64;
    p[9] = 6;
    PUT_BE32(p + 12, 0xc0000201U);
    PUT_BE32(p + 16, 0xc6336401U);
    PUT_BE16(p + 20, 40001);
    PUT_BE16(p + 22, 40000);
    p[32] = 0x50;
    p[33] = 0x18;
    for (unsigned i = 40; i < 96; ++i)
        p[i] = (uint8_t) i;
    require(calcFullPacketChecksum(p, 96), "fixture checksum failed");
    return buf;
}

static void testSettings(void)
{
    const char *bad[] = {
        "{\"password\":\"secret\",\"packet-mode\":\"true\"}",
        "{\"password\":\"secret\",\"packet-mode\":null}",
        "{\"password\":\"secret\",\"packet-mode\":true,\"algorithm\":\"chacha20-poly1305\"}",
        "{\"password\":\"secret\",\"packet-mode\":true,\"algorithm\":\"aes-gcm\"}",
        "{\"password\":\"secret\",\"algorithm\":\"xchacha20-poly1305\"}",
        "{\"password\":\"secret\",\"packet-mode\":true,\"max-frame-size\":100}",
        "{\"password\":\"\",\"packet-mode\":true}",
    };
    for (unsigned role = 0; role < 2; ++role)
    {
        tunnel_t *stream = createNode(role != 0, "{\"password\":\"secret\",\"kdf-iterations\":2}");
        const size_t max_record = kEncryptionDefaultMaxFramePayload + kEncryptionFrameOverhead;
        require(stream != NULL && stream->lstate_size == 0 && tunnelGetNode(stream)->layer_group == kNodeLayer4 &&
                    stream->required_input_upstream == (role ? max_record : 0U) &&
                    stream->required_input_downstream == (role ? 0U : max_record) &&
                    tunnelGetNode(stream)->required_padding_left == 17,
                "stream defaults changed");
        destroyNode(stream);
        tunnel_t *packets =
            createNode(role != 0, "{\"packet-mode\":true,\"password\":\"secret\",\"kdf-iterations\":2}");
        require(packets != NULL && packets->lstate_size == 0 && tunnelGetNode(packets)->layer_group == kNodeLayer3 &&
                    packets->required_input_upstream == 0 && packets->required_input_downstream == 0 &&
                    tunnelGetNode(packets)->layer_group_prev_node == kNodeLayer3 &&
                    tunnelGetNode(packets)->layer_group_next_node == kNodeLayer3 &&
                    tunnelGetNode(packets)->required_padding_left == 24,
                "packet metadata/state incorrect");
        destroyNode(packets);
        for (size_t i = 0; i < ARRAY_SIZE(bad); ++i)
            require(createNode(role != 0, bad[i]) == NULL, "invalid packet profile accepted");
    }
}

static void expectStartupError(bool server, const char *settings, const char *diagnostic)
{
    last_log[0] = '\0';
    require(createNode(server, settings) == NULL, "invalid Encryption configuration started");
    require(strstr(last_log, server ? "EncryptionServer: " : "EncryptionClient: ") != NULL &&
                strstr(last_log, diagnostic) != NULL,
            last_log);
}

static void testUninitializedCrypto(void)
{
    for (unsigned role = 0; role < 2; ++role)
        expectStartupError(role != 0,
                           "{\"password\":\"secret\",\"kdf-iterations\":2}",
                           "failed to derive base key: invalid crypto state");
}

static void testCredentialLimits(void)
{
    for (unsigned role = 0; role < 2; ++role)
    {
        const bool server = role != 0;
        expectStartupError(server,
                           "{\"password\":\"012345678901234567890123456789012\",\"kdf-iterations\":2}",
                           "Layer 4 'password' must be at most 32 bytes");
        expectStartupError(
            server,
            "{\"password\":\"secret\",\"salt\":\"012345678901234567890123456789012\",\"kdf-iterations\":1}",
            "'salt' must be at most 32 bytes");
        expectStartupError(server,
                           "{\"packet-mode\":true,\"password\":\"secret\","
                           "\"salt\":\"012345678901234567890123456789012\",\"kdf-iterations\":2}",
                           "'salt' must be at most 32 bytes");

        tunnel_t *t = createNode(server,
                                 "{\"password\":\"01234567890123456789012345678901\","
                                 "\"salt\":\"01234567890123456789012345678901\",\"kdf-iterations\":2}");
        require(t != NULL, "32-byte stream credentials were rejected");
        destroyNode(t);

        t = createNode(server,
                       "{\"password\":\"012345678901234567890123456789012\",\"salt\":\"\",\"kdf-iterations\":1}");
        require(t != NULL, "one-round stream configuration with a long password and empty salt was rejected");
        destroyNode(t);
    }
}

static void testCallbacks(void)
{
    const char      *settings = "{\"packet-mode\":true,\"algorithm\":\"xchacha20-poly1305\","
                                "\"password\":\"a secret that deliberately exceeds thirty two bytes in length\","
                                "\"kdf-iterations\":2}";
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 8192, 24);
    packet_pool      = env.pool;
    tunnel_t *client = createNode(false, settings), *server = createNode(true, settings);
    require(client != NULL && server != NULL, "long-password packet constructors failed");
    twf_trace_t trace = {0};
    tunnel_t   *cp = twfCreatePrevTunnel(&trace), *cn = twfCreateNextTunnel(&trace);
    tunnel_t   *sp = twfCreatePrevTunnel(&trace), *sn = twfCreateNextTunnel(&trace);
    cp->fnPayloadD = cn->fnPayloadU = sp->fnPayloadD = sn->fnPayloadU = recordPayload;
    tunnelBind(cp, client);
    tunnelBind(client, cn);
    tunnelBind(sp, server);
    tunnelBind(server, sn);
    tunnel_t       *client_path[] = {cp, client, cn}, *server_path[] = {sp, server, sn};
    tunnel_chain_t *cc = twfChainCreate(client_path, ARRAY_SIZE(client_path), true);
    tunnel_chain_t *sc = twfChainCreate(server_path, ARRAY_SIZE(server_path), true);
    line_t         *cl = tunnelchainGetWorkerPacketLine(cc, 0), *sl = tunnelchainGetWorkerPacketLine(sc, 0);
    tunnelNextUpstreamInit(cp, cl);
    tunnelPrevDownstreamInit(sn, sl);
    tunnelNextUpstreamEst(sp, sl);
    tunnelPrevDownstreamEst(cn, cl);
    require(strcmp(trace.seq, "IiEe") == 0, "packet lifecycle startup lost a direction");
    for (unsigned direction = 0; direction < 2; ++direction)
    {
        sbuf_t *buf = packet();
        uint8_t original[96];
        memoryCopy(original, sbufGetRawPtr(buf), sizeof(original));
        if (direction == 1)
        {
            /* Force replacement with a pending visible checksum repair. */
            buf->data = buf->head;
            sbufWrite(buf, original, sizeof(original));
            sbufGetMutablePtr(buf)[10] ^= 0x80;
            sbufSetRecalculateChecksum(buf, true);
        }
        const unsigned before = deliveries;
        if (direction == 0)
            tunnelUpstreamPayload(client, cl, buf);
        else
            tunnelDownstreamPayload(server, sl, buf);
        buf = takeReceived();
        require(sbufGetLength(buf) == 136, "packet encode did not add exactly forty bytes");
        if (direction == 0)
            tunnelUpstreamPayload(server, sl, buf);
        else
            tunnelDownstreamPayload(client, cl, buf);
        buf = takeReceived();
        require(sbufGetLength(buf) == sizeof(original) && memoryEqual(sbufGetRawPtr(buf), original, sizeof(original)),
                "node packet roundtrip changed data");
        require(deliveries == before + 2 && lineIsAlive(cl) && lineIsAlive(sl) && twfLineRefCount(cl) == 1 &&
                    twfLineRefCount(sl) == 1,
                "packet callbacks changed line lifetime or delivery count");
        lineReuseBuffer(direction == 0 ? sl : cl, buf);
    }

    tunnelUpstreamPayload(client, cl, packet());
    sbuf_t *buf = takeReceived();
    sbufGetMutablePtr(buf)[sbufGetLength(buf) - 1] ^= 1;
    sbufSetRecalculateChecksum(buf, true);
    const unsigned before = deliveries;
    tunnelUpstreamPayload(server, sl, buf);
    require(received == NULL && deliveries == before && lineIsAlive(cl) && lineIsAlive(sl) &&
                twfLineRefCount(cl) == 1 && twfLineRefCount(sl) == 1,
            "bad authentication forwarded or destroyed packet line");
    buf = packet();
    PUT_BE16(sbufGetMutablePtr(buf) + 6, 0x2000);
    tunnelDownstreamPayload(server, sl, buf);
    require(received == NULL && deliveries == before && lineIsAlive(cl) && lineIsAlive(sl),
            "fragment forwarded or closed packet line");
    tunnelUpstreamPayload(client, cl, packet());
    tunnelDownstreamPayload(client, cl, takeReceived());
    require(received == NULL && deliveries == before + 1 && lineIsAlive(cl) && lineIsAlive(sl),
            "upload packet authenticated with download direction key");
    /* An authentication failure must not poison later independent packets. */
    tunnelUpstreamPayload(client, cl, packet());
    tunnelUpstreamPayload(server, sl, takeReceived());
    lineReuseBuffer(sl, takeReceived());
    tunnelNextUpstreamFinish(cp, cl);
    tunnelPrevDownstreamFinish(sn, sl);
    require(strcmp(trace.seq, "IiEeFf") == 0 && lineIsAlive(cl) && lineIsAlive(sl),
            "packet Finish lost direction or destroyed a chain-owned line");
    twfChainDestroy(cc);
    twfChainDestroy(sc);
    destroyNode(client);
    destroyNode(server);
    tunnelDestroy(cp);
    tunnelDestroy(cn);
    tunnelDestroy(sp);
    tunnelDestroy(sn);
    twfRequireNoLeakedBuffers();
    twfWorkerEnvTeardown(&env);
}

int main(void)
{
    testCaseSet("encryption_packet_nodes_test");
    initWLibc();
    checkSumInit();
    require(globalstateInitializeSecureRandom() && frandGlobalInit(), "random initialization failed");
    frandInit();
    logger_t *logger = loggerCreate();
    require(logger != NULL, "logger allocation failed");
    loggerSetHandler(logger, captureLog);
    setNetworkLogger(logger);
    TEST_RUN_CASE(testUninitializedCrypto);
    require(wCryptoGlobalInit() == kWCryptoOk, "crypto initialization failed");
    TEST_RUN_CASE(testSettings);
    TEST_RUN_CASE(testCredentialLimits);
    TEST_RUN_CASE(testCallbacks);
    networkloggerDestroy();
    wCryptoGlobalCleanup();
    frandThreadCleanup();
    frandGlobalCleanup();
    globalstateDestroySecureRandom();
    return 0;
}
