/*
 * SoftIpLimiter bounded identity inspection followed by opaque
 * bidirectional forwarding. Covers split VLESS/Trojan identity, passthrough,
 * malformed/rejected lines, nested input ordering and callback-driven teardown.
 * Real private pipes and worker-local pools; read counts exclude the receiving
 * byte oracle. Both variants compile the actual tunnel/helpers.
 * CTest: waterwall.softiplimiter_splice_unit; waterwall.softiplimiter_no_splice_unit
 */
#include "SoftIpLimiter/interface.h"
#include "SoftIpLimiter/structure.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"

#include <unistd.h>

static twf_worker_env_t env;
static tunnel_chain_t  *chain;
static node_t           metadata;
static tunnel_t        *node, *prev, *next;
static line_t          *line;
static uint8_t          received[8192];
static size_t           received_length, materialized;
static unsigned         inits, payloads, finishes;
static bool             measuring, nested, close_init, close_payload, expect_down;
static sbuf_t          *expected_identity;

#if WW_HAVE_SPLICE
ssize_t __real_read(int fd, void *destination, size_t bytes);
ssize_t __wrap_read(int fd, void *destination, size_t bytes);
ssize_t __wrap_read(int fd, void *destination, size_t bytes)
{
    ssize_t result = __real_read(fd, destination, bytes);
    if (measuring && result > 0)
        materialized += (size_t) result;
    return result;
}
#endif

static sbuf_t *input(const void *data, uint32_t length, bool splice, uint32_t prefix)
{
    sbuf_t *buf;
#if WW_HAVE_SPLICE
    if (splice)
    {
        buf = bufferpoolGetSpliceBuffer(env.pool);
        twfRequire(buf && prefix <= length, "allocate initial private pipe");
        uint32_t body = length - prefix;
        twfRequire(write(sbufSpliceMetadata(buf).pipefd[1], (const uint8_t *) data + prefix, body) == (ssize_t) body,
                   "populate initial private pipe");
        buf->capacity = buf->initial_headroom + body;
        sbufSetLength(buf, body);
        sbufShiftLeft(buf, prefix);
        memoryCopy(sbufGetMutablePtr(buf), data, prefix);
        return buf;
    }
#else
    discard splice;
    discard prefix;
#endif
    buf = bufferpoolGetBestFit(env.pool, length, 256);
    sbufSetLength(buf, length);
    memoryCopy(sbufGetMutablePtr(buf), data, length);
    return buf;
}

static void finish(tunnel_t *t, line_t *l)
{
    twfRequire((t == prev || t == next) && l == line, "identity limiter finished another line");
    ++finishes;
}

static void init(tunnel_t *t, line_t *l)
{
    discard t;
    ++inits;
    if (close_init)
        tunnelCloseFrom(t, l);
    else if (nested)
        tunnelUpstreamPayload(node, l, input("B", 1, WW_HAVE_SPLICE, 0));
}

static input_result_t receive(tunnel_t *t, line_t *l, input_t *incoming)
{
    sbuf_t *buf = inputTake(incoming);
    twfRequire(t == (expect_down ? prev : next), "identity limiter changed callback direction");
    twfRequire(sbufGetHeadroom(buf) >= 128, "identity materialization lost onward padding");
    if (expected_identity)
        twfRequire(buf == expected_identity, "ready forwarding replaced a splice wrapper");
    uint32_t length = sbufGetLength(buf);
    twfRequire(length <= sizeof(received) - received_length, "identity capture overflow");
    bool saved = measuring;
    measuring  = false;
    sbufReadRangeToMemory(buf, received + received_length, length);
    measuring = saved;
    received_length += length;
    ++payloads;
    lineReuseBuffer(l, buf);
    if (nested && payloads == 1)
        tunnelUpstreamPayload(node, l, input("C", 1, WW_HAVE_SPLICE, 0));
    if (close_payload)
        tunnelCloseFrom(t, l);
    return kInputReady;
}

static void setup(const char *identifier, bool reject)
{
    received_length = materialized = 0;
    inits = payloads = finishes = 0;
    measuring = nested = close_init = close_payload = expect_down = false;
    expected_identity                                             = NULL;
    twfWorkerEnvSetup(&env, 8192, 256);
    metadata = nodeSoftIpLimiterGet();
    char settings[224];
    snprintf(settings,
             sizeof(settings),
             "{\"identifier\":\"%s\",\"simultaneous-user-limit\":1,\"tolerance-ms\":60000,"
             "\"on-identification-failure\":\"%s\"}",
             identifier,
             reject ? "close" : "passthrough");
    metadata.node_settings_json = cJSON_Parse(settings);
    node                        = softiplimiterTunnelCreate(&metadata);
    prev                        = tunnelCreate(NULL, 0, 0);
    next                        = tunnelCreate(NULL, 0, 0);
    twfRequire(node && prev && next, "construct identity limiter fixture");
    prev->fnPayloadD = next->fnPayloadU = receive;
    prev->fnFinishD = next->fnFinishU = finish;
    next->fnInitU               = init;
    tunnelBind(prev, node);
    tunnelBind(node, next);
    tunnel_t *path[] = {prev, node, next};
    chain            = twfChainCreate(path, ARRAY_SIZE(path), false);
    chain->supports_splice = WW_HAVE_SPLICE;
    line             = twfObservedLine(prev);
    addresscontextSetIpAddress(lineGetSourceAddressContext(line), "192.0.2.1");
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(line), kAddressContextTransportBoth);
    tunnelNextUpstreamInit(prev, line);
}

static void teardown(void)
{
    if (lineIsAlive(line))
        tunnelCloseFrom(prev, line);
    twfRequire(finishes == ! line->aborting, "identity limiter missed or reflected Finish");
    twfRequireLineStateZeroed(line, node, "identity limiter retained parser/reentry state after close");
    twfRequire(twfLineRefCount(line) == 1, "identity limiter leaked a line reference");
    twfReleaseObservedLine(line);
    twfChainDestroy(chain);
    node->onDestroy(node, wwLifecycleStartupRollback());
    tunnelDestroy(prev);
    tunnelDestroy(next);
    cJSON_Delete(metadata.node_settings_json);
    memoryFree(metadata.type);
    twfWorkerEnvTeardown(&env);
}

static void testIdentity(bool trojan, bool splice, bool fragmented, bool reentry)
{
    setup(trojan ? "trojan" : "vless", false);
    uint8_t vless[24] = {0};
    memorySet(vless + 1, 0x42, 16);
    memoryCopy(vless + 17, "payload", 7);
    const char  trojan_bytes[] = "0123456789abcdef0123456789abcdef0123456789abcdef01234567\r\npayload";
    const void *bytes          = trojan ? (const void *) trojan_bytes : vless;
    uint32_t    length         = trojan ? sizeof(trojan_bytes) - 1 : sizeof(vless);
    uint32_t    cut            = trojan ? 28 : 1;
    measuring                  = true;
    nested                     = reentry;
    if (fragmented)
    {
        tunnelUpstreamPayload(node, line, input(bytes, cut, splice, 0));
        twfRequire(inits == 0 && payloads == 0, "partial identity initialized next prematurely");
        tunnelUpstreamPayload(node, line, input((const uint8_t *) bytes + cut, length - cut, splice, 4));
    }
    else
        tunnelUpstreamPayload(node, line, input(bytes, length, splice, 4));
    twfRequire(inits == 1 && received_length == length + (reentry ? 2 : 0), "identity replay changed length/order");
    twfRequire(memoryCompare(received, bytes, length) == 0, "identity replay changed wire bytes");
    if (reentry)
        twfRequire(memoryCompare(received + length, "BC", 2) == 0, "nested pipe input overtook initial replay");
    const size_t prefix = trojan ? 58 : 17;
    twfRequire(materialized == (splice ? prefix - 4 : 0), "identity inspection read past the bounded prefix");
    softiplimiter_lstate_t *ls = lineGetState(line, node);
    twfRequire(ls->next_init_submitted && ls->admitted, "recognized identity was not admitted");
    materialized = 0;
    for (unsigned down = 0; down < 2; ++down)
    {
        expect_down       = down;
        sbuf_t *buf       = input("opaque bytes", 12, splice, 2);
        expected_identity = buf;
        if (down)
            tunnelDownstreamPayload(node, line, buf);
        else
            tunnelUpstreamPayload(node, line, buf);
        expected_identity = NULL;
    }
    twfRequire(materialized == 0, "ready identity limiter materialized opaque input");
    teardown();
}

static void testPassthrough(bool splice)
{
    setup("vless", false);
    tunnelUpstreamPayload(node, line, input("invalid protocol", 16, splice, 1));
    twfRequire(inits == 1 && received_length == 16 && memoryCompare(received, "invalid protocol", 16) == 0,
               "passthrough changed invalid initial wire bytes");
    softiplimiter_lstate_t *ls = lineGetState(line, node);
    twfRequire(ls->next_init_submitted && ! ls->admitted, "invalid identity did not select passthrough");
    for (unsigned down = 0; down < 2; ++down)
    {
        expect_down       = down;
        sbuf_t *buf       = input("tail", 4, splice, 0);
        expected_identity = buf;
        if (down)
            tunnelDownstreamPayload(node, line, buf);
        else
            tunnelUpstreamPayload(node, line, buf);
        expected_identity = NULL;
    }
    teardown();
}

static void testEmptyInitialInput(bool trojan, bool splice)
{
    setup(trojan ? "trojan" : "vless", false);
    for (unsigned i = 0; i < 8; ++i)
        tunnelUpstreamPayload(node, line, input("", 0, splice, 0));
    twfRequire(! tunnelInputHasItem(node, line, true) && ! lineInputCost(line, true).charge,
               "empty initial input retained buffers");
    twfRequire(inits == 0 && payloads == 0, "empty input changed initial identity state");

    uint8_t vless[17] = {0};
    memorySet(vless + 1, 0x42, 16);
    const char  trojan_bytes[] = "0123456789abcdef0123456789abcdef0123456789abcdef01234567\r\n";
    const void *bytes          = trojan ? (const void *) trojan_bytes : vless;
    uint32_t    length         = trojan ? sizeof(trojan_bytes) - 1 : sizeof(vless);
    tunnelUpstreamPayload(node, line, input(bytes, 1, splice, 0));
    const size_t charge = lineInputCost(line, true).charge;
    for (unsigned i = 0; i < 8; ++i)
        tunnelUpstreamPayload(node, line, input("", 0, splice, 0));
    twfRequire(charge && lineInputCost(line, true).charge == charge && tunnelInputBytes(node, line, true) == 1,
               "empty fragmented input retained buffers");
    twfRequire(inits == 0 && payloads == 0, "empty fragmented input completed identity");
    tunnelUpstreamPayload(node, line, input((const uint8_t *) bytes + 1, length - 1, splice, 0));
    twfRequire(inits == 1 && received_length == length && memoryCompare(received, bytes, length) == 0,
               "empty input changed subsequent identity replay");
    teardown();

    setup(trojan ? "trojan" : "vless", false);
    tunnelUpstreamPayload(node, line, input(bytes, 1, splice, 0));
    tunnelCloseFrom(prev, line);
    twfRequire(! lineIsAlive(line) && line->aborting && ! inits && ! payloads && ! lineInputCost(line, true).charge,
               "EOF inside an undecided identity left a prefix or opened the successor");
    teardown();
}

static void testClose(bool splice, unsigned kind)
{
    setup("vless", true);
    uint8_t bytes[24] = {0};
    memorySet(bytes + 1, 0x42, 16);
    if (kind == 0)
        bytes[0] = 1;
    else if (kind == 1)
        addresscontextReset(lineGetSourceAddressContext(line));
    else if (kind == 2)
        close_init = true;
    else
        close_payload = true;
    tunnelUpstreamPayload(node, line, input(bytes, sizeof(bytes), splice, 1));
    twfRequire(! lineIsAlive(line), "identity rejection/reentrant close left connection alive");
    twfRequire(payloads == (kind == 3), "identity limiter sent data after rejection/Init close");
    teardown();
}

int main(void)
{
    twfSetCase("identity and forwarding");
    for (unsigned splice = 0; splice <= WW_HAVE_SPLICE; ++splice)
    {
        for (unsigned trojan = 0; trojan < 2; ++trojan)
        {
            testIdentity(trojan, splice, false, false);
            testIdentity(trojan, splice, true, false);
            testIdentity(trojan, splice, true, true);
            testEmptyInitialInput(trojan, splice);
        }
        testPassthrough(splice);
        for (unsigned kind = 0; kind < 4; ++kind)
            testClose(splice, kind);
    }
    metadata = nodeSoftIpLimiterGet();
    twfRequire(metadata.flags & kNodeFlagSupportsSplice, "SoftIpLimiter lacks splice capability");
    memoryFree(metadata.type);
    puts("SoftIpLimiter bounded inspection and opaque splice forwarding passed");
    return 0;
}
