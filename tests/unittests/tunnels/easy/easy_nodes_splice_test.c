/*
 * Covers: easy nodes splice; the explicit inputs, callbacks and expected results below define this
 * suite.
 * Setup: Real runtime/component code with the explicit worker/line/neighbour fixture and any linker
 * seams shown below. Line and buffer settlement remains the scenario owner's responsibility.
 * Checks: Exact return/byte/order and resource-count oracles in the explicit case bodies.
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network
 * or application-throughput behavior.
 * CTest: waterwall.easy_nodes_splice_unit
 */
#include "BlackHole/interface.h"
#include "easy_nodes_splice_fixture.h"
#include "fixtures/failure/buffer_disposal_probe.h"
#include "fixtures/managed_lines.h"
#include "fixtures/splice_inventory.h"
#include "global_state.h"

#include "test_assert.h"

static easy_fixture_t *fixture;
static atomic_uint     disposals;
#if WW_HAVE_SPLICE
static int watched_pipe = -1;
#endif


void easyWatch(sbuf_t *buf)
{
    atomic_store(&disposals, 0);
#if WW_HAVE_SPLICE
    watched_pipe = sbufIsSplice(buf) ? dup(sbufSpliceMetadata(buf).pipefd[0]) : -1;
    easyRequire(! sbufIsSplice(buf) || watched_pipe >= 0, "duplicate disposal observation descriptor");
#endif
    watchBufferDisposal(buf, &disposals);
}

void easyRequireDisposed(void)
{
    easyRequire(atomic_load(&disposals) == 1, "buffer must be disposed exactly once");
#if WW_HAVE_SPLICE
    if (watched_pipe >= 0)
    {
        char    byte;
        ssize_t result = read(watched_pipe, &byte, 1);
        easyRequire(result == 0 || (result == -1 && errno == EAGAIN), "discard left bytes in private pipe");
        close(watched_pipe);
        watched_pipe = -1;
    }
#endif
}

sbuf_t *easyPayload(bool splice)
{
    buffer_pool_t *pool = getWorkerBufferPool(0);
    sbuf_t        *buf;
    if (splice)
    {
#if WW_HAVE_SPLICE
        buf = bufferpoolGetSpliceBuffer(pool);
        easyRequire(buf != NULL, "checkout real splice buffer");
        easyRequire(write(sbufSpliceMetadata(buf).pipefd[1], "body", 4) == 4, "populate private pipe");
        buf->capacity = buf->initial_headroom + 4;
        sbufSetLength(buf, 4);
#else
        easyRequire(false, "splice fixture on unsupported build");
        return NULL;
#endif
    }
    else
    {
        buf = bufferpoolGetSmallBuffer(pool);
        sbufSetLength(buf, 4);
        sbufWrite(buf, "body", 4);
    }
    sbufShiftLeft(buf, 3);
    sbufWrite(buf, "pre", 3);
    return buf;
}

void easyExpect(easy_fixture_t *f, sbuf_t *buf, const void *bytes, uint32_t length, uint32_t prefix)
{
    f->expected = buf;
    f->bytes    = bytes;
    f->length   = length;
    f->prefix   = prefix;
    f->splice   = sbufIsSplice(buf);
    if (f->splice)
        f->metadata = sbufSpliceMetadata(buf);
}

static input_result_t receive(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t         *buf = inputTake(input);
    easy_fixture_t *f = fixture;
    easyRequire(l == f->line, "forwarding changed exact line identity");
    if (t == f->next)
        ++f->upstream;
    else
    {
        easyRequire(t == f->prev, "wrong callback destination");
        ++f->downstream;
    }
    if (buf == f->expected)
    {
        easyRequire(sbufIsSplice(buf) == f->splice, "forwarding changed representation");
        easyRequire(sbufGetLength(buf) == f->length, "logical length changed");
        easyRequire(sbufGetHeadroom(buf) >= 32, "onward padding lost");
        if (f->splice)
        {
            easyRequire(sbufGetResidentPrefixLength(buf) == f->prefix, "pipe body was materialized");
            splice_buffer_metadata_t metadata = sbufSpliceMetadata(buf);
            easyRequire(metadata.pipefd[0] == f->metadata.pipefd[0] && metadata.pipefd[1] == f->metadata.pipefd[1] &&
                            metadata.pipe_capacity == f->metadata.pipe_capacity &&
                            metadata.pipe_capacity == f->metadata.pipe_capacity,
                        "private pipe metadata changed");
        }
        uint8_t bytes[256];
        easyRequire(f->length <= sizeof(bytes), "test payload too large");
        sbufReadRangeToMemory(buf, bytes, f->length);
        easyRequire(memcmp(bytes, f->bytes, f->length) == 0, "prefix/body bytes changed");
        f->expected = NULL;
    }
    else
    {
        easyRequire(! sbufIsSplice(buf), "generated junk must be ordinary");
        easyRequire(f->upstream == 1 && f->downstream == 0, "junk must precede application payload");
        easyRequire(sbufGetLength(buf) > 0, "generated junk is empty");
    }
    lineReuseBuffer(l, buf);
    if (f->close_on_payload)
    {
        tunnelCloseFrom(t, l);
    }
    return kInputReady;
}
static void finish(tunnel_t *t, line_t *l)
{
    easyRequire(l == fixture->line && (t == fixture->prev || t == fixture->next),
                "Finish reached the wrong participant");
    ++fixture->finishes;
}
static void init(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
}
static void established(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    ++fixture->established;
}

void easySetup(easy_fixture_t *f, tunnel_t *node)
{
    memoryZero(f, sizeof(*f));
    fixture = f;
    f->node = node;
    easyRequire(node != NULL, "create tested tunnel");
    f->prev = tunnelCreate(NULL, 0, 0);
    f->next = tunnelCreate(NULL, 0, 0);
    easyRequire(f->prev && f->next, "create endpoint fixtures");
    f->prev->fnPayloadD = f->next->fnPayloadU = receive;
    f->prev->fnFinishD = f->next->fnFinishU = finish;
    f->prev->fnInitD = f->next->fnInitU = init;
    f->prev->fnEstD                     = established;
    tunnelBind(f->prev, node);
    const bool terminal = node->node != NULL && (node->node->flags & kNodeFlagChainEnd) != 0;
    if (! terminal)
        tunnelBind(node, f->next);
    tunnel_t *path[] = {f->prev, node, f->next};
    f->chain         = twfChainCreate(path, terminal ? 2 : 3, false);
    f->line          = twfObservedLine(f->prev);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(f->line), IP_PROTO_TCP);
}
void easyTeardown(easy_fixture_t *f)
{
    if (lineIsAlive(f->line))
        tunnelCloseFrom(f->prev, f->line);
    twfReleaseObservedLine(f->line);
    twfChainDestroy(f->chain);
    tunnelDestroy(f->prev);
    tunnelDestroy(f->next);
    tunnelDestroy(f->node);
    fixture = NULL;
}

static void testBlackHoleSplice(bool splice)
{
    for (unsigned active = 0; active < 2; ++active)
    {
        node_t node             = nodeBlackHoleGet();
        node.node_settings_json = cJSON_Parse(active ? "{\"mode\":\"active\"}" : "{\"mode\":\"passive\"}");
        easy_fixture_t f;
        easySetup(&f, node.createHandle(&node));
        tunnelNextUpstreamInit(f.prev, f.line);
        if (active)
            easyRequire(! lineIsAlive(f.line) && f.finishes == 1 && f.established == 0,
                        "active sink must close during Init");
        else
        {
            easyRequire(f.established == 1, "passive sink must establish");
            sbuf_t *buf = easyPayload(splice);
            easyWatch(buf);
            tunnelNextUpstreamPayload(f.prev, f.line, buf);
            easyRequireDisposed();
            easyRequire(lineIsAlive(f.line) && f.finishes == 0, "passive sink must borrow its line");
            tunnelCloseFrom(f.prev, f.line);
            easyRequire(! lineIsAlive(f.line) && f.finishes == 0, "passive sink reflected Finish");
        }
        easyTeardown(&f);
        cJSON_Delete(node.node_settings_json);
        memoryFree(node.type);
    }
}

int main(void)
{
    testCaseSet("easy_nodes_splice_test");
    static char            off[]        = "OFF";
    ww_construction_data_t data         = {0};
    data.workers_count                  = 1;
    data.ram_profile                    = kRamProfileS1Memory;
    data.mtu_size                       = 1500;
    data.internal_logger_data.log_level = data.core_logger_data.log_level = off;
    data.network_logger_data.log_level = data.dns_logger_data.log_level = off;
    easyRequire(wwStartupSucceeded(createGlobalState(data)), "initialize runtime");
    testSpliceInventoryInitialize(192);
    globalstateUpdateAllocationPadding(192);
    for (unsigned splice = 0; splice <= WW_HAVE_SPLICE; ++splice)
    {
        testCaseSet("HeaderClient");
        testHeaderSplice(splice);
        testCaseSet("BlackHole");
        testBlackHoleSplice(splice);
    }
    for (unsigned splice = 0; splice <= WW_HAVE_SPLICE; ++splice)
    {
        testCaseSet("JunkDatagramSender");
        testJunkSplice(splice);
        testCaseSet("UserController");
        testUserControllerSplice(splice);
        testCaseSet("Bridge");
        testBridgeSplice(splice);
    }
    worker_t                     *worker  = getWorker(0);
    const ww_lifecycle_context_t *context = wwLifecycleProcessShutdown();
    easyRequire(workerInstallApplicationQuiesceRequest(worker, context) != kWorkerQuiesceRequestUnavailable, "quiesce");
    workerPerformQuiesce(worker, context);
    easyRequire(workerRequestDrain(worker), "request drain");
    workerPerformDrain(worker, context);
    easyRequire(workerRequestTeardown(worker), "request teardown");
    workerPerformTeardown(worker);
    destroyGlobalState();
    puts("easy node ordinary/splice payload tests passed");
}
