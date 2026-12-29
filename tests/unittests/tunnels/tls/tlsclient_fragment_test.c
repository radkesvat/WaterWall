/*
 * Covers: tlsclient fragment.
 * Cases: openLine
 * CTest: waterwall.tlsclient_fragment_unit
 */
#include "StreamFragmenter/structure.h"
#include "TlsClient/structure.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"
#include "net/tunnel_progress.h"
#include "tunnel_flow_advanced.h"
#include "wloop_internal.h"

static twf_worker_env_t env;
static node_t           tls_node, backend_node, helper_node;
static tunnel_t        *tls, *previous, *backend, *transport_helper;
static tunnel_chain_t  *chain;
static line_t          *line;
static unsigned         child_count, writes, next_inits, next_finishes, prev_est;
static bool             refuse_child, refuse_ssl, close_at_est, close_at_payload;
static uint8_t          wire[65536];
static size_t           wire_size;
static uint32_t         lengths[8];

typedef enum startup_injection_e
{
    kStartupNone,
    kStartupCompression,
    kStartupCaBio,
    kStartupCaWrite,
    kStartupCaInsert,
    kStartupCaDuplicate
} startup_injection_t;

static startup_injection_t startup_injection;
static bool                startup_intercepted;

BIO *__real_WW_BSSL_BIO_new(const BIO_METHOD *method);
BIO *__wrap_WW_BSSL_BIO_new(const BIO_METHOD *method);
BIO *__wrap_WW_BSSL_BIO_new(const BIO_METHOD *method)
{
    if (startup_injection == kStartupCaBio && ! startup_intercepted && method == BIO_s_mem())
    {
        startup_intercepted = true;
        return NULL;
    }
    return __real_WW_BSSL_BIO_new(method);
}

int __real_WW_BSSL_BIO_write(BIO *bio, const void *data, int length);
int __wrap_WW_BSSL_BIO_write(BIO *bio, const void *data, int length);
int __wrap_WW_BSSL_BIO_write(BIO *bio, const void *data, int length)
{
    if (startup_injection == kStartupCaWrite && data == cacert_bytes)
    {
        startup_intercepted = true;
        return -1;
    }
    return __real_WW_BSSL_BIO_write(bio, data, length);
}

int __real_WW_BSSL_X509_STORE_add_cert(X509_STORE *store, X509 *certificate);
int __wrap_WW_BSSL_X509_STORE_add_cert(X509_STORE *store, X509 *certificate);
int __wrap_WW_BSSL_X509_STORE_add_cert(X509_STORE *store, X509 *certificate)
{
    if (! startup_intercepted && (startup_injection == kStartupCaInsert || startup_injection == kStartupCaDuplicate))
    {
        startup_intercepted = true;
        if (startup_injection == kStartupCaInsert)
            return 0;
        twfRequire(__real_WW_BSSL_X509_STORE_add_cert(store, certificate) == 1, "initial CA insertion failed");
    }
    return __real_WW_BSSL_X509_STORE_add_cert(store, certificate);
}

int __real_WW_BSSL_SSL_CTX_add_cert_compression_alg(SSL_CTX *ctx, uint16_t id, ssl_cert_compression_func_t compress,
                                                    ssl_cert_decompression_func_t decompress);
int __wrap_WW_BSSL_SSL_CTX_add_cert_compression_alg(SSL_CTX *ctx, uint16_t id, ssl_cert_compression_func_t compress,
                                                    ssl_cert_decompression_func_t decompress);
int __wrap_WW_BSSL_SSL_CTX_add_cert_compression_alg(SSL_CTX *ctx, uint16_t id, ssl_cert_compression_func_t compress,
                                                    ssl_cert_decompression_func_t decompress)
{
    if (startup_injection == kStartupCompression)
    {
        startup_intercepted = true;
        return 0;
    }
    return __real_WW_BSSL_SSL_CTX_add_cert_compression_alg(ctx, id, compress, decompress);
}

static void childDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    twfRequire(child_count == 1, "child destroyed twice");
    --child_count;
    tunnelDefaultOnDestroy(t, context);
}
tunnel_t *__real_nodemanagerCreateTunnelInstance(node_t *node);
tunnel_t *__wrap_nodemanagerCreateTunnelInstance(node_t *node);
tunnel_t *__wrap_nodemanagerCreateTunnelInstance(node_t *node)
{
    if (refuse_child)
        return NULL;
    tunnel_t *child = __real_nodemanagerCreateTunnelInstance(node);
    if (child != NULL)
    {
        ++child_count;
        child->onDestroy = childDestroy;
    }
    return child;
}
SSL_CTX *__real_WW_BSSL_SSL_CTX_new(const SSL_METHOD *method);
SSL_CTX *__wrap_WW_BSSL_SSL_CTX_new(const SSL_METHOD *method);
SSL_CTX *__wrap_WW_BSSL_SSL_CTX_new(const SSL_METHOD *method)
{
    return refuse_ssl ? NULL : __real_WW_BSSL_SSL_CTX_new(method);
}

static tunnel_t *create(const char *settings)
{
    tls_node                    = nodeTlsClientGet();
    tls_node.name               = (char *) "tls";
    tls_node.hash_name          = 16;
    tls_node.next               = (char *) "out";
    tls_node.hash_next          = 17;
    tls_node.node_settings_json = cJSON_Parse(settings);
    twfRequire(tls_node.node_settings_json != NULL, "fixture JSON");
    tunnel_t *result = tlsclientTunnelCreate(&tls_node);
    /* The private helper must own its settings independently. */
    cJSON_Delete(tls_node.node_settings_json);
    tls_node.node_settings_json = NULL;
    return result;
}
static void destroy(tunnel_t *t)
{
    if (t != NULL)
        t->onDestroy(t, wwLifecycleStartupRollback());
    memoryFree(tls_node.type);
    twfRequire(child_count == 0, "owned fragment helper leaked");
}

static void testStartupLibraryResults(void)
{
    const char *cases[] = {"certificate compression registration failure",
                           "CA BIO allocation failure",
                           "CA BIO write failure",
                           "CA store insertion failure",
                           "duplicate CA store insertion succeeds"};
    for (startup_injection_t injection = kStartupCompression; injection <= kStartupCaDuplicate; ++injection)
    {
        twfSetCase(cases[injection - kStartupCompression]);
        startup_injection   = injection;
        startup_intercepted = false;
        tunnel_t *created   = create("{\"sni\":\"tls.integration.test\",\"verify\":true,"
                                     "\"fragment\":{\"mode\":\"counter\",\"count\":1,\"cuts\":[[250,0,100]]}}");
        startup_injection   = kStartupNone;
        const bool accepted = created != NULL;
        destroy(created);
        twfRequire(startup_intercepted, "startup TLS-library operation was not exercised");
        twfRequire(accepted == (injection == kStartupCaDuplicate), "constructor ignored TLS-library result");
        twfRequireNoLeakedBuffers();
    }
    twfSetCase("TlsClient fragment setup and lifecycle");
}
static void sourceFinish(void)
{
    tunnelCloseFrom(previous, line);
}
static void previousFinish(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
}
static void previousSignal(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    twfRequire(! close_at_payload, "wire pressure leaked past the TLS startup hold");
}
static void previousEst(tunnel_t *t, line_t *l)
{
    discard t;
    twfRequire(l == line, "Est changed line identity");
    ++prev_est;
    if (close_at_est || (close_at_payload && writes != 0))
        sourceFinish();
}
static void nextInit(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    ++next_inits;
}
static void nextFinish(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    ++next_finishes;
}
static input_result_t nextPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t        *buf = inputTake(input);
    discard        t;
    const uint32_t n = sbufGetLength(buf);
    twfRequire(l == line && writes < ARRAY_SIZE(lengths) && n <= sizeof(wire) - wire_size, "wire capture bound");
    twfRequire(sbufGetHeadroom(buf) >= 64 && ! sbufIsSplice(buf), "TLS fragment padding/representation");
    lengths[writes++] = n;
    memoryCopy(wire + wire_size, sbufGetRawPtr(buf), n);
    wire_size += n;
    lineReuseBuffer(l, buf);
    if (close_at_payload && writes == 1)
    {
        /* The TLS startup hold absorbs the duplicate Pause. Transport
         * Est still reaches the owner and can close during this write. */
        tunnelHoldPressure(backend, l, true);
        tunnelPrevDownstreamEst(backend, l);
    }
    return kInputReady;
}
static bool describeTransport(tunnel_t *t, topology_t *graph)
{
    return topologyBefore(graph, t, transport_helper);
}
static void openLine(const char *settings)
{
    writes = next_inits = next_finishes = prev_est = 0;
    wire_size                                      = 0;
    tls                                            = create(settings);
    twfRequire(tls != NULL, "valid fragment settings rejected");
    tlsclient_tstate_t *ts = tunnelGetState(tls);
    twfRequire(ts->fragment_tunnel != NULL, "fragment helper missing");
    backend_node         = (node_t) {.name                  = (char *) "out",
                                     .type                  = (char *) "backend",
                                     .hash_name             = tls_node.hash_next,
                                     .flags                 = kNodeFlagChainEnd | kNodeFlagSupportsSplice,
                                     .layer_group           = kNodeLayer4,
                                     .layer_group_prev_node = kNodeLayer4Stream,
                                     .layer_group_next_node = kNodeLayerNone,
                                     .can_have_prev         = true};
    helper_node          = (node_t) {.type                  = (char *) "transport-helper",
                                     .flags                 = kNodeFlagSupportsSplice,
                                     .required_padding_left = 64,
                                     .layer_group           = kNodeLayer4,
                                     .layer_group_prev_node = kNodeLayer4Stream,
                                     .layer_group_next_node = kNodeLayer4Stream,
                                     .can_have_prev         = true,
                                     .can_have_next         = true};
    static node_t source = {.type                  = (char *) "Source",
                            .flags                 = kNodeFlagChainHead | kNodeFlagSupportsSplice,
                            .layer_group           = kNodeLayer4,
                            .layer_group_prev_node = kNodeLayerNone,
                            .layer_group_next_node = kNodeLayer4Stream,
                            .can_have_next         = true};
    source.hash_next     = tls_node.hash_name;
    previous             = tunnelCreate(&source, 0, 0);
    twfRequire(previous != NULL, "source constructor failed");
    previous->fnFinishD   = previousFinish;
    previous->fnEstD      = previousEst;
    backend               = tunnelCreate(&backend_node, 0, 0);
    twfRequire(backend != NULL, "backend constructor failed");
    backend_node.instance = backend;
    backend->onDescribe   = describeTransport;
    backend->fnInitU      = nextInit;
    backend->fnPayloadU   = nextPayload;
    backend->fnFinishU    = nextFinish;
    transport_helper      = tunnelCreate(&helper_node, 0, 0);
    twfRequire(transport_helper != NULL, "transport helper constructor failed");
    tls_node.instance            = tls;
    source.instance              = previous;
    tunnel_t            *roots[] = {backend, tls, previous};
    tunnel_chain_t      *chains[ARRAY_SIZE(roots)];
    size_t               count;
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    twfRequire(topologyBuild(roots, ARRAY_SIZE(roots), 1, chains, &count) && count == 1, "expanded chain construction");
    chain = chains[0];
    twfRequire(chain->tunnels.len == 5 && previous->next == tls && tls->next == ts->fragment_tunnel &&
                   tls->next->next == transport_helper && transport_helper->next == backend,
               "fragment or branch entry order");
    twfRequire(tunnelchainFinalize(chain), "chain finalization failed");
    twfRequire(wwStartupSucceeded(wwStartupContextEnd(&startup)), "chain startup failed");
    twfRequire(! chain->supports_splice && chain->sum_padding_left == 64, "TLS splice block/padding changed");
    line = twfObservedLine(previous);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(line), kAddressContextTransportBoth);
    tunnelNextUpstreamInit(previous, line);
    twfRequire(next_inits == 1, "transport Init count");
}
static void closeLine(void)
{
    if (lineIsAlive(line))
        sourceFinish();
    twfReleaseObservedLine(line);
    twfRequire(masterpoolGetCheckedOut(chain->masterpool_line_pool) == 0 && twfComponentTimers(env.loop) == 0,
               "line/timer leak");
    twfChainDestroy(chain);
    destroy(tls);
    tunnelDestroy(previous);
    tunnelDestroy(transport_helper);
    tunnelDestroy(backend);
    close_at_est = close_at_payload = false;
    twfRequireNoLeakedBuffers();
}

typedef struct flight_check_s
{
    tunnel_t *fragment;
    uint8_t  *bytes;
    size_t    size;
} flight_check_t;

static void inspectFlight(void *userdata)
{
    flight_check_t *check  = userdata;
    stream_input_t *stream = inputStream(tunnelInput(check->fragment, line, true));
    const uint8_t  *bytes  = streamPeek(stream, check->size);
    twfRequire(bytes != NULL, "ClientHello inspection");
    memoryCopy(check->bytes, bytes, check->size);
}

int main(void)
{
    twfWorkerEnvSetup(&env, 32768, 64);
    buffer_pool_t *pool_slots[2] = {env.pool, env.pool};
    GSTATE.shortcut_buffer_pools = pool_slots;
    testStartupLibraryResults();
    const char *prefix = "{\"sni\":\"tls.integration.test\",\"verify\":false";
    char        json[1024];
    const char *bad[] = {"null",
                         "false",
                         "[]",
                         "1",
                         "{}",
                         "{\"mode\":\"counter\",\"count\":1,\"cuts\":[[0,0,100]]}",
                         "{\"mode\":\"counter\",\"count\":1,\"cuts\":[],\"wait-for-est\":null}",
                         "{\"mode\":\"counter\",\"count\":1,\"cuts\":[],\"tls-hello-fragment\":1}",
                         "{\"mode\":\"counter\",\"count\":1,\"cuts\":[],\"tls-hello-timeout-ms\":1000}",
                         "{},\"fragment\":{}"};
    for (size_t i = 0; i < ARRAY_SIZE(bad); ++i)
    {
        stringNPrintf(json, sizeof(json), "%s,\"fragment\":%s}", prefix, bad[i]);
        twfRequire(create(json) == NULL, "invalid fragment accepted");
        destroy(NULL);
    }
    stringNPrintf(json, sizeof(json), "%s}", prefix);
    tls = create(json);
    twfRequire(tls != NULL && tls->onDescribe == NULL &&
                   ((tlsclient_tstate_t *) tunnelGetState(tls))->fragment_tunnel == NULL,
               "omission changed topology");
    destroy(tls);

    stringNPrintf(json,
                  sizeof(json),
                  "%s,\"fragment\":{\"mode\":\"counter\",\"count\":1,\"cuts\":[[250,0,100],[300,0,100]]}}",
                  prefix);
    refuse_child = true;
    twfRequire(create(json) == NULL, "child construction refusal");
    destroy(NULL);
    refuse_child = false;
    refuse_ssl   = true;
    twfRequire(create(json) == NULL, "SSL construction refusal");
    destroy(NULL);
    refuse_ssl = false;

    openLine(json);
    tunnel_t                  *fragment = tls->next;
    streamfragmenter_lstate_t *fs       = lineGetState(line, fragment);
    twfRequire(! writes && tunnelInputHasItem(fragment, line, true) && ! tunnelWakeIsTimer(&fs->wake),
               "ClientHello escaped before Est");
    uint8_t        expected[65536];
    const uint32_t expected_size = tunnelInputBytes(fragment, line, true);
    twfRequire(expected_size > 300 && expected_size <= sizeof(expected), "ClientHello capture size");
    flight_check_t check   = {fragment, expected, expected_size};
    tunnel_drain_t inspect = {0};
    twfRequire(tunnelRetainDrain(fragment, line, &inspect) && tunnelRunDrain(&inspect, inspectFlight, &check),
               "inspect the original ClientHello on its receiving slot");
    // A held upload at TLS already occupies the direction. The initial
    // flight must still reach a ready transport to allow that upload.
    for (unsigned i = 0; i < 2; ++i)
    {
        sbuf_t *upload = bufferpoolGetBestFit(env.pool, kTunnelPayloadHandoffBytes, 64);
        sbufSetLength(upload, kTunnelPayloadHandoffBytes);
        memoryZero(sbufGetMutablePtr(upload), sbufGetLength(upload));
        tunnelNextUpstreamPayload(previous, line, upload);
    }
    twfRequire(tunnelReceiverPayloadPending(tls, line, true), "missing held application input");
    tunnelHoldPressure(backend, line, true);
    tunnelPrevDownstreamEst(backend, line);
    twfRequire(wloopProcessEvents(env.loop, 0) >= 0 && prev_est == 1 && ! writes,
               "wire Pause stopped Est or leaked fragments");
    tunnelHoldUpstreamInput(transport_helper, line);
    tunnelReleaseInput(backend, line, true);
    twfRequire(wloopProcessEvents(env.loop, 0) >= 0 && ! writes && tunnelInputHasItem(fragment, line, true) &&
                   ! tunnelWakePending(&fs->wake),
               "fragmenter polled or wrote through the blocked transport helper");
    tunnelReleaseUpstreamInput(transport_helper, line);
    for (unsigned i = 0; i < 4 && writes < 3; ++i)
        twfRequire(wloopProcessEvents(env.loop, 0) >= 0, "queued suffix wake");
    twfRequire(prev_est == 1 && writes == 3 && lengths[0] == 250 && lengths[1] == 50 && wire_size == expected_size &&
                   memoryCompare(wire, expected, expected_size) == 0 && tunnelReceiverPayloadPending(tls, line, true),
               "fragmented ClientHello stalled behind the held upload or changed bytes");
    twfRequire(tunnelIsTransparentForLine(fragment, line), "completed private fragment helper still active");
    tunnelReleaseInput(backend, line, true);
    twfRequire(writes == 3, "Resume repeated completed output");
    sourceFinish();
    twfRequire(line->close_item && tunnelReceiverPayloadPending(tls, line, true) && ! next_finishes,
               "source Finish bypassed pending TLS input");
    tunnelFailLine(backend, line);
    closeLine();

    stringNPrintf(json,
                  sizeof(json),
                  "%s,\"fragment\":{\"mode\":\"counter\",\"count\":1,\"tls-hello-fragment\":true,"
                  "\"tls-hello-timeout-ms\":1000,\"cuts\":[[250,0,100],[300,0,100]]}}",
                  prefix);
    openLine(json);
    fragment                                     = tls->next;
    fs                                           = lineGetState(line, fragment);
    streamfragmenter_tstate_t *fragment_settings = tunnelGetState(fragment);
    twfRequire(fragment_settings->tls_hello_fragment && fragment_settings->tls_hello_timeout_ms == 1000 &&
                   tunnelInputHasItem(fragment, line, true) && fs->rewriting && ! tunnelWakeIsTimer(&fs->wake),
               "TlsClient nested TLS hello settings or collection");
    tunnelPrevDownstreamEst(backend, line);
    twfRequire(wloopProcessEvents(env.loop, 0) >= 0, "queued suffix wake");
    twfRequire(writes == 3 && lengths[0] == 255 && lengths[1] == 55 && wire_size > 310,
               "nested TLS record cut endpoints");
    uint32_t offset = 0, handshake_size = 0;
    for (unsigned i = 0; i < 3; ++i)
    {
        twfRequire(offset + 5 <= wire_size && wire[offset] == 22 && wire[offset + 1] == 3 && wire[offset + 2] >= 1 &&
                       wire[offset + 2] <= 3,
                   "nested rewritten TLS record header");
        const uint32_t record_size = ((uint32_t) wire[offset + 3] << 8) | wire[offset + 4];
        twfRequire(record_size > 0 && record_size <= 16384 && offset + 5 + record_size <= wire_size,
                   "nested rewritten TLS record length");
        handshake_size += record_size;
        offset += record_size + 5;
    }
    const uint32_t declared_hello = 4 + ((uint32_t) wire[6] << 16) + ((uint32_t) wire[7] << 8) + wire[8];
    twfRequire(wire[5] == 1 && handshake_size == declared_hello && handshake_size > 300 && offset <= wire_size,
               "nested ClientHello framing incomplete");
    closeLine();

    for (unsigned event = 0; event < 3; ++event)
    {
        twfSetCase(event == 0   ? "source closes during Est before the first TLS fragment"
                   : event == 1 ? "source closes during feedback from the first TLS fragment"
                                : "transport closes before Est");
        openLine(json);
        close_at_est     = event == 0;
        close_at_payload = event == 1;
        if (event < 2)
            tunnelPrevDownstreamEst(backend, line);
        else
            tunnelCloseFrom(backend, line);
        if (event == 1)
        {
            twfRequire(line->close_item && writes == 1 && ! next_finishes,
                       "paused ClientHello suffix lost its ordered Finish");
            tunnelReleaseInput(backend, line, true);
        }
        for (unsigned i = 0; i < 8 && lineIsAlive(line); ++i)
            twfRequire(wloopProcessEvents(env.loop, 0) >= 0, "fragment close continuation");
        twfRequire(! lineIsAlive(line) && writes == (event == 2 ? 0U : 3U) && next_finishes == (event == 2 ? 0U : 1U),
                   "reentrant close lost a required flight or reflected Finish");
        closeLine();
    }
    stringNPrintf(json,
                  sizeof(json),
                  "%s,\"fragment\":{\"mode\":\"counter\",\"count\":1,\"cuts\":[[250,0,100]],\"wait-for-est\":false}}",
                  prefix);
    openLine(json);
    /* Init's queued source Pause can yield the second slice. Both must
     * cross the wire without a transport Est or another input. */
    twfRequire(wloopProcessEvents(env.loop, 0) >= 0 && writes == 2 && ! prev_est, "explicit false was ignored");
    closeLine();
    stringNPrintf(
        json, sizeof(json), "%s,\"fragment\":{\"mode\":\"counter\",\"count\":1,\"cuts\":[[250,60000,100]]}}", prefix);
    openLine(json);
    tunnelPrevDownstreamEst(backend, line);
    fs = lineGetState(line, tls->next);
    twfRequire(tunnelWakeIsTimer(&fs->wake) && ! writes, "delayed fragment missing");
    wtimerTestMakePendingOneShot(fs->wake.timer);
    sourceFinish();
    twfRequire(line->close_item && tunnelFinishIsDeferred(tls->next, line) && ! writes,
               "fragment delay did not retain the ordered Finish");
    tunnelFailLine(backend, line);
    twfRequire(! lineIsAlive(line) && ! writes && ! next_finishes, "failed transport emitted a delayed fragment");
    closeLine();
    twfWorkerEnvTeardown(&env);
    puts("tlsclient_fragment: passed");
    return 0;
}
