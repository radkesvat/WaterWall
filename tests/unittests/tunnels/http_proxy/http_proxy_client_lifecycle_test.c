/*
 * Covers: http proxy client lifecycle; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Cases: configuration, startup, combinedPressure, connectParserRetirement, framing, reentry, directBuffers,
 * ordinaryReadPreferences, limitsAndTimers; remaining scenario calls are explicit in main
 * CTest: waterwall.http_proxy_client_dns_unit; waterwall.http_proxy_client_lifecycle_unit;
 * waterwall.http_proxy_client_no_splice_unit
 */
#include "HttpProxyClient/interface.h"
#include "fixtures/dispatch_timers.h"
#include "fixtures/managed_lines.h"
#include "fixtures/splice_inventory.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)
#include "HttpProxyClient/internal.h"
#include "tunnel_admission.h"
#include "tunnel_dispatch.h"
#include "wevent.h"
#include "wloop_internal.h"
#if WW_HAVE_SPLICE
#include <unistd.h>
#endif

static tunnel_t       *proxy, *prev, *next, *entry;
static bool            defer_start, inject_pause_input, inject_resume_input;
static unsigned        next_inits, pauses[2], resumes[2];
static line_t         *line;
static tunnel_chain_t *chain;
static node_t          node;
static char            sent[4 * 1024 * 1024], received[4 * 1024 * 1024];
static size_t          sent_length, received_length;
static unsigned        writes, finishes, established, previous_finishes, representation;
static uintptr_t       last_up, last_down, second_up;
static bool            in_init, init_est, init_pause, init_resume, init_finish, source_in_est, rewrite_target;
static unsigned        on_write, write_action, on_receive, receive_action, close_signal;
static bool            source_paused, late_init, quiesce_in_init;
static bool            resume_from_pause, pause_from_resume;

static bool close_source, close_next;

/* This fixture owns the loop and the source. Never run another iteration
 * from a flow callback, including the test's reentry actions. */
static void settleClient(void)
{
    worker_t *worker = getWorker(0);
    if (worker->dispatch.active || worker->dispatch.driving)
        return;
    wloop_t *loop = worker->loop;
    for (unsigned i = 0; ! list_empty(&loop->deferred) || ! list_empty(&loop->deferred_ready); ++i)
        require(i < 256 && wloopProcessEvents(loop, 0) >= 0, "proxy client replay did not settle");
}

static bool check_connect_retirement;
static void requireParsingRetired(void)
{
    if (! check_connect_retirement)
        return;
    hpc_lstate_t *ls = lineGetState(line, proxy);
    if (! ls->accepted)
        return;
    require(ls->carry == NULL && ls->saved_header == NULL && ls->carry_length == 0,
            "accepted CONNECT retained response allocations at callback boundary");
    require(! ls->response.count && ! ls->response.method && ! ls->response.target && ! ls->response.reason &&
                ! ls->response.credentials,
            "CONNECT retained borrowed parsed header pointers");
    for (unsigned i = 0; i < kHpsFieldLimit; ++i)
        require(! ls->response.fields[i].name && ! ls->response.fields[i].value, "CONNECT retained a field pointer");
    require(ls->timer != NULL, "CONNECT parsing retirement canceled the idle/drain timer");
}
static sbuf_t *input(const void *bytes, size_t length)
{
#if WW_HAVE_SPLICE
    if (representation && length && length <= 4096)
    {
        sbuf_t *b = bufferpoolGetSpliceBuffer(lineGetBufferPool(line));
        require(b != NULL, "pipe allocation");
        size_t prefix = representation == 2 ? min(length, (size_t) 3) : 0;
        size_t body   = length - prefix;
        if (body)
        {
            ssize_t n = write(sbufSpliceMetadata(b).pipefd[1], (const char *) bytes + prefix, body);
            require(n == (ssize_t) body, "real pipe write");
        }
        b->capacity = b->initial_headroom + (uint32_t) body;
        b->len      = (uint32_t) body;
        if (prefix)
        {
            sbufShiftLeft(b, (uint32_t) prefix);
            memoryCopy(sbufGetMutablePtr(b), bytes, prefix);
        }
        return b;
    }
#endif
    sbuf_t *b = hpcBuffer(line, length);
    require(b != NULL, "ordinary allocation");
    memoryCopy(sbufGetMutablePtr(b), bytes, length);
    sbufSetLength(b, (uint32_t) length);
    return b;
}
static void sendn(bool down, const void *bytes, size_t length)
{
    require(lineIsAlive(line), "send after death in fixture");
    sbuf_t *b = input(bytes, length);
    if (down)
        tunnelDownstreamPayload(proxy, line, b);
    else
        tunnelUpstreamPayload(entry, line, b);
    settleClient();
}
static void sendText(bool down, const char *bytes)
{
    sendn(down, bytes, stringLength(bytes));
}
static void sourceClose(void)
{
    tunnelCloseFrom(prev, line);
    settleClient();
}
static void previousFinish(tunnel_t *t, line_t *l)
{
    discard t;
    require(l == line, "finish exact line");
    ++previous_finishes;
}
static void nextFinish(tunnel_t *t, line_t *l)
{
    discard t;
    require(l == line, "next finish identity");
    ++finishes;
}
static void previousEst(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    if (close_source)
    {
        close_source = false;
        sourceClose();
        return;
    }
    ++established;
    if (close_signal == 1)
    {
        close_signal = 0;
        sourceClose();
        return;
    }
    if (source_in_est)
        sendText(false, "early");
}
static void previousPause(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    ++pauses[0];
    source_paused = true;
    if (resume_from_pause)
    {
        resume_from_pause = false;
        tunnelDownstreamResume(proxy, line);
    }
    if (inject_pause_input)
    {
        inject_pause_input = false;
        sendText(false, "pause");
    }
    if (close_signal == 2)
    {
        close_signal = 0;
        sourceClose();
    }
}
static void previousResume(tunnel_t *t, line_t *l)
{
    requireParsingRetired();
    discard t;
    discard l;
    ++resumes[0];
    source_paused = false;
    if (pause_from_resume)
    {
        pause_from_resume = false;
        tunnelDownstreamPause(proxy, line);
    }
    if (inject_resume_input)
    {
        inject_resume_input = false;
        sendText(false, "resume");
    }
    if (close_signal == 3)
    {
        close_signal = 0;
        sourceClose();
    }
}
static void nextPause(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    ++pauses[1];
}
static void nextResume(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    if (close_next)
    {
        close_next = false;
        tunnelCloseFrom(t, l);
        return;
    }
    ++resumes[1];
}
static void action(tunnel_t *owner, unsigned which)
{
    if (which == 14)
    {
        /* The busy proxy cannot receive this input inline. The queue
         * refusal must close admission before the next replayed write. */
        sbuf_t *overflow = bufferpoolGetBestFit(lineGetBufferPool(line), 8U << 20, 0);
        sbufSetLength(overflow, 1);
        tunnelNextUpstreamPayload(prev, line, overflow);
        require(! lineCanStartWork(line, proxy), "same-direction refusal left input admission open");
    }
    if (which == 13)
    {
        tunnelBlockUpstreamPayload(owner, line);
        for (unsigned i = 0; i < 130; ++i)
            tunnelPrevDownstreamEst(owner, line);
        tunnelPrevDownstreamPause(owner, line);
    }
    if (which == 12)
        tunnelDownstreamResume(proxy, line);
    if (which == 1)
        sendText(false, "new");
    if (which == 2)
        tunnelDownstreamPause(proxy, line);
    if (which == 3)
    {
        tunnelDownstreamPause(proxy, line);
        tunnelDownstreamResume(proxy, line);
        sendText(false, "new");
    }
    /* Reach the other endpoint through a control delivery. Its own
     * handler initiates close and earlier accepted data stays ordered. */
    if (which == 4)
    {
        if (owner == prev)
            sourceClose();
        else
        {
            close_source = true;
            tunnelDownstreamEst(prev, line);
        }
    }
    if (which == 5)
    {
        if (owner == next)
            tunnelCloseFrom(next, line);
        else
        {
            close_next = true;
            tunnelUpstreamResume(next, line);
        }
    }
    if (which == 6)
        sendText(true, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokTAIL");
    if (which == 7)
    {
        sendText(false, "new");
        tunnelDownstreamPause(proxy, line);
    }
    if (which == 8)
        sendText(true, "HTTP/1.1 200 OK\r\n\r\n");
    if (which == 9)
        sendText(true, "new");
    if (which == 10)
    {
        tunnelUpstreamPause(proxy, line);
        sendText(true, "new");
    }
    if (which == 11)
    {
        tunnelDownstreamPause(proxy, line);
        tunnelDownstreamResume(proxy, line);
        tunnelDownstreamEst(proxy, line);
        sendText(true, "ignored");
        tunnelCloseFrom(next, line);
    }
}
static void nextPayload(tunnel_t *t, line_t *l, sbuf_t *b)
{
    requireParsingRetired();
    discard t;
    require(! in_init, "header/body entered unfinished Init");
    require(l == line, "upload identity");
    size_t n = sbufGetLength(b);
    require(n < sizeof(sent) - sent_length, "capture capacity");
    last_up = (uintptr_t) b;
    sbufReadRangeToMemory(b, sent + sent_length, (uint32_t) n);
    sent_length += n;
    sent[sent_length] = 0;
    lineReuseBuffer(l, b);
    ++writes;
    if (writes == 2)
        second_up = last_up;
    if (writes == on_write)
    {
        unsigned selected = write_action;
        on_write          = 0;
        action(t, selected);
    }
}
static void previousPayload(tunnel_t *t, line_t *l, sbuf_t *b)
{
    requireParsingRetired();
    discard t;
    size_t  n = sbufGetLength(b);
    require(n < sizeof(received) - received_length, "receive capacity");
    last_down = (uintptr_t) b;
    sbufReadRangeToMemory(b, received + received_length, (uint32_t) n);
    received_length += n;
    received[received_length] = 0;
    lineReuseBuffer(l, b);
    if (on_receive)
    {
        unsigned selected = receive_action;
        on_receive        = 0;
        action(t, selected);
    }
}
static void nextInit(tunnel_t *t, line_t *l)
{
    discard t;
    ++next_inits;
    in_init = true;
    if (rewrite_target)
    {
        require(addresscontextSetIpAddress(lineGetDestinationAddressContext(l), "127.0.0.9"), "rewrite target");
        lineGetDestinationAddressContext(l)->port = 9999;
    }
    if (init_est)
    {
        tunnelDownstreamEst(proxy, l);
        if (! lineIsAlive(l))
        {
            in_init = false;
            return;
        }
        tunnelDownstreamEst(proxy, l);
    }
    if (init_pause)
        tunnelDownstreamPause(proxy, l);
    if (! lineIsAlive(l))
    {
        in_init = false;
        return;
    }
    if (init_resume)
        tunnelDownstreamResume(proxy, l);
    if (init_finish)
        tunnelCloseFrom(t, l);
    if (quiesce_in_init)
        httpproxyclientTunnelOnWorkerQuiesce(proxy, 0, NULL);
    in_init = false;
}
static tunnel_t *config(const char *settings)
{
    node_t candidate = {.name               = (char *) "client",
                        .type               = (char *) "HttpProxyClient",
                        .next               = (char *) "out",
                        .hash_next          = 1,
                        .node_settings_json = cJSON_Parse(settings)};
    require(candidate.node_settings_json != NULL, "fixture JSON");
    tunnel_t *t = httpproxyclientTunnelCreate(&candidate);
    cJSON_Delete(candidate.node_settings_json);
    return t;
}
static void openLine(const char *settings)
{
    node  = (node_t) {.name                  = (char *) "client",
                      .type                  = (char *) "HttpProxyClient",
                      .required_padding_left = kHpcRequiredPaddingLeft,
                      .next                  = (char *) "out",
                      .hash_next             = 1,
                      .node_settings_json    = cJSON_Parse(settings)};
    proxy = httpproxyclientTunnelCreate(&node);
    require(proxy != NULL, "create valid client");
    prev             = tunnelCreate(NULL, 0, 0);
    next             = tunnelCreate(NULL, 0, 0);
    hpc_tstate_t *ts = tunnelGetState(proxy);
    entry            = ts->domain_resolver_tunnel ? ts->domain_resolver_tunnel : proxy;
    tunnelBind(prev, entry);
    if (entry != proxy)
        tunnelBind(entry, proxy);
    tunnelBind(proxy, next);
    prev->fnFinishD             = previousFinish;
    prev->fnEstD                = previousEst;
    prev->fnPayloadD            = previousPayload;
    prev->fnPauseD              = previousPause;
    prev->fnResumeD             = previousResume;
    next->fnInitU               = nextInit;
    next->fnFinishU             = nextFinish;
    next->fnPayloadU            = nextPayload;
    next->fnPauseU              = nextPause;
    next->fnResumeU             = nextResume;
    tunnel_t *direct[]          = {prev, proxy, next};
    tunnel_t *resolved[]        = {prev, entry, proxy, next};
    chain                       = entry == proxy ? twfChainCreate(direct, ARRAY_SIZE(direct), false)
                                                 : twfChainCreate(resolved, ARRAY_SIZE(resolved), false);
    line                        = twfObservedLine(prev);
    close_next = close_source = false;
    require(addresscontextSetIpAddress(lineGetDestinationAddressContext(line), "::1"), "dynamic origin");
    lineGetDestinationAddressContext(line)->port = 443;
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(line), kAddressContextTransportBoth);
    sent_length = received_length = 0;
    sent[0] = received[0] = 0;
    writes = finishes = previous_finishes = established = next_inits = 0;
    last_up = last_down = second_up = 0;
    source_paused                   = false;
    pauses[0] = pauses[1] = resumes[0] = resumes[1] = 0;
    if (late_init)
        httpproxyclientTunnelOnWorkerQuiesce(proxy, 0, NULL);
    if (! defer_start)
    {
        tunnelNextUpstreamInit(prev, line);
        settleClient();
    }
    require(! linePrefersOrdinaryReadUpstream(line) && ! linePrefersOrdinaryReadDownstream(line),
            "client selected ordinary reads instead of retaining its direct body paths");
}
static void closeLine(void)
{
    if (lineIsAlive(line))
        sourceClose();
    twfReleaseObservedLine(line);
    twfChainDestroy(chain);
    httpproxyclientTunnelDestroy(proxy, NULL);
    tunnelDestroy(prev);
    tunnelDestroy(next);

    cJSON_Delete(node.node_settings_json);
    init_est = init_pause = init_resume = init_finish = source_in_est = rewrite_target = false;
    late_init = quiesce_in_init = false;
    on_write = write_action = on_receive = receive_action = close_signal = 0;
}

static void pinnedDestinationNextInit(tunnel_t *t, line_t *l)
{
    const address_context_t *dest = lineGetDestinationAddressContext(l);
    require(! addresscontextDestinationIsPinned(dest), "CONNECT leaked its destination pin to the outer connector");
    require(addresscontextIsResolverDns(dest), "CONNECT erased the logical resolver origin");
    require(dest->port == 5353 && addresscontextClassifyTransport(dest) == kAddressContextTransportTcp,
            "CONNECT changed the pinned port or transport");
    nextInit(t, l);
}

static void pinnedDestinations(void)
{
    testCaseSet("CONNECT consumes pinned logical destinations before outer Init");
    for (unsigned resolve = 0; resolve < 2; ++resolve)
        for (unsigned selectors = 0; selectors < 4; ++selectors)
            for (unsigned family = 0; family < 2; ++family)
            {
                char settings[512];
                stringNPrintf(settings,
                              sizeof(settings),
                              "{\"target-address\":\"%s\",\"port\":%s,\"dns-behaviour\":{\"resolve\":%s},"
                              "\"username\":\"fixture\",\"password\":\"secret\"}",
                              selectors & 1U ? "dest_context->address" : "must-not-resolve.test",
                              selectors & 2U ? "\"dest_context->port\"" : "443",
                              resolve ? "true" : "false");
                defer_start = true;
                openLine(settings);
                defer_start             = false;
                address_context_t *dest = lineGetDestinationAddressContext(line);
                require(addresscontextSetIpAddressPortProtocol(
                            dest, family ? "2001:db8::53" : "192.0.2.53", 5353, IP_PROTO_TCP),
                        "pinned DNS destination setup");
                addresscontextSetResolverDns(dest, true);
                addresscontextSetDestinationPinned(dest, true);
                next->fnInitU  = pinnedDestinationNextInit;
                rewrite_target = true;
                tunnelUpstreamInit(entry, line);
                char        expected[256];
                const char *authority = family ? "[2001:db8::53]:5353" : "192.0.2.53:5353";
                stringNPrintf(expected,
                              sizeof(expected),
                              "CONNECT %s HTTP/1.1\r\nHost: %s\r\n"
                              "Proxy-Authorization: Basic Zml4dHVyZTpzZWNyZXQ=\r\n\r\n",
                              authority,
                              authority);
                require(next_inits == 1 && writes == 1 && strcmp(sent, expected) == 0,
                        "CONNECT did not preserve pinned authority across configured selectors and outer Init");
                require(dest->port == 9999 && ! addresscontextIsResolverDns(dest),
                        "outer endpoint did not replace the independent proxy context");
                closeLine();
            }
}
static const char *connect_settings = "{\"target-address\":\"origin.test\",\"port\":443}";
static const char *chunk_settings   = "{\"mode\":\"http\",\"target-address\":\"origin.test\",\"port\":80}";
static const char *fixed_settings =
    "{\"mode\":\"http\",\"target-address\":\"origin.test\",\"port\":80,\"body-mode\":\"fixed\",\"content-length\":6}";
static const char *get_settings =
    "{\"mode\":\"http\",\"target-address\":\"origin.test\",\"port\":80,\"method\":\"GET\",\"body-mode\":\"none\"}";

static void configuration(void)
{
    const char *bad[] = {
        "{}",
        "{\"target-address\":\"x\",\"port\":0}",
        "{\"target-address\":\"x\",\"port\":65536}",
        "{\"target-address\":\"x\",\"port\":80.5}",
        "{\"target-address\":\"x\",\"port\":80,\"port\":81}",
        "{\"target-address\":\"x\",\"port\":80,\"mode\":\"auto\"}",
        "{\"target-address\":\"x\",\"port\":80,\"path\":\"/\"}",
        "{\"target-address\":\"x\",\"port\":80,\"username\":\"u\"}",
        "{\"target-address\":\"a@b\",\"port\":80}",
        "{\"target-address\":\"x\",\"port\":80,\"headers\":{\"hOsT\":\"x\"}}",
        "{\"target-address\":\"x\",\"port\":80,\"headers\":{\"X\":\"a\",\"x\":\"b\"}}",
        "{\"target-address\":\"x\",\"port\":80,\"headers\":{\"X\":\"a\\r\\nb\"}}",
        "{\"mode\":\"http\",\"target-address\":\"x\",\"port\":80,\"content-length\":1}",
        "{\"mode\":\"http\",\"target-address\":\"x\",\"port\":80,\"body-mode\":\"fixed\"}",
        ("{\"mode\":\"http\",\"target-address\":\"x\",\"port\":80,\"body-mode\":\"fixed\",\"content-"
         "length\":9007199254740992}"),
        "{\"mode\":\"http\",\"target-address\":\"x\",\"port\":80,\"method\":\"HEAD\"}",
        "{\"mode\":\"http\",\"target-address\":\"x\",\"port\":80,\"path\":\"/%zz\"}",
        "{\"mode\":\"http\",\"target-address\":\"x\",\"port\":80,\"path\":\"/#fragment\"}",
        "{\"mode\":\"http\",\"target-address\":\"x\",\"port\":80,\"connect-response-timeout-ms\":1}",
        "{\"target-address\":\"x\",\"port\":80,\"http-version\":\"1.1\"}",
        "{\"mode\":\"http\",\"target-address\":\"x\",\"port\":80,\"dns-behaviour\":{\"resolve\":true}}",
        "{\"target-address\":\"x\",\"port\":80,\"dns-behaviour\":{\"resolve\":true,\"mode\":\"chain\",\"servers\":["
        "\"127.0.0.1:53\"]}}",
        "{\"target-address\":\"x\",\"port\":80,\"domain-strategy\":\"do-not-resolve-domains\",\"dns-behaviour\":{"
        "\"resolve\":false}}"};
    for (size_t i = 0; i < ARRAY_SIZE(bad); ++i)
        require(config(bad[i]) == NULL, bad[i]);
    openLine("{\"mode\":\"http\",\"target-address\":\"origin.test\",\"port\":80,"
             "\"dns-behaviour\":{\"resolve\":false}}");
    require(strstr(sent, "POST http://origin.test:80/ HTTP/1.1\r\n") != NULL, "disabled HTTP policy changed authority");
    closeLine();
    rewrite_target = true;
    openLine("{\"target-address\":\"dest_context->address\",\"port\":\"dest_context->port\",\"username\":\"u\","
             "\"password\":\"p:p\"}");
    require(! stringCompare(
                sent, "CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\nProxy-Authorization: Basic dTpwOnA=\r\n\r\n"),
            "immutable dynamic target/auth bytes");
    require(lineGetUserAuthCount(line) == 0, "proxy credentials became user identity");
    closeLine();
    openLine("{\"mode\":\"http\",\"target-address\":\"127.0.0.1\",\"port\":80,\"path\":\"/"
             "a%2Fb?q=%23\",\"body-mode\":\"fixed\",\"content-length\":0,\"headers\":{\"Authorization\":\"origin\"}}");
    require(strstr(sent, "POST http://127.0.0.1:80/a%2Fb?q=%23 HTTP/1.1\r\n") &&
                strstr(sent, "Content-Length: 0\r\n") && strstr(sent, "Authorization: origin\r\n"),
            "HTTP request wire");
    sendText(false, "x");
    require(! lineIsAlive(line), "fixed zero accepted payload");
    closeLine();
    node_t metadata = nodeHttpProxyClientGet();
    require(metadata.required_padding_left == 10 && (metadata.flags & kNodeFlagSupportsSplice), "capability/padding");
    memoryFree(metadata.type);
}
static void startup(void)
{
    openLine(connect_settings);
    require(writes == 1 && established == 0, "immediate header requires neither input nor Est");
    sendText(false, "early");
    require(writes == 1 && source_paused, "CONNECT early upload escaped");
    tunnelDownstreamEst(proxy, line);
    tunnelDownstreamEst(proxy, line);
    require(established == 2, "repeated Est was suppressed");
    sendText(true, "HTTP/1.1 200 OK\r\nContent-Length: bad\r\nTransfer-Encoding: gzip\r\n\r\nreply");
    require(writes == 2 && strstr(sent, "\r\n\r\nearly") && ! stringCompare(received, "reply") && ! source_paused,
            "CONNECT transition");
    closeLine();
    init_est = source_in_est = init_pause = true;
    openLine(chunk_settings);
    require(writes == 5 && established == 2 && strstr(sent, "\r\n\r\n5\r\nearly\r\n5\r\nearly\r\n"),
            "advisory Pause delayed Init header or repeated Est input escaped FIFO");
    unsigned previous_pauses = pauses[0], previous_resumes = resumes[0];
    for (unsigned i = 0; i < 2; ++i)
    {
        tunnelDownstreamPause(proxy, line);
        tunnelUpstreamPause(proxy, line);
    }
    for (unsigned i = 0; i < 2; ++i)
    {
        tunnelDownstreamResume(proxy, line);
        tunnelUpstreamResume(proxy, line);
    }
    require(pauses[0] == previous_pauses + 2 && resumes[0] == previous_resumes + 2 && pauses[1] == 2 &&
                resumes[1] == 2 && writes == 5,
            "Pause/Resume did not relay every notification transparently");
    closeLine();
    init_pause = init_resume = true;
    openLine(connect_settings);
    require(writes == 1, "nested Resume lost immediate header");
    closeLine();
    init_finish = true;
    openLine(connect_settings);
    require(! lineIsAlive(line) && writes == 0 && finishes == 0, "Init Finish reflected");
    closeLine();
    on_write     = 1;
    write_action = 6;
    openLine(get_settings);
    require(! lineIsAlive(line) && ! stringCompare(received, "ok") && finishes == 1,
            "synchronous header response close");
    closeLine();
    on_write     = 1;
    write_action = 1;
    openLine(chunk_settings);
    require(writes == 3 && strstr(sent, "\r\n\r\n3\r\nnew\r\n"), "nested header upload order");
    closeLine();
}
static void combinedPressure(void)
{
    for (unsigned external_first = 0; external_first < 2; ++external_first)
    {
        openLine(connect_settings);
        hpc_lstate_t *ls = lineGetState(line, proxy);
        sendText(false, "old");
        require(source_paused && tunnelReceiverPayloadPending(proxy, line, true) && ! ls->accepted && writes == 1,
                "CONNECT did not hold the source while waiting for acceptance");
        for (unsigned repeat = 0; repeat < 2; ++repeat)
            tunnelDownstreamPause(proxy, line);
        if (external_first)
            for (unsigned repeat = 0; repeat < 2; ++repeat)
                tunnelDownstreamResume(proxy, line);
        sendText(false, "new");
        require(pauses[0] == 1 && resumes[0] == 0 && source_paused && writes == 1,
                "external notifications released CONNECT's local hold or repeated its Pause");
        sendText(true, "HTTP/1.1 200 OK\r\n\r\nreply");
        require(ls->accepted && ! stringCompare(received, "reply"), "upload pressure blocked the reply");
        if (! external_first)
        {
            require(source_paused && writes == 1 && pauses[0] == 1 && resumes[0] == 0 &&
                        tunnelReceiverPayloadPending(proxy, line, true),
                    "protocol completion released the external hold or its blocked uploads");
            tunnelDownstreamResume(proxy, line);
        }
        require(! source_paused && ! tunnelPayloadPending(line, true) && resumes[0] == 1 &&
                    strstr(sent, "\r\n\r\noldnew"),
                "last hold did not release the source after the ordered uploads");
        closeLine();
    }

    resume_from_pause = true;
    openLine(connect_settings);
    require(! resume_from_pause && source_paused && pauses[0] == 1 && resumes[0] == 0,
            "Resume reentry from local Pause released the startup hold");
    sendText(false, "old");
    pause_from_resume = inject_resume_input = true;
    sendText(true, "HTTP/1.1 200 OK\r\n\r\nreply");
    require(! pause_from_resume && ! inject_resume_input && source_paused && pauses[0] == 2 && resumes[0] == 1 &&
                strstr(sent, "\r\n\r\noldresume"),
            "Resume reentry lost the new external hold or reordered admitted input");
    tunnelDownstreamResume(proxy, line);
    require(! source_paused && resumes[0] == 2, "new reentrant external hold did not release");
    closeLine();
}
typedef struct
{
    unsigned entered, delivered, canceled;
} upload_count_t;

static delivery_result_t commitUpload(void *userdata)
{
    upload_count_t *count = userdata;
    ++count->entered;
    return kDeliveryAccept;
}

static void settleUpload(void *userdata, bool delivered)
{
    upload_count_t *count = userdata;
    if (delivered)
        ++count->delivered;
    else
        ++count->canceled;
}

static void blockedUpload(void)
{
    for (unsigned outcome = 0; outcome < 4; ++outcome)
    {
        openLine(connect_settings);
        hpc_lstate_t  *ls     = lineGetState(line, proxy);
        const uint64_t before = ls->progress_at;
        getWorkerLoop(0)->cur_hrtime += 1000000;
        upload_count_t                  count = {0};
        const tunnel_payload_delivery_t trace = {.context = &count, .commit = commitUpload, .settle = settleUpload};
        require(tunnelSubmitPayload(prev, line, true, input("one", 3), NULL, &trace) == kTunnelPayloadQueued &&
                    tunnelSubmitPayload(prev, line, true, input("", 0), NULL, &trace) == kTunnelPayloadQueued &&
                    tunnelSubmitPayload(prev, line, true, input("two", 3), NULL, &trace) == kTunnelPayloadQueued,
                "blocked inputs did not transfer to the dispatcher");
        require(! count.entered && ! count.delivered && ! count.canceled && writes == 1 && ls->progress_at == before &&
                    ! tunnelDispatchHasRunnableEntries(line) && tunnelReceiverPayloadPending(proxy, line, true),
                "blocked input entered the upload handler, moved idle time or caused a retry");
        if (! outcome || outcome == 3)
        {
            if (outcome == 3)
            {
                sourceClose();
                require(! lineCanStartWork(line, prev) && lineCanStartWork(line, proxy) && line->close_item &&
                            ! lineRunnableEventCount(line) && line->backlog_count == 4 && ! count.canceled,
                        "source close discarded blocked uploads or left a runnable Finish");
            }
            sendText(true, "HTTP/1.1 200 OK\r\n\r\n");
            require(count.entered == 3 && count.delivered == 3 && count.canceled == 0 && writes == 3 &&
                        strstr(sent, "\r\n\r\nonetwo") &&
                        (! outcome ? ls->progress_at > before : (! lineIsAlive(line) && finishes == 1 && ! resumes[0])),
                    "accepted uploads lost order or did not settle on delivery");
        }
        else
        {
            if (outcome == 1)
                sendText(true, "HTTP/1.1 407 Denied\r\n\r\n");
            else
            {
                ls->connect_at = hpcNow(line) - 30000;
                ls->timer->cb((wevent_t *) ls->timer);
            }
            require(! lineIsAlive(line) && writes == 1 && count.canceled == 3 && ! count.entered && ! count.delivered &&
                        ! tunnelPayloadPending(line, true),
                    "failed CONNECT leaked or delivered a held upload");
        }
        closeLine();
    }
}

static void acceptAndFinish(void *userdata)
{
    discard     userdata;
    const char *reply = "HTTP/1.1 200 OK\r\n\r\n";
    tunnelPrevDownstreamPayload(next, line, input(reply, stringLength(reply)));
    require(writes == 1 && ((hpc_lstate_t *) lineGetState(line, proxy))->accepted &&
                tunnelReceiverPayloadPending(proxy, line, true),
            "acceptance replayed uploads inside the owner callback");
    tunnelCloseFrom(prev, line);
}

static void finishReadyUploads(bool block_again)
{
    openLine(connect_settings);
    sendText(false, "old");
    sendText(false, "new");
    if (block_again)
    {
        on_write     = 2;
        write_action = 2;
    }
    wloopInvokeNormalCallback(getWorkerLoop(0), acceptAndFinish, NULL);
    settleClient();
    const char *body = strstr(sent, "\r\n\r\n");
    require(! lineIsAlive(line) && finishes == 1 && ! previous_finishes && ! resumes[0] && body &&
                ! stringCompare(body + 4, "oldnew"),
            "advisory Pause canceled an earlier admitted upload before ordered Finish");
    closeLine();
}

static void delayedUploadFeedback(bool cancel)
{
    openLine(connect_settings);
    sendText(false, "old");
    sendText(false, "new");
    on_write          = 2;
    write_action      = 13;
    const char *reply = "HTTP/1.1 200 OK\r\n\r\n";
    tunnelPrevDownstreamPayload(next, line, input(reply, stringLength(reply)));
    require(lineRunnableEventCount(line) && writes == 2 && source_paused && ! resumes[0],
            "a second upload crossed the receiver gate");
    settleClient();
    require(writes == 2 && established == 130 && source_paused && ! resumes[0] &&
                tunnelReceiverPayloadPending(next, line, true) && ! tunnelDispatchHasRunnableEntries(line),
            "a late Pause or hard block failed to hold the producer without polling");
    sendText(false, "arrival");
    require(writes == 2 && ! tunnelDispatchHasRunnableEntries(line), "new input bypassed the blocked suffix");
    if (cancel)
    {
        sourceClose();
        require(lineIsAlive(line) && ! lineRunnableEventCount(line) && writes == 2 && ! finishes &&
                    tunnelPayloadPending(line, true),
                "source close discarded a blocked upload");
        tunnelUnblockUpstreamPayload(next, line);
        settleClient();
        require(! lineIsAlive(line) && writes == 4 && finishes == 1 && ! previous_finishes && ! resumes[0] &&
                    strstr(sent, "\r\n\r\noldnewarrival"),
                "source close lost or reordered a blocked upload");
    }
    else
    {
        tunnelUnblockUpstreamPayload(next, line);
        tunnelPrevDownstreamResume(next, line);
        require(! source_paused && resumes[0] == 1 && writes == 4 && strstr(sent, "\r\n\r\noldnewarrival"),
                "last feedback hold did not release the ordered uploads and source");
    }
    closeLine();
}

static void closedAdmission(void)
{
    testCaseSet("CONNECT admission refusal and coordinated cancellation");
    openLine(connect_settings);
    sendText(false, "older");
    wloop_t *loop = getWorkerLoop(0);
    require(wloopCloseNormalAdmission(loop), "could not request owner quiescence");
    wloopBeginQuiesce(loop);
    /* A late Init cannot start the timer or the next transport. */
    line_t *held = line;
    line         = twfObservedLine(prev);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(line), IP_PROTO_TCP);
    tunnelNextUpstreamInit(prev, line);
    require(! lineTunnelIsAttached(line, proxy) && next_inits == 1 && ! finishes && ! previous_finishes &&
                twfComponentTimers(loop) == 1,
            "late Init entered the proxy transport");
    tunnelFailLine(prev, line);
    twfReleaseObservedLine(line);
    line = held;
    sendText(true, "HTTP/1.1 200 OK\r\n\r\n");
    httpproxyclientTunnelOnWorkerQuiesce(proxy, 0, NULL);
    require(! twfComponentTimers(loop) && writes == 1, "refused release retained protocol work");
    /* Existing dispatcher inputs settle during the worker's drain. */
    tunnelDispatchQuiesce(getCurrentWorker());
    wloopQuiesceNormalWork(loop);
    tunnelDispatchDrain(getCurrentWorker());
    require(! lineIsAlive(line) && line->aborting && writes == 1 && ! finishes && ! previous_finishes &&
                ! tunnelPayloadPending(line, true),
            "refused release retained a line or input through drain");
    closeLine();
}

static void connectParserRetirement(void)
{
    const char *reply  = "HTTP/1.1 103 Early Hints\r\nLink: /hint\r\n\r\n"
                         "HTTP/1.1 200 Accepted\r\nContent-Length: invalid\r\nX-Reply: yes\r\n\r\nold";
    size_t      length = stringLength(reply);
    for (size_t split = 1; split < length; ++split)
    {
        openLine(connect_settings);
        hpc_lstate_t *ls = lineGetState(line, proxy);
        hpc_tstate_t *ts = tunnelGetState(proxy);
        require(ls->carry && ! ls->saved_header && ts->max_header == 32768,
                "default CONNECT parsing allocation fixture changed");
        sendText(false, "upload");
        check_connect_retirement = true;
        on_receive               = 1;
        receive_action           = 9;
        sendn(true, reply, split);
        sendn(true, reply + split, length - split);
        requireParsingRetired();
        const char *expected = split == length - 2 ? "onewld" : split == length - 1 ? "olnewd" : "oldnew";
        require(! stringCompare(received, expected), "CONNECT fragmented body/nested delivery changed FIFO");
        require(strstr(sent, "\r\n\r\nupload") != NULL, "CONNECT lost queued upload");
        closeLine();
        check_connect_retirement = false;
    }
    for (unsigned close = 0; close < 4; ++close)
    {
        openLine(connect_settings);
        sendText(false, "upload");
        check_connect_retirement = true;
        if (close == 0 || close == 3)
        {
            /* Source Finish preserves a ready suffix. A hard queue
             * refusal aborts the stream before the second write. */
            sendText(false, "unsent");
            on_write     = 2;
            write_action = close == 0 ? 4 : 14;
        }
        else if (close == 1)
            close_signal = 3;
        else
        {
            on_receive     = 1;
            receive_action = 5;
        }
        sendText(true, reply);
        require(! lineIsAlive(line), "CONNECT transition callback close did not settle");
        if (close == 0)
            require(writes == 3 && strstr(sent, "uploadunsent") && finishes == 1 && ! previous_finishes,
                    "source Finish lost the ready CONNECT suffix");
        if (close == 3)
            require(writes == 2 && ! strstr(sent, "unsent") && ! finishes && ! previous_finishes && line->aborting,
                    "CONNECT replay continued after inline upload refusal");
        closeLine();
        check_connect_retirement = false;
    }
    openLine(connect_settings);
    sendText(true, "HTTP/1.1 200 OK\r\n\r\n");
    check_connect_retirement = true;
    requireParsingRetired();
    hpc_lstate_t *ls = lineGetState(line, proxy);
    ls->progress_at  = hpcNow(line) - 300000;
    ls->timer->cb((wevent_t *) ls->timer);
    require(! lineIsAlive(line) && ! line->aborting && previous_finishes == 1 && finishes == 1,
            "accepted CONNECT did not close normally at idle timeout");
    closeLine();
    check_connect_retirement = false;
}

static void responseEnd(bool idle)
{
    testCaseSet(idle ? "proxy response framing at idle timeout" : "proxy response framing at peer EOF");
    static const struct
    {
        const char *response;
        bool        truncated;
    } cases[] = {
        {"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nabc", true},
        {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nabc", true},
        {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-Ok: yes\r\n", true},
        {"HTTP/1.1 200 OK\r\n\r\nabc", false},
    };
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        openLine(get_settings);
        sendText(true, cases[i].response);
        require(lineIsAlive(line) && ! stringCompare(received, "abc") &&
                    ! tunnelReceiverPayloadPending(proxy, line, true),
                "expected an open response with a delivered prefix and no pending upload");
        if (idle)
        {
            hpc_lstate_t *ls = lineGetState(line, proxy);
            ls->progress_at  = hpcNow(line) - 300000;
            ls->timer->cb((wevent_t *) ls->timer);
        }
        else
            tunnelCloseFrom(next, line);
        require(! lineIsAlive(line) && line->aborting == cases[i].truncated &&
                    previous_finishes == ! cases[i].truncated && finishes == (idle && ! cases[i].truncated),
                "response framing was ignored at EOF or idle expiry");
        closeLine();
    }
}

static void framing(void)
{
    responseEnd(false);
    responseEnd(true);
    testCaseSet("proxy response framing");
    const char *response = "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: "
                           "chunked\r\n\r\n3;x=\"y\"\r\nabc\r\n2\r\nde\r\n0\r\nX-Sum: ok\r\n\r\nTAIL";
    size_t      length   = stringLength(response);
    for (size_t split = 1; split < length; ++split)
    {
        openLine(get_settings);
        sendn(true, response, split);
        if (lineIsAlive(line))
            sendn(true, response + split, length - split);
        require(! lineIsAlive(line) && previous_finishes == 1 && ! stringCompare(received, "abcde"),
                "fragmented response/trailer/tail");
        closeLine();
    }
    const char *bad[] = {"HTTP/1.0 200 OK\r\n\r\n",
                         "HTTP/1.1 101 Upgrade\r\n\r\n",
                         "HTTP/1.1 407 Denied\r\n\r\nsecret",
                         "HTTP/1.1 302 Redirect\r\n\r\nsecret",
                         "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n",
                         "HTTP/1.1 205 Reset\r\nContent-Length: 1\r\n\r\nx",
                         "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nContent-Type: x\r\n\r\n"};
    for (size_t i = 0; i < ARRAY_SIZE(bad); ++i)
    {
        openLine(get_settings);
        sendText(true, bad[i]);
        require(! lineIsAlive(line) && ! received_length, "invalid/error response leaked");
        closeLine();
    }
    openLine(fixed_settings);
    sendText(false, "ab");
    sendText(false, "cdef");
    require(lineIsAlive(line) && strstr(sent, "\r\n\r\nabcdef"), "finite upload closed response direction");
    sendText(true, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokTAIL");
    require(! lineIsAlive(line) && previous_finishes == 1 && ! stringCompare(received, "ok"),
            "fixed completion leaked tail");
    closeLine();
    openLine(fixed_settings);
    unsigned before = writes;
    sendText(false, "1234567");
    require(! lineIsAlive(line) && writes == before, "excess fixed bytes escaped");
    closeLine();
    openLine(get_settings);
    sendText(false, "x");
    require(! lineIsAlive(line), "bodyless upload accepted");
    closeLine();
    openLine(chunk_settings);
    sendText(true, "HTTP/1.1 200 OK\r\n\r\nearly");
    sendText(false, "upload");
    require(lineIsAlive(line) && strstr(sent, "6\r\nupload\r\n") && ! stringCompare(received, "early"),
            "concurrent streaming response");
    sourceClose();
    require(strstr(sent, "0\r\n\r\n") != NULL, "missing terminal chunk");
    closeLine();
    openLine(get_settings);
    sendText(true, "HTTP/1.1 204 No Content\r\n\r\nTAIL");
    require(! lineIsAlive(line) && ! received_length, "no-content response");
    closeLine();
    openLine(get_settings);
    for (unsigned i = 0; i < 33 && lineIsAlive(line); ++i)
        sendText(true, "HTTP/1.1 100 Continue\r\n\r\n");
    require(! lineIsAlive(line), "informational cap");
    closeLine();
}
static void reentry(void)
{
    for (unsigned event = 1; event <= 7; ++event)
    {
        openLine(chunk_settings);
        on_write     = 2;
        write_action = event;
        sendText(false, "old");
        if (event == 4 || event == 5 || event == 6)
        {
            /* A receiver closing itself rejects the suffix. Reverse
             * feedback reaches the sender after its admitted chunk. */
            const char *body     = strstr(sent, "\r\n\r\n");
            const char *expected = event == 4 ? "3\r\nold\r\n0\r\n\r\n" : event == 5 ? "3\r\nold" : "3\r\nold\r\n";
            require(! lineIsAlive(line) && body && ! stringCompare(body + 4, expected),
                    "chunk suffix or terminator crossed a finished side");
        }
        else if (event == 2 || event == 7)
        {
            require(strstr(sent, "3\r\nold\r\n") != NULL, "Pause split admitted chunk");
            if (event == 7)
            {
                require(strstr(sent, "old\r\n3\r\nnew\r\n") != NULL,
                        "advisory Pause delayed ready backlog or reordered suffix");
            }
        }
        else
            require(strstr(sent, "old\r\n3\r\nnew\r\n") != NULL, "nested chunk overtook suffix");
        closeLine();
    }
    openLine(chunk_settings);
    on_write     = 2;
    write_action = 11;
    sourceClose();
    require(finishes == 0 && previous_finishes == 0 && established == 0, "terminal callback reflected Finish/Est");
    closeLine();
    openLine(chunk_settings);
    tunnelDownstreamPause(proxy, line);
    unsigned before = writes;
    sourceClose();
    require(writes == before + 1 && strstr(sent, "0\r\n\r\n"), "advisory Pause suppressed terminal chunk");
    closeLine();
    openLine(get_settings);
    sendText(true, "HTTP/1.1 200 OK\r\n\r\n");
    on_receive     = 1;
    receive_action = 9;
    sendText(true, "old");
    require(! stringCompare(received, "oldnew"), "response reentry FIFO");
    closeLine();
    openLine(get_settings);
    sendText(true, "HTTP/1.1 200 OK\r\n\r\n");
    on_receive     = 1;
    receive_action = 10;
    sendText(true, "old");
    require(! stringCompare(received, "oldnew"), "advisory Pause delayed ready response backlog");
    closeLine();
}
static void directBuffers(void)
{
    openLine(connect_settings);
    sendText(true, "HTTP/1.1 200 OK\r\n\r\n");
    sbuf_t   *b        = input("opaque", 6);
    uintptr_t identity = (uintptr_t) b;
    tunnelUpstreamPayload(entry, line, b);
    require(last_up == identity, "CONNECT upload copied");
    b        = input("opaque", 6);
    identity = (uintptr_t) b;
    tunnelDownstreamPayload(proxy, line, b);
    require(last_down == identity, "CONNECT download copied");
    closeLine();
    openLine(fixed_settings);
    b        = input("abcdef", 6);
    identity = (uintptr_t) b;
    tunnelUpstreamPayload(entry, line, b);
    require(last_up == identity, "fixed upload copied");
    closeLine();
    openLine(chunk_settings);
    b            = input("abcdef", 6);
    identity     = (uintptr_t) b;
    on_write     = 2;
    write_action = 2;
    tunnelUpstreamPayload(entry, line, b);
    require(second_up == identity && strstr(sent, "6\r\nabcdef\r\n") && writes == 3, "chunk body/tail bytes");
    closeLine();
    const char *headers[] = {"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n",
                             "HTTP/1.1 200 OK\r\n\r\n",
                             "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\n"};
    for (size_t i = 0; i < ARRAY_SIZE(headers); ++i)
    {
        openLine(get_settings);
        sendText(true, headers[i]);
        b        = input("abc", 3);
        identity = (uintptr_t) b;
        tunnelDownstreamPayload(proxy, line, b);
        require(last_down == identity, "body-only download copied");
        b        = input("def", 3);
        identity = (uintptr_t) b;
        tunnelDownstreamPayload(proxy, line, b);
        require(last_down == identity, "exact body boundary copied");
        if (i == 2)
            sendText(true, "\r\n0\r\n\r\nTAIL");
        require(! stringCompare(received, "abcdef"), "direct body bytes");
        closeLine();
    }
    openLine(get_settings);
    sendText(true, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n");
    sendText(true, "ab\r\n3\r\ncde\r\n0\r\n\r\nTAIL");
    require(! lineIsAlive(line) && ! stringCompare(received, "abcde"), "mixed parsing fallback");
    closeLine();
}
static void ordinaryReadPreferences(void)
{
    openLine(connect_settings);
    linePreferOrdinaryReadBoth(line);
    linePreferOrdinaryReadBoth(line);
    sendText(true, "HTTP/1.1 200");
#if WW_HAVE_SPLICE
    // A preference cannot promise ordinary input: an already admitted delivery
    // or a Mux association can still supply a private pipe, including in headers.
    representation = 2;
#endif
    sendText(true, " OK\r\n\r\n");
    for (unsigned i = 0; i < 3; ++i)
    {
        representation     = i;
        sbuf_t   *upload   = input("abc", 3);
        uintptr_t identity = (uintptr_t) upload;
        tunnelUpstreamPayload(proxy, line, upload);
        require(last_up == identity, "read preference changed opaque upload forwarding");
        sbuf_t *download = input("def", 3);
        identity         = (uintptr_t) download;
        tunnelDownstreamPayload(proxy, line, download);
        require(last_down == identity, "read preference changed opaque download forwarding");
    }
    require(linePrefersOrdinaryReadUpstream(line) && linePrefersOrdinaryReadDownstream(line) &&
                ! stringCompare(received, "defdefdef"),
            "mixed representations lost preferences or response bytes");
    representation = 0;
    closeLine();
}

static void additionalBoundaries(void)
{
    late_init = true;
    openLine(connect_settings);
    require(! lineIsAlive(line) && ! writes && ! finishes, "late Init created work");
    closeLine();
    quiesce_in_init = true;
    openLine(connect_settings);
    require(lineIsAlive(line) && ! writes && ! ((hpc_lstate_t *) lineGetState(line, proxy))->timer,
            "quiescence during Init emitted header or retained timer");
    closeLine();
    init_est     = true;
    close_signal = 1;
    openLine(connect_settings);
    require(! lineIsAlive(line) && finishes == 1 && writes == 1, "Est closure changed the admitted header");
    closeLine();
    init_pause   = true;
    close_signal = 2;
    openLine(connect_settings);
    require(! lineIsAlive(line) && finishes == 1 && writes == 1, "Pause closure changed the admitted header");
    closeLine();
    openLine(connect_settings);
    close_signal = 3;
    sendText(true, "HTTP/1.1 200 OK\r\n\r\ntail");
    require(! lineIsAlive(line) && finishes == 1 && ! stringCompare(received, "tail"),
            "Resume closure overtook the already accepted response");
    closeLine();
    openLine(chunk_settings);
    on_write     = 3;
    write_action = 4;
    sendText(false, "old");
    require(! lineIsAlive(line) && writes == 4 && strstr(sent, "old\r\n0\r\n\r\n"), "tail closure lost terminal order");
    closeLine();
    openLine(get_settings);
    on_receive     = 1;
    receive_action = 4;
    sendText(true, "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc");
    require(! lineIsAlive(line) && ! stringCompare(received, "abc"), "response callback close");
    closeLine();
    openLine(chunk_settings);
    on_write     = 2;
    write_action = 7;
    sendText(false, "old");
    unsigned pending_writes = writes;
    on_receive              = 1;
    receive_action          = 12;
    sendText(true, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    require(! lineIsAlive(line) && writes == pending_writes, "final response resumed canceled upload");
    closeLine();
    /* Maximum interoperable credential pair and lossless path/query bytes. */
    char user[256], password[256], json[2048];
    memorySet(user, 'u', 255);
    user[255] = 0;
    memorySet(password, 'p', 255);
    password[255] = 0;
    stringNPrintf(json,
                  sizeof(json),
                  "{\"target-address\":\"x\",\"port\":443,\"username\":\"%s\",\"password\":\"%s\"}",
                  user,
                  password);
    openLine(json);
    char *auth = strstr(sent, "Proxy-Authorization: Basic ");
    require(auth && (size_t) (strstr(auth, "\r\n") - auth) == stringLength("Proxy-Authorization: Basic ") + 684,
            "maximum Basic encoding");
    closeLine();
    openLine("{\"mode\":\"http\",\"target-address\":\"x\",\"port\":80,\"method\":\"HEAD\",\"body-mode\":\"none\"}");
    sendText(true, "HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\nTAIL");
    require(! lineIsAlive(line) && ! received_length, "HEAD delivered body");
    closeLine();
    openLine(connect_settings);
    sbuf_t *b = hpcBuffer(line, kHpcDeliveryLimit);
    memorySet(sbufGetMutablePtr(b), 0, kHpcDeliveryLimit);
    sbufSetLength(b, kHpcDeliveryLimit);
    tunnelUpstreamPayload(entry, line, b);
    hpc_lstate_t *ls = lineGetState(line, proxy);
    require(lineIsAlive(line) && tunnelReceiverPayloadPending(proxy, line, true) && writes == 1,
            "exact upload payload budget admission");
    /* A full upload budget cannot block a response in the other direction. */
    tunnelDownstreamPause(proxy, line);
    sendText(true, "HTTP/1.1 200 OK\r\n\r\nreply");
    require(! stringCompare(received, "reply") && writes == 1, "full upload blocked response or bypassed Pause");
    tunnelDownstreamResume(proxy, line);
    settleClient();
    require(lineIsAlive(line) && writes == 2 && ! tunnelPayloadPending(line, true) && ! source_paused,
            "full upload did not drain on Resume");
    closeLine();
    openLine(connect_settings);
    b = hpcBuffer(line, kHpcDeliveryLimit);
    sbufSetLength(b, kHpcDeliveryLimit);
    tunnelUpstreamPayload(entry, line, b);
    sendText(false, "x");
    require(lineIsAlive(line) && writes == 1, "two valid blocked uploads rejected");
    sendText(true, "HTTP/1.1 200 OK\r\n\r\n");
    require(writes == 3 && sent[sent_length - 1] == 'x' && sent_length > kHpcDeliveryLimit,
            "valid consecutive uploads lost order or bytes");
    closeLine();
    openLine(get_settings);
    char oversized[9000];
    memorySet(oversized, 'x', sizeof(oversized));
    memoryCopy(oversized, "HTTP/1.1 200 ", 13);
    sendn(true, oversized, sizeof(oversized));
    require(! lineIsAlive(line), "status line cap");
    closeLine();
    openLine(
        "{\"mode\":\"http\",\"target-address\":\"x\",\"port\":80,\"body-mode\":\"none\",\"max-header-bytes\":1024}");
    char fields[1024];
    memorySet(fields, 'a', sizeof(fields));
    memoryCopy(fields, "HTTP/1.1 200 OK\r\nX: ", 20);
    sendn(true, fields, sizeof(fields));
    require(! lineIsAlive(line), "incomplete header cap");
    closeLine();
    openLine(get_settings);
    sendText(true, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
    char chunk[1024];
    memorySet(chunk, 'a', sizeof(chunk));
    sendn(true, chunk, sizeof(chunk));
    require(! lineIsAlive(line), "chunk line cap");
    closeLine();
    openLine(fixed_settings);
    sendText(false, "abc");
    unsigned before = writes;
    sourceClose();
    require(writes == before, "truncated fixed upload emitted completion");
    closeLine();
    openLine(connect_settings);
    tunnelCloseFrom(next, line);
    require(! lineIsAlive(line) && ! finishes, "response truncation reflected");
    closeLine();
    /* Real pipe materialization must exceed the deliberately tiny pool tiers. */
#if WW_HAVE_SPLICE
    unsigned old_representation = representation;
    representation              = 1;
    openLine(get_settings);
    char mixed[4096];
    memorySet(mixed, 'b', sizeof(mixed));
    const char *head = "HTTP/1.1 200 OK\r\nContent-Length: 4000\r\n\r\n";
    size_t      h    = stringLength(head);
    memoryCopy(mixed, head, h);
    sendn(true, mixed, h + 4000);
    require(! lineIsAlive(line) && received_length == 4000, "large pipe parsing geometry");
    closeLine();
    representation = old_representation;
#endif
    for (unsigned mode = 0; mode < 3; ++mode)
    {
        openLine(mode == 1 ? connect_settings : get_settings);
        wloop_t *loop        = getWorkerLoop(0);
        ls                   = lineGetState(line, proxy);
        const uint64_t start = UINT64_C(5000000000);
        loop->cur_hrtime     = start * 1000;
        ls->progress_at      = start;
        ls->connect_at       = start;
        uint32_t duration    = mode == 0 ? 15000 : mode == 1 ? 30000 : 300000;
        if (mode == 0)
            sendText(true, "HTTP/1.1 200");
        loop->cur_hrtime = (start + duration - 1) * 1000;
        ls->timer->cb((wevent_t *) ls->timer);
        require(lineIsAlive(line), "deadline early");
        tunnelDownstreamPause(proxy, line);
        tunnelDownstreamResume(proxy, line);
        tunnelDownstreamEst(proxy, line);
        loop->cur_hrtime = (start + duration) * 1000;
        ls->timer->cb((wevent_t *) ls->timer);
        require(! lineIsAlive(line), "cached deadline missed");
        closeLine();
    }
}

#include "http_proxy_client_queue.h"

static void limitsAndTimers(void)
{
    testCaseSet("proxy upload limits and deadlines");
    /* A blocked upload tests dispatcher admission. After CONNECT the
     * same input reaches the proxy's independent per-delivery limit. */
    for (unsigned accepted = 0; accepted < 2; ++accepted)
    {
        openLine(connect_settings);
        if (accepted)
            sendText(true, "HTTP/1.1 200 OK\r\n\r\n");
        require(entry == proxy && lineIsAlive(line) && source_paused == ! accepted &&
                    ! tunnelDeliveryPending(line, true),
                "CONNECT did not settle before testing the upload limit");
        buffer_pool_t *pool = lineGetBufferPool(line);
        sbuf_t        *b    = bufferpoolGetBestFit(pool, kHpcDeliveryLimit + 1, bufferpoolGetLargeBufferPadding(pool));
        sbufSetLength(b, kHpcDeliveryLimit + 1);
        const tunnel_payload_result_t result = tunnelSubmitPayload(prev, line, true, b, NULL, NULL);
        require(result == (accepted ? kTunnelPayloadInline : kTunnelPayloadQueued),
                "oversized upload reached the wrong admission boundary");
        if (! accepted)
        {
            require(lineIsAlive(line) && writes == 1, "queued upload failed before proxy delivery");
            sendText(true, "HTTP/1.1 200 OK\r\n\r\n");
        }
        require(! lineIsAlive(line) && line->aborting && writes == 1 && ! finishes && ! previous_finishes,
                "oversized upload reached the transport or ended gracefully");
        closeLine();
    }
    openLine(get_settings);
    sendText(true, "HTTP/1.1 200 OK\r\n");
    hpc_lstate_t *ls = lineGetState(line, proxy);
    ls->header_at    = hpcNow(line) - 15000;
    wtimer_t *timer  = ls->timer;
    timer->cb((wevent_t *) timer);
    require(! lineIsAlive(line), "header deadline");
    closeLine();
    openLine(connect_settings);
    ls             = lineGetState(line, proxy);
    ls->connect_at = hpcNow(line) - 30000;
    tunnelDownstreamPause(proxy, line);
    timer = ls->timer;
    timer->cb((wevent_t *) timer);
    require(! lineIsAlive(line), "paused CONNECT deadline");
    closeLine();
    openLine(get_settings);
    ls              = lineGetState(line, proxy);
    ls->progress_at = hpcNow(line) - 300000;
    timer           = ls->timer;
    timer->cb((wevent_t *) timer);
    require(! lineIsAlive(line), "idle deadline");
    closeLine();
    openLine(connect_settings);
    httpproxyclientTunnelOnWorkerQuiesce(proxy, 0, NULL);
    ls = lineGetState(line, proxy);
    require(! ls->timer, "timer quiescence");
    unsigned before = writes;
    sendText(false, "late");
    require(writes == before, "quiescence payload");
    tunnelFailLine(prev, line);
    closeLine();
}
#ifdef HPC_DNS_TEST
#include "http_proxy_client_dns_cases.h"
#endif
int main(void)
{
    testSpliceInventoryInitialize(64);
    testCaseSet("http_proxy_client_lifecycle_test");
    discard representation;
    GSTATE.flag_initialized = true;
    GSTATE.line_close_timeout_ms = 600000;
    GSTATE.workers_count    = 1;
    master_pool_t *large = masterpoolCreateWithCapacity(8), *medium = masterpoolCreateWithCapacity(8),
                  *small = masterpoolCreateWithCapacity(8), *splice = masterpoolCreateWithCapacity(8),
                  *ios  = masterpoolCreateWithCapacity(8);
    buffer_pool_t *pool = bufferpoolCreate(large, medium, small, 4, 1024, 512, 128, 4096, 4096);
    bufferpoolUpdateAllocationPaddings(pool, 64, 64, 64, 64);
    threadsafe_generic_pool_t *io_pool =
        threadsafegenericpoolCreateWithDefaultAllocatorAndCapacity(ios, sizeof(wio_t), 8);
    GSTATE.shortcut_buffer_pools = &pool;
    GSTATE.shortcut_wios_pools   = &io_pool;
    wloop_t *loop                = wloopCreate(WLOOP_FLAG_AUTO_FREE, pool, 0);
    GSTATE.shortcut_loops        = &loop;
    worker_t worker              = {.wid = 0, .buffer_pool = pool, .wios_pool = io_pool, .loop = loop};
    GSTATE.workers  = &worker;
    atomicStoreExplicit(&loop->status, WLOOP_STATUS_RUNNING, memory_order_release);
    testWorkerBindWID(0);
    wloopUpdateTime(loop);
    configuration();
#ifdef HPC_DNS_TEST
    dnsTests();
#endif
    startup();
    pinnedDestinations();
    combinedPressure();
    blockedUpload();
    finishReadyUploads(false);
    finishReadyUploads(true);
    delayedUploadFeedback(false);
    delayedUploadFeedback(true);
    connectParserRetirement();
    framing();
    reentry();
    directBuffers();
    ordinaryReadPreferences();
    connectReadPressure();
    fullQueue();
    limitsAndTimers();
    additionalBoundaries();
#if WW_HAVE_SPLICE
    for (representation = 1; representation <= 2; ++representation)
    {
        startup();
        combinedPressure();
        connectParserRetirement();
        framing();
        reentry();
        directBuffers();
    }
#endif
    closedAdmission();
    wloopDestroy(&loop);
    testWorkerUnbindWID();
    threadsafegenericpoolDestroy(io_pool);
    bufferpoolDestroy(pool);
    master_pool_t *pools[] = {large, medium, small, splice, ios};
    for (size_t i = 0; i < ARRAY_SIZE(pools); ++i)
    {
        masterpoolMakeEmpty(pools[i]);
        masterpoolDestroy(pools[i]);
    }
    puts("http_proxy_client_lifecycle: passed");
    return 0;
}
