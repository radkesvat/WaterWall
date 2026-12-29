/*
 * Covers: socks5server udp identity; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Cases: invalidDomain, spliceDatagrams, queuedReplyIdentity, fixedReplyIdentity, replacementAfterYield
 * CTest: waterwall.socks5server_udp_identity_unit
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "Socks5Server/internal.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/protocols/splice_source.h"
#include "socks5server_lines.h"

static tunnel_t        *server, *prev, *next;
static tunnel_chain_t  *chain;
static twf_worker_env_t env;
static line_t          *client, *remotes[128], *expected;
static unsigned         created, delivered, finished;
static bool             rewrite_destination, fail_init, close_client_in_init, close_client_in_finish;
static bool             splice_input;
static const uint8_t   *active_wire;
static size_t           active_length;
static const uint8_t   *reply_bytes;
static size_t           reply_length;
static unsigned         replies;

static sbuf_t *spliceBytes(const void *data, size_t len, size_t prefix, bool headroom)
{
    twfRequire(prefix <= len && prefix <= 300 && (headroom || prefix == 0), "invalid splice fixture prefix");
    sbuf_t *b = headroom ? bufferpoolGetSpliceBuffer(env.pool) : twfTrackAcquired(sbufCreateSplice(0));
    twfRequire(b != NULL && (headroom || testSpliceSourceInitPipe(b) == 0), "private pipe allocation failed");
    const size_t body = len - prefix;
    if (body)
        twfRequire(write(sbufSpliceMetadata(b).pipefd[1], (const uint8_t *) data + prefix, body) == (ssize_t) body,
                   "private pipe population failed");
    b->capacity = b->initial_headroom + (uint32_t) body;
    sbufSetLength(b, (uint32_t) body);
    sbufShiftLeft(b, (uint32_t) prefix);
    if (prefix)
        sbufWrite(b, data, (uint32_t) prefix);
    return b;
}

static input_result_t retireOwner(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *trigger = inputTake(input);
    lineReuseBuffer(l, trigger);
    tunnelCloseFrom(t, l);
    return kInputReady;
}

static void closeClient(void)
{
    tunnelUpstreamPayload(prev, client, bufferpoolGetSmallBuffer(lineGetBufferPool(client)));
}
static void initNext(tunnel_t *t, line_t *l)
{
    discard t;
    twfRequire(created < 128, "remote capture overflow");
    remotes[created++] = l;
    lineRef(l);
    socks5server_lstate_t *ls = lineGetState(l, server);
    socks_address_t        original;
    twfRequire(socksAddressDecode(active_wire, active_length, &original) == kSocksAddressComplete, "fixture vector");
    twfRequire(ls->client_line == client, "remote parent was not published before Init");
    twfRequire(lineGetUserAuthCount(l) == 2 && lineGetUserAuthAt(l, 0)->has_credentials &&
                   stringCompare(lineGetUserAuthAt(l, 0)->credentials.username, "previous") == 0 &&
                   lineGetUserAuthAt(l, 1)->has_handle && lineGetUserAuthAt(l, 1)->handle.user_id == 42 &&
                   stringCompare(lineGetUserAuthAt(l, 1)->credentials.username, "fixture") == 0,
               "UDP backend lost or duplicated ingress identities");
    const address_context_t *source        = lineGetSourceAddressContext(l);
    const address_context_t *client_source = lineGetSourceAddressContext(client);
    twfRequire(addresscontextIsIp(source) && ipAddrEqualsExact(&source->ip_address, &client_source->ip_address) &&
                   source->port == client_source->port && source->proto_udp && ! source->proto_tcp,
               "UDP backend source identity missing before Init");
    twfRequire(lineGetRoutingContext(l)->local_listener_port == lineGetRoutingContext(client)->local_listener_port &&
                   lineGetRoutingContext(l)->peer_source_port == lineGetRoutingContext(client)->peer_source_port,
               "UDP backend Init lost the relay or peer port");
    const address_context_t *destination = lineGetDestinationAddressContext(l);
    const void *destination_bytes        = original.kind == kSocksAddressDomain ? (const void *) destination->domain
                                           : original.kind == kSocksAddressIpv4
                                               ? (const void *) &destination->ip_address.u_addr.ip4.addr
                                               : (const void *) &destination->ip_address.u_addr.ip6;
    twfRequire((original.kind == kSocksAddressDomain
                    ? addresscontextIsDomain(destination) && destination->domain_len == original.length
                : original.kind == kSocksAddressIpv4 ? addresscontextIsIpv4(destination)
                                                     : addresscontextIsIpv6(destination)) &&
                   memoryEqual(destination_bytes, original.bytes, original.length) &&
                   destination->port == original.port && destination->proto_udp && ! destination->proto_tcp,
               "UDP backend destination or protocol changed before Init");
    twfRequire(linePrefersOrdinaryReadUpstream(l) && linePrefersOrdinaryReadDownstream(l),
               "UDP remote read preferences were not published before Init");
    twfRequire(ls->remote_key && ls->remote_key->address.kind == original.kind &&
                   ls->remote_key->address.port == original.port && ls->remote_key->address.length == original.length &&
                   memoryEqual(ls->remote_key->address.bytes, original.bytes, original.length),
               "immutable identity not published before Init");
    socks5server_lstate_t                 *parent = lineGetState(client, server);
    const socks5server_remote_map_t_value *entry =
        socks5server_remote_map_t_get(&parent->udp_remote_lines, ls->remote_key);
    twfRequire(entry && entry->second == l, "remote registry missing before Init");
    /* The creator and observer keep two references in addition to the remote links. */
    twfRequire(twfLineRefCount(client) >= 2U + socks5server_remote_map_t_size(&parent->udp_remote_lines),
               "remote did not retain the client before Init");
    if (rewrite_destination)
        twfRequire(addresscontextSetIpAddressPortProtocol(
                       lineGetDestinationAddressContext(l), "203.0.113.9", 444, IP_PROTO_UDP),
                   "invalid fixed UDP endpoint");
    if (fail_init)
        tunnelCloseFrom(t, l);
    else if (close_client_in_init)
        closeClient();
}
static input_result_t payload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *b = inputTake(input);
    discard t;
    twfRequire(l == (expected ? expected : remotes[created - 1]), "datagram selected wrong colliding destination");
    twfRequire(! sbufIsSplice(b), "UDP request body was not fully materialized");
    twfRequire(sbufGetLength(b) == 1 && *(const uint8_t *) sbufGetRawPtr(b) == 'X', "datagram body changed");
    ++delivered;
    lineReuseBuffer(l, b);
    return kInputReady;
}
static input_result_t reply(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *b = inputTake(input);
    discard t;
    twfRequire(l == client && ! sbufIsSplice(b), "UDP response did not use ordinary provider-client storage");
    twfRequire(sbufGetLength(b) == reply_length && memoryEqual(sbufGetRawPtr(b), reply_bytes, reply_length),
               "UDP response bytes changed");
    ++replies;
    lineReuseBuffer(l, b);
    return kInputReady;
}
static void ownerFinish(tunnel_t *t, line_t *l)
{
    discard t;
    twfRequire(l == client, "UDP provider finished the wrong line");
}
static void finishNext(tunnel_t *t, line_t *l)
{
    discard                t;
    socks5server_lstate_t *ls = lineGetState(l, server);
    twfRequire(ls->kind == kSocks5ServerLineKindNone, "remote state was not destroyed before Finish");
    ++finished;
    if (close_client_in_finish && lineIsAlive(client))
    {
        close_client_in_finish = false;
        closeClient();
    }
}
static bool lineInfo(tunnel_t *t, const line_t *l, udplistener_dynamic_line_info_t *out)
{
    discard t;
    /* The fixture assigns each endpoint a distinct port and uses it as the generation. */
    const uint16_t port = l->routing_context.local_listener_port;
    *out                = (udplistener_dynamic_line_info_t) {
                       .is_dynamic       = true,
                       .expected_wid     = 0,
                       .generation       = port,
                       .handle           = {.owner_wid = 0, .generation = port},
                       .bound_local_port = port,
    };
    return true;
}
static line_t *openClient(const char *source, uint16_t port)
{
    socks5server_tstate_t *ts      = tunnelGetState(server);
    line_t                *ingress = twfObservedLine(prev);
    twfRequire(addresscontextSetIpAddressPortProtocol(lineGetSourceAddressContext(ingress), source, port, IP_PROTO_UDP),
               "invalid UDP client address");
    const char *local = addresscontextIsIpv4(lineGetSourceAddressContext(ingress)) ? "127.0.0.1" : "::1";
    twfRequire(
        addresscontextSetIpAddressPortProtocol(lineGetDestinationAddressContext(ingress), local, port, IP_PROTO_UDP),
        "invalid UDP listener address");
    lineGetRoutingContext(ingress)->local_listener_port = port;
    lineGetRoutingContext(ingress)->peer_source_port    = port == 1080 ? 53142 : 53143;
    lineAddAuthenticatedCredentials(ingress, "previous", "value");
    socks5server_assoc_entry_t entry = {.generation     = port,
                                        .owner_wid      = 0,
                                        .dynamic_handle = {.owner_wid = 0, .generation = port},
                                        .assigned_port  = port,
                                        .user_handle    = {.generation = 5, .user_id = 42},
                                        .auth_username  = stringDuplicate("fixture"),
                                        .auth_password  = stringDuplicate("test"),
                                        .active         = true};
    entry.control                    = twfSocks5Control(prev, server, entry.dynamic_handle);
    twfRequire(socks5server_assoc_map_t_insert(ts->worker_associations, port, entry).inserted, "fixture association");
    tunnelNextUpstreamInit(prev, ingress);
    twfRequire(linePrefersOrdinaryReadUpstream(ingress) && linePrefersOrdinaryReadDownstream(ingress),
               "UDP client read preferences were not published during Init");
    return ingress;
}

static void closeControl(uint16_t port)
{
    line_t *control = socks5serverFindWorkerAssociation(server, 0, port)->control;
    tunnelCloseFrom(prev, control);
    twfReleaseObservedLine(control);
}

static void setupWithSource(const char *source)
{
    twfWorkerEnvSetup(&env, 8192, 300);
    server = twfSocks5Server();
    prev   = tunnelCreate(NULL, 0, 0);
    next   = tunnelCreate(NULL, 0, 0);
    tunnelBind(prev, server);
    tunnelBind(server, next);
    prev->fnPayloadU           = retireOwner;
    prev->fnPayloadD           = reply;
    prev->fnFinishD            = ownerFinish;
    next->fnInitU              = initNext;
    next->fnPayloadU           = payload;
    next->fnFinishU            = finishNext;
    tunnel_t *path[]           = {prev, server, next};
    chain                      = twfChainCreate(path, ARRAY_SIZE(path), false);
    socks5server_tstate_t *ts                          = tunnelGetState(server);
    ts->workers_count                                  = 1;
    ts->worker_associations                            = memoryAllocateZero(sizeof(*ts->worker_associations));
    ts->dynamic_provider =
        (udplistener_dynamic_provider_t) {.instance = prev, .get_line_info = lineInfo, .close = twfSocks5CloseEndpoint};
    client  = openClient(source, 1080);
    created = delivered = finished = 0;
    expected                       = NULL;
    rewrite_destination = fail_init = close_client_in_init = close_client_in_finish = false;
    splice_input                                                                    = false;
    replies                                                                         = 0;
    reply_bytes                                                                     = NULL;
    reply_length                                                                    = 0;
}
static void setup(void)
{
    setupWithSource("127.0.0.1");
}
static void sendDatagram(const uint8_t *address, size_t length, line_t *remote)
{
    expected      = remote;
    active_wire   = address;
    active_length = length;
    uint8_t wire[kSocks5ServerUdpHeaderMaxLen + 1];
    twfRequire(length + 4 <= sizeof(wire), "datagram fixture overflow");
    uint8_t *p = wire;
    p[0] = p[1] = p[2] = 0;
    memoryCopy(p + 3, address, length);
    p[length + 3] = 'X';
    sbuf_t *b     = splice_input ? spliceBytes(wire, length + 4, 2, true) : bufferpoolGetSmallBuffer(env.pool);
    if (! splice_input)
    {
        sbufSetLength(b, (uint32_t) (length + 4));
        memoryCopy(sbufGetMutablePtr(b), wire, length + 4);
    }
    tunnelNextUpstreamPayload(prev, client, b);
}
static void teardown(void)
{
    if (lineIsAlive(client))
        closeClient();
    for (unsigned i = 0; i < created; ++i)
    {
        twfRequire(! lineIsAlive(remotes[i]) && twfLineRefCount(remotes[i]) == 1,
                   "remote death/reference settlement failed");
        twfReleaseObservedLine(remotes[i]);
    }
    twfRequire(twfLineRefCount(client) == 1, "parent reference leak");
    twfReleaseObservedLine(client);
    socks5server_tstate_t *ts = tunnelGetState(server);
    closeControl(1080);
    socks5server_assoc_map_t_drop(ts->worker_associations);
    memoryFree(ts->worker_associations);
    twfChainDestroy(chain);
    tunnelDestroy(server);
    tunnelDestroy(prev);
    tunnelDestroy(next);
    twfWorkerEnvTeardown(&env);
}
static void invalidDomain(void)
{
    twfSetCase("UDP drops a non-text domain without disturbing the client or its other remotes");
    setup();
    const uint8_t          valid[] = {3, 3, 'A', 'b', 'C', 0, 80};
    socks5server_lstate_t *ls      = lineGetState(client, server);
    for (unsigned i = 0; i < 3; ++i)
    {
        uint8_t invalid[sizeof(valid)];
        memoryCopy(invalid, valid, sizeof(valid));
        invalid[2 + i]          = 0;
        const uint32_t refs     = twfLineRefCount(client);
        const unsigned existing = created;
        splice_input            = i == 1;
        sendDatagram(invalid, sizeof(invalid), NULL);
        twfRequire(lineIsAlive(client) && created == existing && delivered == i && finished == 0 &&
                       socks5server_remote_map_t_size(&ls->udp_remote_lines) == created,
                   "invalid domain reached remote Init, changed the map or delivered a datagram");
        twfRequire(twfLineRefCount(client) == refs, "invalid domain leaked a client reference");
        twfRequireNoLeakedBuffers();

        sendDatagram(valid, sizeof(valid), i == 0 ? NULL : remotes[0]);
        twfRequire(created == 1 && delivered == i + 1, "valid datagram did not use the same association");
    }
    teardown();
}

static void spliceDatagrams(void)
{
    const uint8_t ipv4[] = {1, 127, 0, 0, 1, 0, 80};
    twfSetCase("splice UDP decode and ordinary response framing preserve full datagrams");
    setup();
    splice_input = true;
    sendDatagram(ipv4, sizeof(ipv4), NULL);
    sendDatagram(ipv4, sizeof(ipv4), remotes[0]);
    twfRequire(created == 1 && delivered == 2, "splice UDP decode changed destination identity");
    uint8_t body[3000], response[3 + sizeof(ipv4) + sizeof(body)] = {0};
    for (size_t i = 0; i < sizeof(body); ++i)
        body[i] = (uint8_t) i;
    memoryCopy(response + 3, ipv4, sizeof(ipv4));
    memoryCopy(response + 3 + sizeof(ipv4), body, sizeof(body));
    reply_bytes  = response;
    reply_length = sizeof(response);
    for (unsigned mode = 0; mode < 3; ++mode)
    {
        sbuf_t *b;
        if (mode < 2)
            b = spliceBytes(body, sizeof(body), mode ? 0 : 17, mode == 0);
        else
        {
            b = twfTrackAcquired(sbufCreateWithPadding(sizeof(body), 0));
            sbufWrite(b, body, sizeof(body));
            sbufSetLength(b, sizeof(body));
        }
        tunnelPrevDownstreamPayload(next, remotes[0], b);
        twfRequire(replies == mode + 1, "UDP framed response was not delivered once");
    }
    teardown();
    twfSetCase("splice malformed UDP header closes and settles its private pipe");
    setup();
    const uint8_t invalid[] = {1, 0, 0, 1, 127, 0, 0, 1, 0, 80, 'X'};
    tunnelNextUpstreamPayload(prev, client, spliceBytes(invalid, sizeof(invalid), 0, true));
    twfRequire(created == 0 && delivered == 0, "malformed pipe backed datagram reached a backend");
    teardown();
    twfSetCase("splice UDP Init failure releases converted input");
    setup();
    splice_input = fail_init = true;
    sendDatagram(ipv4, sizeof(ipv4), NULL);
    twfRequire(created == 1 && ! lineIsAlive(remotes[0]) && delivered == 0,
               "splice UDP Init failure retained remote or forwarded payload");
    teardown();
}
static void sourceIdentity(void)
{
    const char   *sources[]     = {"127.0.0.2", "2001:db8::2"};
    const uint8_t destination[] = {1, 127, 0, 0, 1, 0, 80};
    for (unsigned i = 0; i < 2; ++i)
    {
        twfSetCase("UDP backend preserves IPv4/IPv6 observed source before Init and recreation");
        setupWithSource(sources[i]);
        sendDatagram(destination, sizeof(destination), NULL);
        twfRequire(created == 1 && delivered == 1, "first UDP backend was not created");
        tunnelCloseFrom(next, remotes[0]);
        twfRequire(! lineIsAlive(remotes[0]) && lineIsAlive(client),
                   "backend Finish leaked its line or destroyed the borrowed client");
        sendDatagram(destination, sizeof(destination), NULL);
        twfRequire(created == 2 && delivered == 2, "UDP backend was not recreated");
        closeClient();
        twfRequire(! lineIsAlive(client) && ! lineIsAlive(remotes[1]),
                   "client Finish did not release its owner and close the backend");
        teardown();
    }
}
/* The fake connector alternates A and B on one backend line. Replies leave
 * the connector as ordinary buffers and return in reverse order. */
static buffer_queue_t delayed;
static input_result_t alternateBackends(tunnel_t *t, line_t *line, input_t *input)
{
    discard payload(t, line, input);
    sbuf_t *response = bufferpoolGetSmallBuffer(env.pool);
    if (delivered % 2 == 1)
        sbufAppendBytesInPlace(response, "A", 1);
    /* B returns an empty datagram. */
    twfRequire(bufferqueueTryPushFront(&delayed, &response), "cannot queue UDP response");
    return kInputReady;
}

static void queuedReplyIdentity(void)
{
    twfSetCase("reversed responses from two backends echo the original SOCKS address and port");
    setup();
    rewrite_destination = true;
    next->fnPayloadU    = alternateBackends;
    bufferqueueInitEmpty(&delayed);
    const uint8_t  domain[]  = {3, 6, 'X', '.', 'T', 'e', 'S', 't', 0x13, 0x89};
    const uint8_t  ipv4[]    = {1, 127, 0, 0, 1, 0, 80};
    const uint8_t  ipv6[]    = {4, 0x20, 1, 0x0d, 0xb8, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x12, 0x34};
    const uint8_t *targets[] = {domain, ipv4, ipv6};
    const size_t   lengths[] = {sizeof(domain), sizeof(ipv4), sizeof(ipv6)};
    for (size_t i = 0; i < ARRAY_SIZE(targets); ++i)
    {
        sendDatagram(targets[i], lengths[i], NULL);
        sendDatagram(targets[i], lengths[i], remotes[i]);
        twfRequire(created == i + 1 && bufferqueueGetEntryCount(&delayed) == 2, "the two sends did not use one remote");
        uint8_t expected_reply[kSocks5ServerUdpHeaderMaxLen + 1] = {0};
        memoryCopy(expected_reply + 3, targets[i], lengths[i]);
        reply_bytes  = expected_reply;
        reply_length = 3 + lengths[i];
        tunnelPrevDownstreamPayload(next, remotes[i], bufferqueuePopFront(&delayed));
        expected_reply[reply_length++] = 'A';
        tunnelPrevDownstreamPayload(next, remotes[i], bufferqueuePopFront(&delayed));
        twfRequire(replies == 2 * (i + 1) && lineGetDestinationAddressContext(remotes[i])->port == 444,
                   "reply framing lost a datagram or changed the backend endpoint");
    }
    bufferqueueDestroy(&delayed);
    teardown();
}

static input_result_t fixedReply(tunnel_t *owner, line_t *l, input_t *input)
{
    sbuf_t *trigger = inputTake(input);
    lineReuseBuffer(l, trigger);
    discard owner;
    twfRequire(l == client, "wrong trigger for fixed reply");
    tunnelPrevDownstreamPayload(next, remotes[0], bufferpoolGetSmallBuffer(env.pool));
    twfRequire(replies == 0, "fixed reply interrupted the client line");
    return kInputReady;
}

static void fixedReplyIdentity(void)
{
    twfSetCase("two associations using the same fixed backend keep distinct destinations and clients");
    setup();
    rewrite_destination    = true;
    const uint8_t target[] = {1, 127, 0, 0, 1, 0, 80};
    const uint8_t other[]  = {1, 127, 0, 0, 2, 1, 187};
    sendDatagram(target, sizeof(target), NULL);
    sendDatagram(other, sizeof(other), NULL);
    line_t *first = client;
    client        = openClient("127.0.0.1", 1081);
    sendDatagram(target, sizeof(target), NULL);
    line_t *second = client;
    twfRequire(created == 3 && delivered == 3, "distinct clients or destinations shared a backend line");

    client                               = first;
    uint8_t response[3 + sizeof(target)] = {0};
    memoryCopy(response + 3, target, sizeof(target));
    reply_bytes      = response;
    reply_length     = sizeof(response);
    prev->fnPayloadU = fixedReply;
    tunnelUpstreamPayload(prev, client, bufferpoolGetSmallBuffer(env.pool));
    prev->fnPayloadU = retireOwner;

    client = second;
    tunnelPrevDownstreamPayload(next, remotes[2], bufferpoolGetSmallBuffer(env.pool));
    closeClient();
    twfReleaseObservedLine(second);
    closeControl(1081);

    client = first;
    memoryCopy(response + 3, other, sizeof(other));
    tunnelPrevDownstreamPayload(next, remotes[1], bufferpoolGetSmallBuffer(env.pool));
    twfRequire(replies == 3 && lineIsAlive(remotes[0]) && lineIsAlive(remotes[1]) && ! lineIsAlive(remotes[2]),
               "retiring a client lost a reply or affected an unrelated destination");
    teardown();
}

static const uint8_t retiringTarget[] = {1, 127, 0, 0, 1, 0, 80};

static input_result_t retireWithInput(tunnel_t *owner, line_t *remote, input_t *input)
{
    sbuf_t *trigger = inputTake(input);
    lineReuseBuffer(remote, trigger);
    next->fnPayloadU = payload;
    tunnelPrevDownstreamPayload(owner, remote, bufferpoolGetSmallBuffer(env.pool));
    for (unsigned i = 0; i < 130; ++i)
        tunnelPrevDownstreamEst(owner, remote);
    tunnelCloseFrom(owner, remote);
    sendDatagram(retiringTarget, sizeof(retiringTarget), NULL);
    return kInputReady;
}

static void replacementAfterYield(void)
{
    twfSetCase("a sealed destination never assigns stale datagrams to a replacement");
    setup();
    sendDatagram(retiringTarget, sizeof(retiringTarget), NULL);
    const uint8_t response[] = {0, 0, 0, 1, 127, 0, 0, 1, 0, 80};
    reply_bytes              = response;
    reply_length             = sizeof(response);
    next->fnPayloadU         = retireWithInput;
    tunnelHoldDownstreamInput(prev, client);
    tunnelUpstreamPayload(next, remotes[0], bufferpoolGetSmallBuffer(lineGetBufferPool(remotes[0])));
    twfRequire(lineRunnableEventCount(remotes[0]) && ! lineCanStartWork(remotes[0], next) &&
                   lineQueuedPayloadCount(client, false) == 1 && ! replies && created == 1 && delivered == 1,
               "old reply or old Finish crossed a sealed destination");
    for (unsigned turn = 0; turn < 5 && lineRunnableEventCount(remotes[0]); ++turn)
        discard wloopProcessEvents(env.loop, 0);
    twfRequire(! lineIsAlive(remotes[0]) && lineCanStartWork(client, server),
               "independent backend loss retained the old member or killed the provider");
    sendDatagram(retiringTarget, sizeof(retiringTarget), NULL);
    twfRequire(created == 2 && delivered == 2 && lineCanStartWork(remotes[1], server),
               "replacement missed fresh input or received stale work");
    tunnelReleaseDownstreamInput(prev, client);
    twfRequire(replies == 1 && lineCanStartWork(remotes[1], server) && ! lineQueuedCost(client, false).charge,
               "an old reply affected replacement ownership");
    teardown();
}

int main(void)
{
    invalidDomain();
    queuedReplyIdentity();
    fixedReplyIdentity();
    replacementAfterYield();
    sourceIdentity();
    spliceDatagrams();
    const uint8_t ipv4[]      = {1, 127, 0, 0, 1, 0, 80};
    const uint8_t ipv6[]      = {4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 80};
    const uint8_t domain_ip[] = {3, 9, '1', '2', '7', '.', '0', '.', '0', '.', '1', 0, 80};
    const uint8_t domain_a[] = {3, 1, 'a', 0, 80}, domain_A[] = {3, 1, 'A', 0, 80},
                  domain_ab[] = {3, 2, 'a', 'b', 0, 80};
    const uint8_t *vectors[]  = {ipv4, ipv6, domain_ip, domain_a, domain_A, domain_ab};
    const size_t   lengths[]  = {
        sizeof(ipv4), sizeof(ipv6), sizeof(domain_ip), sizeof(domain_a), sizeof(domain_A), sizeof(domain_ab)};
    twfSetCase("constant-hash actual map: full identity, rewriting, rehash and exact erase");
    setup();
    rewrite_destination = true;
    for (unsigned i = 0; i < 6; ++i)
        sendDatagram(vectors[i], lengths[i], NULL);
    twfRequire(created == 6 && delivered == 6, "distinct colliding identities reused a backend");
    for (unsigned i = 0; i < 6; ++i)
        sendDatagram(vectors[i], lengths[i], remotes[i]);
    twfRequire(created == 6, "rewritten destinations lost original lookup identity");
    for (unsigned i = 0; i < 40; ++i)
    {
        uint8_t wire[7] = {1, 127, 0, 0, 1, 1, (uint8_t) i};
        sendDatagram(wire, sizeof(wire), NULL);
    }
    twfRequire(created == 46, "map growth or port identity failed");
    socks5serverCloseUdpRemoteLine(server, remotes[0]);
    socks5server_lstate_t *parent = lineGetState(client, server);
    twfRequire(socks5server_remote_map_t_size(&parent->udp_remote_lines) == 45,
               "exact erase removed sibling collision");
    for (unsigned i = 1; i < 6; ++i)
        sendDatagram(vectors[i], lengths[i], remotes[i]);
    sendDatagram(ipv4, sizeof(ipv4), NULL);
    twfRequire(created == 47, "closed identity did not recreate");
    uint8_t long_domain[259] = {3, 255};
    memset(long_domain + 2, 'd', 255);
    long_domain[257] = 0;
    long_domain[258] = 80;
    sendDatagram(long_domain, sizeof(long_domain), NULL);
    line_t *long_remote = remotes[created - 1];
    sendDatagram(long_domain, sizeof(long_domain), long_remote);
    uint8_t expected_reply[kSocks5ServerUdpHeaderMaxLen] = {0};
    memoryCopy(expected_reply + 3, long_domain, sizeof(long_domain));
    reply_bytes  = expected_reply;
    reply_length = sizeof(expected_reply);
    tunnelPrevDownstreamPayload(next, long_remote, twfTrackAcquired(sbufCreateWithPadding(1, 0)));
    twfRequire(replies == 1, "maximum domain response lost an empty body or failed to repair headroom");
    long_domain[256] = 'e';
    sendDatagram(long_domain, sizeof(long_domain), NULL);
    twfRequire(created == 49, "maximum domain identity was truncated");
    teardown();
    twfSetCase("constant-hash synchronous Init failure detaches only its full key");
    setup();
    sendDatagram(domain_a, sizeof(domain_a), NULL);
    fail_init = true;
    sendDatagram(domain_A, sizeof(domain_A), NULL);
    fail_init = false;
    twfRequire(created == 2 && ! lineIsAlive(remotes[1]) && delivered == 1,
               "Init failure retained remote or delivered body");
    sendDatagram(domain_a, sizeof(domain_a), remotes[0]);
    teardown();
    twfSetCase("constant-hash endpoint close during Init");
    setup();
    sendDatagram(ipv4, sizeof(ipv4), NULL);
    close_client_in_init = true;
    sendDatagram(domain_a, sizeof(domain_a), NULL);
    twfRequire(! lineIsAlive(client) && delivered == 2, "Init endpoint close lost the earlier accepted datagram");
    teardown();
    twfSetCase("constant-hash endpoint close reenters owner drain");
    setup();
    sendDatagram(ipv4, sizeof(ipv4), NULL);
    sendDatagram(domain_a, sizeof(domain_a), NULL);
    close_client_in_finish = true;
    socks5serverRejectUdpClientLine(server, client);
    twfRequire(! lineIsAlive(client) && finished == 2, "nested provider close duplicated or lost remote cleanup");
    teardown();
    puts("SOCKS5 UDP identity collision tests passed");
    return 0;
}
