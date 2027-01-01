/* Real binding helper and UserController with a fixture normal-line creator.
 * PTC metadata is initialized explicitly; the scoped PTC engine suite covers
 * protocol/flow retirement. CTest: waterwall.wireguard_user_binding_unit */
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"
#include "fixtures/user_runtime.h"
#define kTunnelStateSize kAuthStateSize
#define kLineStateSize   kAuthLineSize
#include "AuthenticationClient/structure.h"
#undef kTunnelStateSize
#undef kLineStateSize
#include "PacketsToConnection/structure.h"
#include "WireGuardServer/interface.h"
#include "WireGuardServer/structure.h"
#include "loggers/network_logger.h"

/* Only the absent control transport is stubbed: correlated response parsing,
 * sticky rejection and Session recovery remain the production transitions. */
bool authenticationclientHandleResponseFrame(tunnel_t *, line_t *, uint8_t, uint32_t, const uint8_t *, uint32_t,
                                             uint64_t, uint64_t, uint64_t);
bool authenticationclientPendingAppend(authenticationclient_tstate_t *, uint32_t, uint8_t, uint64_t);
void __wrap_authenticationclientCloseControlLine(tunnel_t *, line_t *);
void __wrap_authenticationclientResumeSync(tunnel_t *);
void __wrap_authenticationclientCloseControlLine(tunnel_t *t, line_t *line)
{
    discard t;
    twfRequire(line == NULL, "fixture unexpectedly owns a control line");
}
void __wrap_authenticationclientResumeSync(tunnel_t *t)
{
    discard t;
}

static unsigned int proof_millis = 10000;
unsigned int        __wrap_getTickMS(void);
unsigned int        __wrap_getTickMS(void)
{
    return proof_millis;
}

typedef struct proof_s
{
    wireguard_device_t client;
    sbuf_t            *requests[16], *responses[16];
    unsigned           requests_count, responses_count;
    ingress_t         *ingress;
    server_t          *state;
} proof_t;
static proof_t *proving;
static bool     proofOutput(void *context, sbuf_t *packet, wireguard_peer_t *peer, const ip_addr_t *ip, uint16_t port)
{
    discard  peer;
    discard  ip;
    discard  port;
    proof_t *proof = proving;
    twfRequire(proof != NULL, "proof output without exchange");
    if (context == &proof->client)
    {
        twfRequire(proof->requests_count < 16, "proof request overflow");
        proof->requests[proof->requests_count++] = packet;
    }
    else
    {
        twfRequire(proof->responses_count < 16, "proof response overflow");
        proof->responses[proof->responses_count++] = packet;
    }
    return true;
}
static void exchangeProof(proof_t *proof)
{
    proving = proof;
    proof_millis += 1000;
    twfRequire(wireguardifStartHandshake(&proof->client, proof->client.first_peer, true) == ERR_OK,
               "client initiation failed");
    for (unsigned round = 0; round < 16 && (proof->requests_count || proof->responses_count); ++round)
    {
        while (proof->requests_count)
        {
            sbuf_t *packet                     = proof->requests[--proof->requests_count];
            proof->state->receiving            = proof->ingress;
            proof->state->receiving_generation = authenticationclientUsersGeneration(proof->state->auth);
            wireguardCommonReceive(&proof->state->engine, packet, &proof->ingress->ip, proof->ingress->port);
            proof->state->receiving = NULL;
        }
        while (proof->responses_count)
            wireguardCommonReceive(
                &proof->client, proof->responses[--proof->responses_count], &proof->ingress->ip, 51820);
    }
    proving = NULL;
}
static void setupProof(proof_t *proof, server_t *state, tunnel_t *adapter, const char *password)
{
    *proof = (proof_t) {.state = state};
    sha256_hash_t digest;
    twfRequire(wCryptoSHA256(&digest, (const uint8_t *) password, strlen(password)) == kWCryptoOk,
               "private key failed");
    char encoded[45] = {0};
    wwBase64Encode(digest.bytes, sizeof(digest.bytes), encoded);
    twfRequire(
        wireguardCommonInit(&proof->client, encoded, &proof->client, (wireguard_callbacks_t) {.output = proofOutput}),
        "proof client initialization failed");
    cJSON *peer =
        cJSON_Parse("{\"publickey\":\"GnRcOavdc180YrXak138cZxWlMoEUZL0Mg/ZyWhLBgo=\",\"allowedips\":\"0.0.0.0/0\"}");
    size_t index;
    twfRequire(wireguardCommonAddConfiguredPeer(&proof->client, peer, &index), "proof client peer failed");
    cJSON_Delete(peer);
    proof->ingress = memoryAllocateZero(sizeof(ingress_t));
    mutexInit(&proof->ingress->lock);
    atomic_init(&proof->ingress->references, 1);
    twfRequire(ipaddr_aton("192.0.2.1", &proof->ingress->ip), "proof endpoint invalid");
    proof->ingress->port = 40000;
    proof->ingress->line = twfObservedLine(adapter);
}
static void controlResponse(tunnel_t *auth, bool reject)
{
    authenticationclient_tstate_t *as = tunnelGetState(auth);
    as->max_pending_requests          = 8;
    twfRequire(authenticationclientPendingAppend(as, 99, kAuthenticationClientRequestTypeAuthenticate, 0),
               "control correlation setup failed");
    const char *body = reject ? "authentication-failed"
                              : "1111111111111111111111111111111111111111111111111111111111111111"
                                "2222222222222222222222222222222222222222222222222222222222222222";
    const bool  keep_reading = authenticationclientHandleResponseFrame(auth,
                                                                      NULL,
                                                                      reject ? kAuthenticationClientResponseTypeError
                                                                              : kAuthenticationClientResponseTypeSession,
                                                                      99,
                                                                      (const uint8_t *) body,
                                                                      (uint32_t) strlen(body),
                                                                      0,
                                                                      0,
                                                                      0);
    twfRequire(keep_reading == ! reject, "control parser returned the wrong session disposition");
    twfRequire(as->auth_rejected == reject, "correlated control transition failed");
}
static node_t   authentication_node;
static unsigned opened_count, payload_count;
static input_result_t fixturePayload(tunnel_t *sink, line_t *line, input_t *input)
{
    sbuf_t *packet = inputTake(input);
    discard sink;
    twfRequire(lineGetCurrentUser(line)->user_id == 42, "existing payload lost its identity");
    ++payload_count;
    lineReuseBuffer(line, packet);
    return kInputReady;
}
static void existingTraffic(server_t *state, line_t *line)
{
    sbuf_t *packet = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
    sbufSetLength(packet, 19);
    sbufWriteZeros(packet, 19);
    tunnelNextUpstreamPayload(state->ptc_node.instance, line, packet);
}
node_t *__wrap_nodemanagerGetConfigNodeByName(node_manager_config_t *config, const char *name);
node_t *__wrap_nodemanagerGetConfigNodeByName(node_manager_config_t *config, const char *name)
{
    discard config;
    discard name;
    return &authentication_node;
}
static void fixtureOwnedCleanup(tunnel_t *owner, line_t *line, line_cleanup_reason_t reason)
{
    discard reason;
    lineZeroState(lineGetState(line, owner), sizeof(ptc_lstate_t));
}
static void fixtureOpened(tunnel_t *sink, line_t *line)
{
    discard sink;
    twfRequire(lineGetCurrentUser(line) != NULL &&
                   (lineHasAuthenticatedUsername(line, "account-a") || lineHasAuthenticatedUsername(line, "account-b")),
               "anonymous flow escaped the binding helper");
    ++opened_count;
}
static void fixtureFinished(tunnel_t *sink, line_t *line)
{
    discard sink;
    discard line;
}
static void closeFixtureLine(tunnel_t *owner, line_t *line)
{
    tunnelCloseFrom(owner, line);
    twfReleaseObservedLine(line);
}
static line_t *prepareFixtureLine(server_t *state, const binding_t *binding, const char *source, bool datagram)
{
    line_t *line = twfObservedLine(state->ptc_node.instance);
    addresscontextSetIpAddressPortProtocol(lineGetSourceAddressContext(line), source, 40000, datagram ? 17 : 6);
    addresscontextSetIpAddressPortProtocol(
        lineGetDestinationAddressContext(line), "203.0.113.1", 443, datagram ? 17 : 6);
    ptc_lstate_t *metadata = lineGetState(line, state->ptc_node.instance);
    metadata->kind         = datagram ? kPtcLineKindUdp : kPtcLineKindTcp;
    metadata->source_epoch = binding->epoch;
    return line;
}
static line_t *openFixtureLine(server_t *state, const binding_t *binding, const char *source, bool datagram)
{
    line_t *line = prepareFixtureLine(state, binding, source, datagram);
    tunnelNextUpstreamInit(state->ptc_node.instance, line);
    return line;
}
static void addAccount(users_t *users, uint64_t id, const char *password, const char *range, uint8_t key[32])
{
    user_t user;
    twfRequire(userCreate(&user, password), "account creation failed");
    userSetId(&user, id);
    twfRequire(userSetWireGuardAllowedIps(&user, range), "account range invalid");
    user.limit.ips      = 1;
    user.limit.cons_out = 3;
    memoryCopy(key, user.wireguard_publickey, 32);
    twfRequire(usersAddUser(users, &user), "account insert failed");
    twfRequire(usersSetUserName(users,
                                usersLookupByIdentifier(users, id),
                                id == 42   ? "account-a"
                                : id == 43 ? "account-b"
                                           : "account-c"),
               "account name failed");
    user_t *stored                             = usersLookupByIdentifier(users, id);
    stored->runtime.identity_generation_floor  = 3;
    stored->runtime.wireguard_generation_floor = 3;
    userDestroy(&user);
}
int main(void)
{
    testCaseSet("wireguard_user_binding_test");
    twfRequire(userTestRuntimeInitialize(), "crypto setup failed");
    twfRequire(createNetworkLogger(NULL, false) != NULL, "logger setup failed");
    twf_worker_env_t environment;
    twfWorkerEnvSetup(&environment, 8192, 32);
    users_t users;
    twfRequire(usersCreate(&users), "users setup failed");
    uint8_t keys[3][32];
    addAccount(&users, 42, "first-account", "10.50.0.4/30", keys[0]);
    addAccount(&users, 43, "second-account", "10.60.0.2/32", keys[1]);
    addAccount(&users, 44, "third-account", "10.70.0.2/32", keys[2]);
    tunnel_t                      *auth = tunnelCreate(NULL, sizeof(authenticationclient_tstate_t), 0);
    authenticationclient_tstate_t *as   = tunnelGetState(auth);
    mutexInit(&as->control_mutex);
    rwlockinit(&as->users_lock);
    as->traffic_multiplier = kUserTrafficMultiplierScale;
    as->users              = &users;
    as->started = as->users_loaded = as->clock_loaded = true;
    atomic_init(&as->users_generation, 7);
    authentication_node          = nodeAuthenticationClientGet();
    authentication_node.instance = auth;
    node_t    owner_node         = nodeWireGuardServerGet();
    tunnel_t *server             = tunnelCreate(&owner_node, sizeof(server_t), 0);
    server_t *state              = tunnelGetState(server);
    mutexInit(&state->bindings_lock);
    wireguardDispatchInit(&state->dispatch);
    twfRequire(wireguardserverReadLimits(state, NULL), "server default limits failed");
    state->tunnel               = server;
    state->auth                 = auth;
    state->connection           = true;
    state->receiving_generation = 7;
    twfRequire(wireguardCommonInit(&state->engine,
                                   "EBJOHctLU2w8uteyTE+WU0hruB09Ub0vwVS+Gt9wAls=",
                                   state,
                                   (wireguard_callbacks_t) {.candidate     = wireguardserverCandidate,
                                                            .authenticated = wireguardserverAuthenticated,
                                                            .output        = proofOutput}),
               "engine setup failed");
    state->ptc_node.type     = stringDuplicate("FixturePtc");
    state->ptc_node.instance = tunnelCreate(&state->ptc_node, 0, sizeof(ptc_lstate_t));
    twfRequire(state->ptc_node.instance != NULL, "fixture line owner setup failed");
    state->ptc_node.instance->onLineCleanup = fixtureOwnedCleanup;
    state->binding_node.type                = stringDuplicate("WireGuardUserBinding");
    state->binding_node.instance            = tunnelCreate(&state->binding_node, sizeof(server_t *), 0);
    twfRequire(state->binding_node.instance != NULL, "binding helper setup failed");
    *(server_t **) tunnelGetState(state->binding_node.instance) = state;
    state->binding_node.instance->fnInitU                       = wireguardserverBindingInit;

    cJSON *settings = cJSON_Parse("{\"auth-client-node-name\":\"accounts\"}");
    nodeConfigureChild(&state->controller_node, nodeUserControllerGet(), &owner_node, ".users", settings);
    twfRequire(nodemanagerCreateTunnelInstance(&state->controller_node), "controller setup failed");
    usercontrollerSetPayloadModeResolver(state->controller_node.instance, server, wireguardserverPayloadMode);
    state->controller_node.instance->onPrepare(state->controller_node.instance);
    tunnel_t *sink   = tunnelCreate(NULL, 0, 0);
    sink->fnInitU    = fixtureOpened;
    sink->fnFinishU  = fixtureFinished;
    sink->fnPayloadU = fixturePayload;
    tunnelBind(state->ptc_node.instance, state->binding_node.instance);
    tunnelBind(state->binding_node.instance, state->controller_node.instance);
    tunnelBind(state->controller_node.instance, sink);
    tunnel_t *adapter = tunnelCreate(NULL, 0, 0);
    tunnelBind(adapter, server);
    tunnel_t *path[] = {
        adapter, server, state->ptc_node.instance, state->binding_node.instance, state->controller_node.instance, sink};
    tunnel_chain_t *chain       = twfChainCreate(path, ARRAY_SIZE(path), true);
    state->receiving_generation = 2;
    twfRequire(wireguardserverCandidate(state, keys[0]) == NULL && peerLookupByPubkey(&state->engine, keys[0]) == NULL,
               "queued handshake predating credential ownership published a binding");
    state->receiving_generation = 7;
    proof_t proofs[2];
    setupProof(&proofs[0], state, adapter, "first-account");
    setupProof(&proofs[1], state, adapter, "second-account");
    for (unsigned i = 0; i < 2; ++i)
    {
        exchangeProof(&proofs[i]);
        wireguard_peer_t *peer = peerLookupByPubkey(&state->engine, keys[i]);
        twfRequire(peer != NULL && wireguardserverBindingCurrent(peer->context) && peer->curr_keypair.valid,
                   "real protocol proof did not publish binding");
    }
    wireguard_peer_t *first_peer     = peerLookupByPubkey(&state->engine, keys[0]);
    binding_t        *first_binding  = first_peer->context;
    binding_t        *second_binding = peerLookupByPubkey(&state->engine, keys[1])->context;
    line_t           *a              = openFixtureLine(state, first_binding, "10.50.0.5", false);
    line_t           *b              = openFixtureLine(state, first_binding, "10.50.0.5", true);
    line_t           *other          = openFixtureLine(state, second_binding, "10.60.0.2", true);
    twfRequire(opened_count == 3 && lineGetCurrentUser(a)->user_id == 42 && lineGetCurrentUser(other)->user_id == 43,
               "two accounts lost their independent inner-flow identities");
    atomicIncU64(&as->users_generation);
    twfRequire(wireguardserverCandidate(state, keys[0]) == first_peer,
               "queued handshake lost continuous authorization across a full refresh");
    ip_addr_t continuous_source;
    twfRequire(ipaddr_aton("10.50.0.5", &continuous_source) &&
                   wireguardserverSourceEpoch(state, &continuous_source) == first_binding->epoch,
               "unchanged full refresh revoked the source epoch of an active account");
    user_t *account = usersLookupByIdentifier(&users, 42);
    twfRequire(account->runtime.active_cons_out == 2 && account->runtime.ip_usage_count == 1,
               "same inner IP did not share its account IP slot");
    const uint64_t saved_epoch = first_binding->epoch;
    line_t        *delayed_tcp = prepareFixtureLine(state, first_binding, "10.50.0.5", false);
    line_t        *delayed_udp = prepareFixtureLine(state, first_binding, "10.50.0.5", true);
    controlResponse(auth, true);
    twfRequire(! authenticationclientCanAuthenticate(auth) &&
                   wireguardserverSourceEpoch(state, &continuous_source) == saved_epoch &&
                   ! authenticationclientUserShouldClose(auth, lineGetCurrentUser(a), 0),
               "control rejection revoked an eligible established binding");
    line_t *blocked = delayed_tcp;
    tunnelNextUpstreamInit(state->ptc_node.instance, blocked);
    twfRequire(! lineIsAlive(blocked) && opened_count == 3 && account->runtime.active_cons_out == 2,
               "delayed TCP Init bypassed rejection or disturbed old reservations");
    twfReleaseObservedLine(blocked);
    blocked = delayed_udp;
    tunnelNextUpstreamInit(state->ptc_node.instance, blocked);
    twfRequire(! lineIsAlive(blocked) && opened_count == 3 && account->runtime.active_cons_out == 2,
               "UDP Init bypassed rejection or disturbed old reservations");
    twfReleaseObservedLine(blocked);
    const uint64_t before_traffic = account->stats.traffic.u;
    existingTraffic(state, a);
    existingTraffic(state, b);
    twfRequire(payload_count == 2 && account->stats.traffic.u == before_traffic + 38 && lineIsAlive(a) &&
                   lineIsAlive(b),
               "control rejection interrupted existing TCP/UDP accounting or delivery");
    twfRequire(wireguardserverCandidate(state, keys[2]) == NULL, "new eligible peer bypassed control rejection");
    /* Crypto expiry does not erase the logical binding or prevent rekey. */
    keypairDestroy(&first_peer->curr_keypair);
    keypairDestroy(&first_peer->next_keypair);
    keypairDestroy(&first_peer->prev_keypair);
    exchangeProof(&proofs[0]);
    twfRequire(first_binding->usable && first_binding->epoch == saved_epoch && first_peer->curr_keypair.valid,
               "cached live binding could not rekey during control rejection");
    atomicIncU64(&as->users_generation);
    wireguardserverReconcile(state, true);
    twfRequire(first_binding->usable && wireguardserverSourceEpoch(state, &continuous_source) == saved_epoch,
               "unchanged refresh during rejection retired existing flows");
    controlResponse(auth, false);
    twfRequire(authenticationclientCanAuthenticate(auth) && first_binding->epoch == saved_epoch,
               "admission recovery changed a continuous epoch");
    line_t *denied = openFixtureLine(state, first_binding, "10.50.0.6", false);
    twfRequire(! lineIsAlive(denied) && opened_count == 3, "second inner IP bypassed its limit");
    twfReleaseObservedLine(denied);
    line_t *spoof = openFixtureLine(state, second_binding, "10.50.0.5", true);
    twfRequire(! lineIsAlive(spoof) && opened_count == 3, "peer acquired another account through source spoofing");
    twfReleaseObservedLine(spoof);
    closeFixtureLine(state->ptc_node.instance, a);
    twfRequire(account->runtime.ip_usage_count == 1, "closing one flow released the shared IP slot");
    closeFixtureLine(state->ptc_node.instance, b);
    twfRequire(account->runtime.ip_usage_count == 0 && account->runtime.active_cons_out == 0,
               "last flow leaked reservations");
    line_t *replacement = openFixtureLine(state, first_binding, "10.50.0.6", false);
    twfRequire(lineIsAlive(replacement) && opened_count == 4, "released IP slot was not reusable");
    closeFixtureLine(state->ptc_node.instance, replacement);
    closeFixtureLine(state->ptc_node.instance, other);
    twfRequire(usersSetUserEnabled(&users, account, false), "disable failed");
    denied = openFixtureLine(state, first_binding, "10.50.0.5", true);
    twfRequire(! lineIsAlive(denied) && opened_count == 4 && account->runtime.active_cons_out == 0,
               "disabled account admitted a flow or leaked a reservation");
    twfReleaseObservedLine(denied);
    twfRequire(usersSetUserEnabled(&users, account, true), "enable before retirement failed");
    for (unsigned i = 0; i < 2; ++i)
    {
        line_t *outer           = proofs[i].ingress->line;
        proofs[i].ingress->line = NULL;
        tunnelCloseFrom(adapter, outer);
        twfReleaseObservedLine(outer);
    }
    wireguardserverClearBinding(state, first_binding);
    controlResponse(auth, true);
    twfRequire(wireguardserverCandidate(state, keys[0]) == NULL && peerLookupByPubkey(&state->engine, keys[0]) == NULL,
               "retired binding resurrected during rejection");
    twfChainDestroy(chain);
    tunnelDestroy(adapter);
    nodeDestroyChild(&state->ptc_node);
    nodeDestroyChild(&state->binding_node);
    nodeDestroyChildWithOwnedSettings(&state->controller_node);
    tunnelDestroy(sink);
    while (state->binding_head != NULL)
        wireguardserverClearBinding(state, state->binding_head);
    binding_map_t_drop(&state->epochs);
    wireguardPrefixDestroy(&state->ranges);
    for (unsigned i = 0; i < 2; ++i)
    {
        wireguardDeviceDestroy(&proofs[i].client);
        wireguardserverIngressRelease(proofs[i].ingress);
    }
    wireguardDeviceDestroy(&state->engine);
    mutexDestroy(&state->bindings_lock);
    tunnelDestroy(server);
    memoryFree(as->pending_requests);
    usersDestroy(&users);
    mutexDestroy(&as->control_mutex);
    rwlockDestroy(&as->users_lock);
    tunnelDestroy(auth);
    memoryFree(authentication_node.type);
    memoryFree(owner_node.type);
    twfWorkerEnvTeardown(&environment);
    networkloggerDestroy();
    userTestRuntimeCleanup();
    return 0;
}
