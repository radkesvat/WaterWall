/* Included by authentication_sync_controller.c. A real chunked writer follows
 * the borrowed controller. Only the source and output transport are fixtures. */
#include "HttpProxyClient/internal.h"
#include "SpeedLimit/interface.h"
#include "fixtures/protocols/adapter_feedback.h"
#include "tunnel_progress.h"

#define kLineStateSize   kLimiterLineSize
#define kTunnelStateSize kLimiterTunnelSize
#include "SpeedLimit/structure.h"
#undef kTunnelStateSize
#undef kLineStateSize

typedef struct
{
    node_t            proxy_node, limiter_node;
    tunnel_t         *auth, *source, *limiter, *controller, *proxy, *transport;
    line_t           *line, *sibling;
    unsigned          grants, finish, cleanup, aborts, terminal_cleanups, terminal_aborts;
    unsigned          source_cleanups, proxy_cleanups, limiter_cleanups;
    bool              header, second_input, reblock;
    size_t            charged, length;
    traffic_shaper_t *private_suffix;
    twf_payload_gate_t gate;
    char              body[kUserBandwidthStreamQuantum + 128];
} upload_fixture_t;

static upload_fixture_t upload;

void __real_httpproxyclientTunnelUpstreamPayload(tunnel_t *, line_t *, sbuf_t *);
void __wrap_httpproxyclientTunnelUpstreamPayload(tunnel_t *, line_t *, sbuf_t *);

void __wrap_httpproxyclientTunnelUpstreamPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    require(t == upload.proxy && line == upload.line && sbufGetHeadroom(buf) >= upload.proxy_node.required_padding_left,
            "wrong proxy handoff or missing prefix reservation");
    ++upload.grants;
    upload.charged += sbufGetLength(buf);
    require(controllerStats(upload.auth).traffic.u == upload.charged, "grant was not charged at proxy entry");
    if (upload.private_suffix)
        require(upload.private_suffix->retained_cost.bytes == 3, "missing private suffix at quota crossing");
    if (upload.reblock)
    {
        upload.reblock = false;
        twfParkPayload(&upload.gate, t, line, true);
    }
    __real_httpproxyclientTunnelUpstreamPayload(t, line, buf);
}

static void uploadOutput(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    discard                t;
    const sbuf_read_view_t view = sbufGetResidentView(buf);
    require(view.length == sbufGetLength(buf), "unexpected nonresident wire data");
    if (! upload.header || line == upload.sibling)
    {
        require(view.length < 512, "unexpected opening header");
        char header[512] = {0};
        memoryCopy(header, view.data, view.length);
        require(strstr(header, "Transfer-Encoding: chunked\r\n") != NULL &&
                    strstr(header, "\r\n\r\n") == header + view.length - 4,
                "fixture did not send one complete chunked request header");
        upload.header = true;
    }
    else
    {
        require(view.length <= sizeof(upload.body) - upload.length, "wire capture overflow");
        memoryCopy(upload.body + upload.length, view.data, view.length);
        upload.length += view.length;
    }
    lineReuseBuffer(line, buf);
}

static void uploadCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    if (t == upload.source)
        ++upload.source_cleanups;
    else if (t == upload.limiter)
    {
        ++upload.limiter_cleanups;
        speedlimitLinestateDestroy(t, line, reason);
    }
    else if (t == upload.proxy)
    {
        ++upload.proxy_cleanups;
        hpcDestroyState(t, line, reason);
    }
    else
    {
        require(t == upload.controller, "unexpected upload cleanup");
        ++upload.cleanup;
        upload.aborts += reason == kLineCleanupAbort;
        usercontrollerLinestateDestroy(t, line, reason);
    }
}

static void transportCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    discard t;
    discard line;
    ++upload.terminal_cleanups;
    upload.terminal_aborts += reason == kLineCleanupAbort;
}

static void uploadFinish(tunnel_t *t, line_t *line)
{
    discard t;
    discard line;
    ++upload.finish;
}

static void startUploadLine(line_t *line)
{
    addresscontextSetIpAddressPortProtocol(lineGetSourceAddressContext(line), "127.0.0.1", 5001, IP_PROTO_TCP);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(line), kAddressContextTransportTcp);
    user_handle_t user = {.generation = authenticationclientUsersGeneration(upload.auth), .user_id = 42};
    lineAddUser(line, &user, NULL, NULL);
    tunnelNextUpstreamInit(upload.source, line);
}

static void openUpload(tunnel_t *auth, bool limit)
{
    upload                      = (upload_fixture_t) {.auth = auth, .proxy_node = nodeHttpProxyClientGet()};
    upload.proxy_node.next      = (char *) "transport";
    upload.proxy_node.hash_next = 1;
    upload.proxy_node.node_settings_json =
        cJSON_Parse("{\"mode\":\"http\",\"target-address\":\"upload.test\",\"port\":80,\"body-mode\":\"chunked\"}");
    upload.proxy      = httpproxyclientTunnelCreate(&upload.proxy_node);
    upload.source     = tunnelCreate(NULL, 0, 0);
    upload.controller = controllerNode(auth);
    upload.transport  = tunnelCreate(NULL, 0, 0);
    require(upload.proxy != NULL && upload.source != NULL && upload.transport != NULL, "upload setup");
    upload.source->onLineCleanup = upload.controller->onLineCleanup = upload.proxy->onLineCleanup = uploadCleanup;
    upload.source->fnEstD                                                                         = initialized;
    upload.transport->fnInitU                                                                     = initialized;
    upload.transport->fnPayloadU                                                         = uploadOutput;
    upload.transport->fnFinishU                                                          = uploadFinish;
    upload.transport->onLineCleanup                                                      = transportCleanup;
    if (limit)
    {
        upload.limiter_node = nodeSpeedLimitGet();
        upload.limiter_node.node_settings_json =
            cJSON_Parse("{\"limit-mode\":\"per-line\",\"work-mode\":\"pause\",\"bytes-per-sec\":3}");
        upload.limiter = speedlimitTunnelCreate(&upload.limiter_node);
        require(upload.limiter != NULL, "construct earlier limiter");
        upload.limiter->onLineCleanup = uploadCleanup;
    }
    tunnel_t *path[] = {upload.source, upload.limiter, upload.controller, upload.proxy, upload.transport};
    if (! limit)
        path[1] = upload.source;
    const unsigned start = ! limit;
    for (unsigned i = start; i + 1 < ARRAY_SIZE(path); ++i)
        tunnelBind(path[i], path[i + 1]);
    twfChainCreate(path + start, ARRAY_SIZE(path) - start, false);
    upload.line = twfObservedLine(upload.source);
    startUploadLine(upload.line);
    require(upload.header && ! upload.length && lineCanStartWork(upload.line, upload.controller), "upload startup");
}

static void submitUpload(const char *data, size_t length)
{
    sbuf_t *buf = bufferpoolGetBestFit(lineGetBufferPool(upload.line), length, upload.proxy_node.required_padding_left);
    sbufAppendBytesInPlace(buf, data, length);
    tunnelNextUpstreamPayload(upload.source, upload.line, buf);
}

static void closeUpload(bool aborted, size_t charged, unsigned grants, const char *body)
{
    require(! lineIsAlive(upload.line) && upload.line->aborting == aborted, "wrong final upload disposition");
    unsigned lines = upload.sibling ? 2 : 1;
    require(upload.cleanup == lines && upload.source_cleanups == lines && upload.proxy_cleanups == lines &&
                upload.limiter_cleanups == (upload.limiter ? lines : 0) &&
                upload.aborts <= lines * (unsigned) aborted && upload.finish == ! aborted &&
                upload.terminal_cleanups == lines && upload.terminal_aborts == lines * (unsigned) aborted,
            "repeated cleanup or incorrect onward Finish");
    require(upload.grants == grants && upload.charged == charged, "wrong number or size of committed grants");
    if (charged == kUserBandwidthStreamQuantum)
    {
        require(upload.length == charged + 8 && ! memoryCompare(upload.body, "4000\r\n", 6) &&
                    ! memoryCompare(upload.body + charged + 6, "\r\n", 2),
                "split terminal chunk had a suffix or a false end marker");
        for (size_t i = 0; i < charged; ++i)
            require(upload.body[6 + i] == 'a', "terminal slice changed order");
    }
    else
        require(upload.length == stringLength(body) && ! memoryCompare(upload.body, body, upload.length),
                "truncated, duplicated or prematurely terminated chunked upload");
    usercontroller_tstate_t *settings = tunnelGetState(upload.controller);
    require(settings->worker_states[0].line_count == 0, "controller registry leaked an upload");
    authTestControllerCheckReleased(upload.auth);
    if (settings->policy_listener.owner)
    {
        usercontrollerTunnelOnQuiesceRequest(upload.controller, wwLifecycleProcessShutdown());
        usercontrollerTunnelOnWorkerQuiesce(upload.controller, 0, wwLifecycleProcessShutdown());
        for (wid_t wid = 0; wid < settings->worker_count; ++wid)
            require(! atomicLoadU64(&settings->worker_states[wid].recheck_id), "upload retained policy work");
    }
    twfReleaseObservedLine(upload.line);
    if (upload.sibling)
        twfReleaseObservedLine(upload.sibling);
    twfChainDestroy(upload.source->chain);
    tunnelDestroy(upload.source);
    if (upload.limiter)
    {
        tunnelDestroy(upload.limiter);
        cJSON_Delete(upload.limiter_node.node_settings_json);
        memoryFree(upload.limiter_node.type);
    }
    usercontrollerTunnelDestroy(upload.controller, wwLifecycleProcessShutdown());
    httpproxyclientTunnelDestroy(upload.proxy, wwLifecycleProcessShutdown());
    tunnelDestroy(upload.transport);
    cJSON_Delete(upload.proxy_node.node_settings_json);
    memoryFree(upload.proxy_node.type);
}

static void queueUploadOnEst(tunnel_t *source, line_t *line)
{
    submitUpload("abc", 3);
    if (upload.second_input)
        submitUpload("def", 3);
    require(! upload.grants && tunnelReceiverPayloadPending(upload.controller, line, true),
            "reversal bypassed the controller queue");
    tunnelCloseFrom(source, line);
}

static void holdAtLimiter(void)
{
    speedlimit_lstate_t *ls = lineGetState(upload.line, upload.limiter);
    ls->line_bucket =
        (speedlimit_bucket_t) {.has_clock = true, .last_refill_ms = wloopNowMonotonicMS(getWorkerLoop(0))};
    upload.private_suffix = &ls->up;
    submitUpload("abcdef", 6);
    require(ls->up.timer != NULL && ls->up.retained_cost.bytes == 6 && ! upload.grants, "unpaced upload");
}

void authTestControllerHoldUpload(tunnel_t *auth, bool watch_policy)
{
    openUpload(auth, true);
    if (watch_policy)
        authTestControllerWatchPolicy(upload.controller);
    holdAtLimiter();
    upload.sibling = twfObservedLine(upload.source);
    startUploadLine(upload.sibling);
    usercontroller_tstate_t *settings = tunnelGetState(upload.controller);
    require(settings->worker_states[0].line_count == 2, "missing second registry entry");
}

void authTestControllerCheckUploadCutoff(bool sweep)
{
    if (sweep)
    {
        require(lineIsAlive(upload.line) && upload.private_suffix->retained_cost.bytes == 6 && ! upload.grants,
                "sweep did not encounter the earlier shaper's unpaid suffix");
        authTestControllerSweep(upload.controller);
    }
    require(! lineIsAlive(upload.line) && ! lineIsAlive(upload.sibling) && upload.aborts == 2 && ! upload.finish &&
                ! upload.length && ! upload.grants,
            "account cutoff missed a registry entry or completed a partial body");
}

void authTestControllerEndUpload(void)
{
    closeUpload(true, 0, 0, "");
}

static void revokeUpload(tunnel_t *auth)
{
    user_update_t disabled = {.mask = kUserUpdateEnabled, .enabled = false};
    authTestControllerUpdateUser(auth, &disabled);
}

static void uploadBlockedGrants(tunnel_t *auth, void (*advance)(unsigned), bool suffix, bool at_quota, int revoke_after)
{
    controllerPolicy(auth, 0, 0, at_quota ? 3 : 32);
    openUpload(auth, false);
    twfParkPayload(&upload.gate, upload.proxy, upload.line, true);
    submitUpload("abc", 3);
    if (suffix)
        submitUpload("def", 3);
    tunnelCloseFrom(upload.source, upload.line);
    require(upload.cleanup == 1 && ! upload.aborts && ! upload.grants &&
                ! lineTunnelIsAttached(upload.line, upload.controller) &&
                lineQueuedPayloadCount(upload.line, true) == 1U + suffix && ! lineRunnableEventCount(upload.line),
            "controller must retire while its ordered grants wait for the proxy");
    if (revoke_after >= 0)
    {
        if (revoke_after)
        {
            upload.reblock = true;
            twfReleasePayload(&upload.gate);
            require(upload.grants == 1 && lineQueuedPayloadCount(upload.line, true) == 1, "failed to split grants");
        }
        twf_adapter_yield_t pending;
        twfAdapterYieldStart(&pending, 1);
        twfReleasePayload(&upload.gate);
        require(upload.grants == (unsigned) revoke_after && lineRunnableEventCount(upload.line),
                "a grant bypassed a pending worker yield");
        revokeUpload(auth);
        advance(0);
        twfAdapterYieldFinish(&pending);
        closeUpload(true, revoke_after ? 3 : 0, revoke_after, revoke_after ? "3\r\nabc\r\n" : "");
        return;
    }
    twfReleasePayload(&upload.gate);
    if (suffix && at_quota)
        closeUpload(true, 3, 1, "3\r\nabc\r\n");
    else if (suffix)
        closeUpload(false, 6, 2, "3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n");
    else
        closeUpload(false, 3, 1, "3\r\nabc\r\n0\r\n\r\n");
}

void authTestControllerUploadCases(tunnel_t *auth, void (*advance)(unsigned))
{
    /* An earlier shaper owns the suffix. UserController sees no queued
     * input, and only the permitted prefix enters the HTTP writer. */
    controllerPolicy(auth, 0, 0, 3);
    openUpload(auth, true);
    holdAtLimiter();
    speedlimit_lstate_t *limiter      = lineGetState(upload.line, upload.limiter);
    limiter->line_bucket.tokens_units = 3 * kSpeedLimitUnitsPerByte;
    wtimer_t *timer                   = limiter->up.timer;
    trafficshaperTimerCallback(timer);
    weventSetUserData(timer, NULL);
    wtimerDelete(timer);
    closeUpload(true, 3, 1, "3\r\nabc\r\n");

    controllerPolicy(auth, 0, 0, 3);
    openUpload(auth, false);
    submitUpload("abc", 3);
    closeUpload(true, 3, 1, "3\r\nabc\r\n");

    for (unsigned suffix = 0; suffix < 2; ++suffix)
    {
        controllerPolicy(auth, 0, 0, 3);
        openUpload(auth, false);
        upload.second_input   = suffix;
        upload.source->fnEstD = queueUploadOnEst;
        tunnelDownstreamEst(upload.source, upload.line);
        closeUpload(true, 3, 1, "3\r\nabc\r\n");
    }

    controllerPolicy(auth, 0, 0, 0);
    controllerPolicy(auth, 30, 0, 3);
    openUpload(auth, false);
    upload.private_suffix = &usercontrollerGetLineState(upload.controller, upload.line)->directions[0].shaper;
    submitUpload("abcdef", 6);
    advance(0);
    closeUpload(true, 3, 1, "3\r\nabc\r\n");

    uploadBlockedGrants(auth, advance, false, true, -1);
    uploadBlockedGrants(auth, advance, true, true, -1);
    uploadBlockedGrants(auth, advance, true, false, 0);
    uploadBlockedGrants(auth, advance, true, false, 1);
    uploadBlockedGrants(auth, advance, true, false, -1);

    /* A first grant created during Finish already knows which producer
     * ended, including when it outlives the controller. */
    for (unsigned delayed = 0; delayed < 2; ++delayed)
    {
        controllerPolicy(auth, 1, 0, 3);
        openUpload(auth, false);
        if (delayed)
            twfParkPayload(&upload.gate, upload.proxy, upload.line, true);
        submitUpload("abc", 3);
        require(! upload.grants, "upload escaped pacing before Finish");
        tunnelCloseFrom(upload.source, upload.line);
        if (delayed)
        {
            require(! upload.grants && upload.cleanup == 1, "grant was not retained across retirement");
            twfReleasePayload(&upload.gate);
        }
        closeUpload(false, 3, 1, "3\r\nabc\r\n0\r\n\r\n");
    }

    for (unsigned prepared = 0; prepared < 2; ++prepared)
    {
        controllerPolicy(auth, 1, 0, kUserBandwidthStreamQuantum);
        openUpload(auth, false);
        char bytes[kUserBandwidthStreamQuantum + 3];
        memset(bytes, 'a', kUserBandwidthStreamQuantum);
        memoryCopy(bytes + kUserBandwidthStreamQuantum, "def", 3);
        submitUpload(bytes, sizeof(bytes));
        traffic_shaper_t *shaper = &usercontrollerGetLineState(upload.controller, upload.line)->directions[0].shaper;
        if (prepared)
            shaper->candidate = bufferqueuePopFront(&shaper->queue);
        upload.private_suffix = shaper;
        tunnelCloseFrom(upload.source, upload.line);
        closeUpload(true, kUserBandwidthStreamQuantum, 1, "");
    }

    controllerPolicy(auth, 1, 0, 32);
    openUpload(auth, false);
    submitUpload("abc", 3);
    revokeUpload(auth);
    tunnelCloseFrom(upload.source, upload.line);
    closeUpload(true, 0, 0, "");
    /* Another line exhausts this account. No policy message is posted. */
    controllerPolicy(auth, 0, 0, 3);
    authTestControllerHoldUpload(auth, false);
    tunnel_t *other   = authTestControllerCreate(auth);
    line_t   *spender = authTestControllerOpen(other);
    controllerSend(other, spender, 3, 'q', true);
    require(! lineIsAlive(spender) && spender->aborting && controllerStats(auth).traffic.u == 3,
            "other line failed to exhaust quota");
    twfReleaseObservedLine(spender);
    authTestControllerDestroy(other);
    authTestControllerCheckUploadCutoff(true);
    authTestControllerEndUpload();
    controllerPolicy(auth, 0, 0, 0);
    advance(0);
}
