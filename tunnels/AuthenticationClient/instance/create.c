#include "../../Internals/AuthenticationCommon/codec.h"
#include "../../Internals/AuthenticationCommon/credentials.h"
#include "../common/internal.h"

#include "loggers/network_logger.h"

static void authenticationclientInitializeCallbacks(tunnel_t *t)
{
    t->required_input_downstream =
        kAuthenticationClientMaxResponsePayload + kAuthenticationClientResponseEnvelopeHeaderSize;
    t->fnInitU    = &authenticationclientTunnelUpstreamInit;
    t->fnFinishU  = &authenticationclientTunnelUpstreamFinish;
    t->fnPayloadU      = &authenticationclientTunnelUpstreamPayload;
    t->fnEstD     = &authenticationclientTunnelDownstreamEst;
    t->onLineCleanup = authenticationclientReleaseControlLine;
    t->onRetryUpstream = authenticationclientRetryControl;
    t->onProtocolProgress = authenticationclientControlReady;
    t->fnFinishD  = &authenticationclientTunnelDownstreamFinish;
    t->fnPayloadD      = &authenticationclientTunnelDownstreamPayload;

    t->onStart          = &authenticationclientTunnelOnStart;
    t->onQuiesceRequest = &authenticationclientTunnelOnQuiesceRequest;
    t->onWorkerQuiesce  = &authenticationclientTunnelOnWorkerQuiesce;
    t->onWorkerStop     = &authenticationclientTunnelOnWorkerStop;
    t->onDestroy        = &authenticationclientTunnelDestroy;
}

static bool authenticationclientReadInteger(const cJSON *settings, const char *name, uint32_t default_value,
                                            uint32_t minimum, uint32_t *out)
{
    int64_t value = default_value;
    if (UNLIKELY(jsonGetObjectIntegerInRange(settings, name, minimum, INT_MAX, &value) == kJsonValueInvalid))
    {
        LOGF("AuthenticationClient: settings->%s must be an integer from %u through %d", name, minimum, INT_MAX);
        return false;
    }

    *out = (uint32_t) value;
    return true;
}

static bool authenticationclientReadTrafficMultiplier(const cJSON *settings, uint32_t *out)
{
    *out                 = kUserTrafficMultiplierScale;
    const cJSON *setting = cJSON_GetObjectItemCaseSensitive(settings, "traffic-multiplier");
    if (setting == NULL)
        return true;

    if (! cJSON_IsNumber(setting) || ! isfinite(setting->valuedouble) ||
        setting->valuedouble < 1.0 / kUserTrafficMultiplierScale ||
        setting->valuedouble > (double) kUserTrafficMultiplierMax / kUserTrafficMultiplierScale)
    {
        LOGE("AuthenticationClient: traffic-multiplier must be a number from 0.001 through 1000");
        return false;
    }

    /* Convert once at startup. Reconstructing the value accepts the ordinary
     * JSON representation of a three-decimal rate without silently rounding a
     * finer rate. Payload accounting uses only this integer coefficient. */
    const uint32_t multiplier = (uint32_t) (setting->valuedouble * kUserTrafficMultiplierScale + 0.5);
    if ((double) multiplier / kUserTrafficMultiplierScale != setting->valuedouble)
    {
        LOGE("AuthenticationClient: traffic-multiplier supports at most three decimal places");
        return false;
    }
    *out = multiplier;
    return true;
}

static bool authenticationclientReadSyncLimit(const cJSON *settings, const char *name, uint64_t fallback, uint64_t *out)
{
    const cJSON *value = cJSON_GetObjectItemCaseSensitive(settings, name);
    *out               = fallback;
    if (value == NULL)
        return true;
    if (! cJSON_IsNumber(value) || ! getUint64FromJson(out, value) || *out == 0 || *out > SIZE_MAX)
    {
        LOGE("AuthenticationClient: %s must be a positive representable integer", name);
        return false;
    }
    return true;
}

static bool authenticationclientParseSettings(authenticationclient_tstate_t *ts, node_t *node)
{
    const cJSON *settings = node->node_settings_json;

    if (UNLIKELY(! nodeHasNext(node)))
    {
        LOGF("AuthenticationClient: a next node is required");
        return false;
    }

    if (UNLIKELY(! checkJsonIsObjectAndHasChild(settings)))
    {
        LOGF("JSON Error: AuthenticationClient->settings (object field) : The object was empty or invalid");
        return false;
    }

    static const char *const known[] = {"name",
                                        "secret",
                                        "verbose",
                                        "compression",
                                        "compression-min-bytes",
                                        "traffic-multiplier",
                                        "live-interval-ms",
                                        "journal-path",
                                        "sync-max-users",
                                        "sync-max-bytes",
                                        "ping-interval-ms",
                                        "pull-interval-ms",
                                        "push-interval-ms",
                                        "reconnect-interval-ms",
                                        "request-timeout-ms",
                                        "max-pending-requests"};
    uint32_t                 seen    = 0;
    for (const cJSON *item = settings->child; item != NULL; item = item->next)
        for (size_t i = 0; i < sizeof(known) / sizeof(known[0]); ++i)
            if (item->string != NULL && strcmp(item->string, known[i]) == 0)
            {
                const uint32_t bit = UINT32_C(1) << i;
                if ((seen & bit) != 0)
                {
                    LOGE("AuthenticationClient: duplicate %s setting", known[i]);
                    return false;
                }
                seen |= bit;
                break;
            }

    if (UNLIKELY(! getStringFromJsonObject(&ts->name, settings, "name") || ts->name[0] == '\0'))
    {
        LOGF("JSON Error: AuthenticationClient->settings->name (string field) : invalid value");
        return false;
    }

    if (UNLIKELY(! getStringFromJsonObject(&ts->secret, settings, "secret") || ts->secret[0] == '\0'))
    {
        LOGF("JSON Error: AuthenticationClient->settings->secret (string field) : invalid value");
        return false;
    }

    if (! authenticationCredentialsFit(ts->name, ts->secret))
    {
        LOGE("AuthenticationClient: configured credentials exceed the Authenticate input limit");
        return false;
    }

    if (jsonGetObjectBoolean(settings, "verbose", &ts->verbose) == kJsonValueInvalid)
    {
        LOGE("AuthenticationClient: verbose must be a Boolean");
        return false;
    }

    if (! authenticationclientReadSyncLimit(
            settings, "sync-max-users", kAuthenticationDefaultSyncMaxUsers, &ts->sync_max_users) ||
        ! authenticationclientReadSyncLimit(
            settings, "sync-max-bytes", kAuthenticationDefaultSyncMaxBytes, &ts->sync_max_bytes))
        return false;

    if (! authenticationCodecReadSettings(settings, &ts->brotli_enabled, &ts->compression_min_bytes))
    {
        LOGE("AuthenticationClient: compression must be brotli or none and compression-min-bytes an integer "
             "from 0 through %u",
             (unsigned) kAuthenticationBrotliMaxBytes);
        return false;
    }

    if (! authenticationclientReadTrafficMultiplier(settings, &ts->traffic_multiplier))
        return false;

    int64_t live_interval = UINT32_MAX;
    if (jsonGetObjectIntegerInRange(
            settings, "live-interval-ms", 0, kAuthenticationLiveMaxIntervalMs, &live_interval) == kJsonValueInvalid ||
        (live_interval != 0 && live_interval < kAuthenticationLiveMinIntervalMs))
    {
        LOGE("AuthenticationClient: live-interval-ms must be zero or an integer from %u through %u",
             (unsigned) kAuthenticationLiveMinIntervalMs,
             (unsigned) kAuthenticationLiveMaxIntervalMs);
        return false;
    }
    ts->live_interval_ms = (uint32_t) live_interval;

    if (UNLIKELY(
            ! authenticationclientReadInteger(
                settings, "ping-interval-ms", kAuthenticationClientDefaultPingIntervalMs, 0, &ts->ping_interval_ms) ||
            ! authenticationclientReadInteger(
                settings, "pull-interval-ms", kAuthenticationClientDefaultPullIntervalMs, 0, &ts->pull_interval_ms) ||
            ! authenticationclientReadInteger(
                settings, "push-interval-ms", kAuthenticationClientDefaultPushIntervalMs, 0, &ts->push_interval_ms) ||
            ! authenticationclientReadInteger(settings,
                                              "reconnect-interval-ms",
                                              kAuthenticationClientDefaultReconnectIntervalMs,
                                              0,
                                              &ts->reconnect_interval_ms) ||
            ! authenticationclientReadInteger(settings,
                                              "request-timeout-ms",
                                              kAuthenticationClientDefaultRequestTimeoutMs,
                                              0,
                                              &ts->request_timeout_ms)))
    {
        return false;
    }

    if (! authenticationclientReadInteger(settings,
                                          "max-pending-requests",
                                          kAuthenticationClientDefaultMaxPendingRequests,
                                          1,
                                          &ts->max_pending_requests))
    {
        return false;
    }

    return true;
}

tunnel_t *authenticationclientTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(authenticationclient_tstate_t), sizeof(authenticationclient_lstate_t));
    if (! t)
    {
        return NULL;
    }

    authenticationclient_tstate_t *ts = tunnelGetState(t);
    if (UNLIKELY(! mutexTryInit(&ts->control_mutex)))
    {
        LOGF("AuthenticationClient: failed to initialize control mutex");
        tunnelDestroy(t);
        return NULL;
    }
    if (UNLIKELY(! rwlockTryInit(&ts->users_lock)))
    {
        LOGF("AuthenticationClient: failed to initialize users lock");
        mutexDestroy(&ts->control_mutex);
        tunnelDestroy(t);
        return NULL;
    }

    authenticationclientInitializeCallbacks(t);

    ts->distributed         = true;
    ts->next_correlation_id = 1U;
    atomic_init(&ts->users_generation, 1U);

    if (UNLIKELY(! authenticationclientParseSettings(ts, node)))
    {
        authenticationclientTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    if (ts->verbose)
    {
        LOGD("AuthenticationClient: verbose flow logging is enabled");
    }

    /* Paired with memoryFreeAligned() in authenticationclientTunnelDestroy(). */
    users_t *users = memoryAllocateAligned(sizeof(*users), 32);

    if (UNLIKELY(! usersCreate(users)))
    {
        LOGE("AuthenticationClient: failed to create local users table");
        memoryFreeAligned(users);
        authenticationclientTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }
    ts->users = users;

    if (! authenticationclientLedgerOpen(ts, node->node_settings_json) || ! authenticationclientRegisterApi(t))
    {
        authenticationclientTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    return t;
}
