#include "AuthenticationServer/config_update.h"
#include "common/policy.h"
#include "common/store_internal.h"

/* Reset and retirement have the same strict id/if_match request and small
 * acknowledgement, but require distinct grants and leave different state. */
typedef enum account_action_e
{
    kResetTraffic,
    kRetireAccount
} account_action_t;

static const char *resetTrafficLocked(tunnel_t *t, uint64_t id, uint64_t deadline)
{
    authenticationserver_tstate_t *ts   = tunnelGetState(t);
    authenticationserver_edit_t    edit = {0};
    if (! authenticationserverStoreBeginEdit(ts, id, &edit))
        return "storage_unavailable";
    const char *error =
        authenticationserverConfigUpdateError(usersTryResetTrafficByIdentifier(&ts->store.users, id, deadline));
    if (error == NULL && ! authenticationserverStoreCommitEdit(ts, id, &edit, true))
        error = "storage_unavailable";
    authenticationserverStoreEndEdit(&edit);
    if (! error)
    {
        authenticationserverBumpConfigRevision(t);
        authenticationserverBumpStatsRevision(t);
        authenticationserverPolicyChangedLocked(ts, id, true);
    }
    return error;
}

static const char *retireAccountLocked(tunnel_t *t, uint64_t id, uint64_t deadline)
{
    authenticationserver_tstate_t *ts = tunnelGetState(t);
    user_public_summary_t          identity;
    const char                    *error = authenticationserverApiPublicError(
        usersCopyPublicSummaryByIdentifier(&ts->store.users, id, false, deadline, &identity));
    if (error)
        return error;
    if (authenticationserverApiExpired(deadline))
        return "timeout";
    if (! authenticationserverStoreRetire(ts, id, identity.membership))
        return "storage_unavailable";
    authenticationserverBumpConfigRevision(t);
    authenticationserverPolicyRetireLocked(ts, id, identity.membership);
    return NULL;
}

static api_result_t conditionalAccount(tunnel_t *t, sbuf_t *message, const node_api_call_context_t *context,
                                       account_action_t action)
{
    authenticationserver_tstate_t *ts        = tunnelGetState(t);
    const char                    *operation = action == kResetTraffic ? "reset-user-traffic" : "delete-user";
    const uint32_t                 fields =
        action == kResetTraffic ? kAuthenticationServerAuditFieldTraffic : kAuthenticationServerAuditFieldAccount;
    authenticationserver_api_request_t request;
    const char *error = authenticationserverApiParse(message, context, kAuthenticationServerApiConditionalId, &request);
    sbuf_t     *ack   = NULL;
    if (! error)
        error = authenticationserverApiReserveAck(context, kAuthenticationServerUpdateAckCap, NULL, &ack);
    if (! error && ! authenticationserverStoreTryWriteLock(ts))
        error = "busy";
    if (! error)
    {
        if (memcmp(request.instance_id, ts->api_instance_id, sizeof(request.instance_id)) ||
            request.revision != ts->store.config_revision)
            error = "conflict";
        else if (ts->store.config_revision == UINT64_MAX || ts->commit_revision == UINT64_MAX ||
                 (action == kResetTraffic && ts->store.stats_revision == UINT64_MAX))
            error = "revision_exhausted";
        else
            error = authenticationserverApiPrepareAck(ack,
                                                      kAuthenticationServerUpdateAckCap,
                                                      context->deadline_ms,
                                                      request.id,
                                                      request.instance_id,
                                                      request.revision + 1U);
        if (! error)
            error = action == kResetTraffic ? resetTrafficLocked(t, request.id, context->deadline_ms)
                                            : retireAccountLocked(t, request.id, context->deadline_ms);
        if (! error)
            authenticationserverAuditRecordApi(
                ts->audit, context, operation, request.id, ts->store.config_revision, fields, NULL);
        authenticationserverStoreWriteUnlock(ts);
    }
    if (! error)
        return (api_result_t) {.result_code = kApiResultOk, .buffer = ack};
    if (ack)
        bufferpoolReuseBuffer(getCurrentWorkerBufferPool(), ack);
    authenticationserverAuditRecordApi(ts->audit, context, operation, request.id, 0, fields, error);
    return authenticationserverApiError(context, error);
}

api_result_t authenticationserverApiResetUserTraffic(tunnel_t *t, sbuf_t *message,
                                                     const node_api_call_context_t *context)
{
    return conditionalAccount(t, message, context, kResetTraffic);
}

api_result_t authenticationserverApiDeleteUser(tunnel_t *t, sbuf_t *message, const node_api_call_context_t *context)
{
    return conditionalAccount(t, message, context, kRetireAccount);
}
