#include "AuthenticationServer/config_update.h"

static const char *resetUserTraffic(tunnel_t *t, const authenticationserver_api_request_t *request,
                                    const node_api_call_context_t *context, sbuf_t *ack)
{
    authenticationserver_tstate_t *ts = tunnelGetState(t);
    if (! rwlockTryWriteLock(&ts->state_lock))
        return "busy";
    const char *error = NULL;
    if (memcmp(request->instance_id, ts->api_instance_id, sizeof(request->instance_id)) != 0 ||
        request->revision != ts->store.config_revision)
        error = "conflict";
    else if (ts->store.config_revision == UINT64_MAX || ts->store.stats_revision == UINT64_MAX)
        error = "revision_exhausted";
    else
        error = authenticationserverApiPrepareAck(ack,
                                                  kAuthenticationServerUpdateAckCap,
                                                  context->deadline_ms,
                                                  request->id,
                                                  request->instance_id,
                                                  request->revision + 1);
    if (error == NULL)
        error = authenticationserverConfigUpdateError(
            usersTryResetTrafficByIdentifier(&ts->store.users, request->id, context->deadline_ms));
    if (error == NULL)
    {
        /* Consuming the edit token prevents a retried reset from erasing new usage.
         * Producer checkpoints survive, so accepted batches remain replay-safe. */
        authenticationserverBumpConfigRevision(t);
        authenticationserverBumpStatsRevision(t);
        authenticationserverAuditRecordApi(ts->audit,
                                           context,
                                           "reset-user-traffic",
                                           request->id,
                                           ts->store.config_revision,
                                           kAuthenticationServerAuditFieldTraffic,
                                           NULL);
    }
    rwlockWriteUnlock(&ts->state_lock);
    return error;
}

api_result_t authenticationserverApiResetUserTraffic(tunnel_t *t, sbuf_t *message,
                                                     const node_api_call_context_t *context)
{
    authenticationserver_api_request_t request;
    const char                        *error =
        authenticationserverApiParse(message, context, kAuthenticationServerApiResetUserTraffic, &request);
    sbuf_t *ack = NULL;
    if (error == NULL)
        error = authenticationserverApiReserveAck(context, kAuthenticationServerUpdateAckCap, NULL, &ack);
    if (error == NULL)
    {
        error = resetUserTraffic(t, &request, context, ack);
        if (error == NULL)
            return (api_result_t) {.result_code = kApiResultOk, .buffer = ack};
        bufferpoolReuseBuffer(getCurrentWorkerBufferPool(), ack);
    }
    authenticationserver_tstate_t *ts = tunnelGetState(t);
    authenticationserverAuditRecordApi(
        ts->audit, context, "reset-user-traffic", request.id, 0, kAuthenticationServerAuditFieldTraffic, error);
    return authenticationserverApiError(context, error);
}
