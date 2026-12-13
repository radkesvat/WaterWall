#include "AuthenticationServer/audit.h"
#include "AuthenticationServer/config_update.h"

api_result_t authenticationserverApiUpdateUser(tunnel_t *t, sbuf_t *message, const node_api_call_context_t *context)
{
    authenticationserver_update_request_t request;
    const char                           *error = authenticationserverParseUpdate(message, context, &request);
    sbuf_t                               *ack   = NULL;
    if (error == NULL)
    {
        authenticationserver_commit_budget_t budget = {.retained = usersPreparedConfigPatchOwnedBytes(request.patch)};
        error = authenticationserverApiReserveAck(context, kAuthenticationServerUpdateAckCap, &budget, &ack);
        if (error == NULL)
            error = authenticationserverApplyConditionalUpdate(t, &request, context, ack, budget.allowance);
        usersFreePreparedConfigPatch(request.patch);
    }
    if (error != NULL)
    {
        authenticationserver_tstate_t *ts = tunnelGetState(t);
        authenticationserverAuditRecordApi(
            ts->audit, context, "update-user", request.id, 0, request.audit_fields, error);
        if (ack != NULL)
            bufferpoolReuseBuffer(getCurrentWorkerBufferPool(), ack);
        return authenticationserverApiError(context, error);
    }
    return (api_result_t) {.result_code = kApiResultOk, .buffer = ack};
}
