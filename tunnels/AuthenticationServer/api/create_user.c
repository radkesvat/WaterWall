#include "AuthenticationServer/audit.h"
#include "AuthenticationServer/config_create.h"

api_result_t authenticationserverApiCreateUser(tunnel_t *t, sbuf_t *message, const node_api_call_context_t *context)
{
    authenticationserver_create_request_t request;
    const char                           *error = authenticationserverParseCreate(message, context, &request);
    sbuf_t                               *ack   = NULL;
    if (error == NULL)
    {
        authenticationserver_commit_budget_t budget = {.retained = usersPreparedNewUserOwnedBytes(request.candidate)};
        error = authenticationserverApiReserveAck(context, kAuthenticationServerCreateAckCap, &budget, &ack);
        if (error == NULL)
            error = authenticationserverApplyCreate(t, &request, context, ack, budget.allowance);
        usersFreePreparedNewUser(request.candidate);
    }
    if (error != NULL)
    {
        authenticationserver_tstate_t *ts = tunnelGetState(t);
        authenticationserverAuditRecordApi(ts->audit,
                                           context,
                                           "create-user",
                                           request.id,
                                           0,
                                           kAuthenticationServerAuditFieldAccount |
                                               kAuthenticationServerAuditFieldCredentials,
                                           error);
        if (ack != NULL)
            bufferpoolReuseBuffer(getCurrentWorkerBufferPool(), ack);
        return authenticationserverApiError(context, error);
    }
    return (api_result_t) {.result_code = kApiResultOk, .buffer = ack};
}
