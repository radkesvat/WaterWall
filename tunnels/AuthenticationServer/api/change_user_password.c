#include "AuthenticationServer/audit.h"
#include "AuthenticationServer/password_change.h"

api_result_t authenticationserverApiChangeUserPassword(tunnel_t *t, sbuf_t *message,
                                                       const node_api_call_context_t *context)
{
    authenticationserver_password_request_t request;
    const char                             *error = authenticationserverParsePasswordChange(message, context, &request);
    sbuf_t                                 *ack   = NULL;
    if (error == NULL)
    {
        authenticationserver_commit_budget_t budget = {
            .retained = usersPreparedPasswordChangeOwnedBytes(request.password),
            .required = usersPreparedPasswordChangeCommitBytes(request.password)};
        error = authenticationserverApiReserveAck(context, kAuthenticationServerPasswordAckCap, &budget, &ack);
        if (error == NULL)
            error = authenticationserverApplyConditionalPasswordChange(t, &request, context, ack, budget.allowance);
        usersFreePreparedPasswordChange(request.password);
    }
    if (error != NULL)
    {
        authenticationserver_tstate_t *ts = tunnelGetState(t);
        authenticationserverAuditRecordApi(ts->audit,
                                           context,
                                           "change-user-password",
                                           request.id,
                                           0,
                                           kAuthenticationServerAuditFieldCredentials,
                                           error);
        if (ack != NULL)
            bufferpoolReuseBuffer(getCurrentWorkerBufferPool(), ack);
        return authenticationserverApiError(context, error);
    }
    return (api_result_t) {.result_code = kApiResultOk, .buffer = ack};
}
