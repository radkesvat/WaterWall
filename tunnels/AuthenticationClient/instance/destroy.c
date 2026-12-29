#include "../common/internal.h"

#include "loggers/network_logger.h"

void authenticationclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard                        context;
    authenticationclient_tstate_t *ts = tunnelGetState(t);

    nodeApiUnregister(t);
    authenticationclientLedgerDestroy(ts, wwLifecycleIsProcessShutdown(context));

    memoryFree(ts->pending_requests);
    cJSON_free(ts->pending_batch);
    memoryFree(ts->pending_entries);
    memoryFree(ts->catchup_entries);
    ts->pending_requests = NULL;

    rwlockWriteLock(&ts->users_lock);
    users_t *users               = ts->users;
    users_t *sync_baseline_users = ts->sync_baseline_users;
    ts->users                    = NULL;
    ts->sync_baseline_users      = NULL;
    rwlockWriteUnlock(&ts->users_lock);

    authenticationclientDestroyUsers(users);
    authenticationclientDestroyUsers(sync_baseline_users);
    memoryFree(ts->rows.clocks);
    authenticationclientDiscardStaging(ts);
    assert(! tunnelWakePending(&ts->live.timer) && ts->live.rows == NULL &&
           ! tunnelWakePending(&ts->live.continuation));
    userActivityTrackerDestroy(ts->activity);
    rwlockDestroy(&ts->users_lock);

    assert(ts->bandwidth_ticket_count == 0);
    assert(ts->bandwidth_queued_cost.bytes == 0 && ts->bandwidth_queued_cost.charge == 0);
    memoryFree(ts->bandwidth_tickets);
    mutexDestroy(&ts->control_mutex);

    memoryFree(ts->name);
    if (ts->secret != NULL)
        memorySecureZero(ts->secret, strlen(ts->secret) + 1);
    memoryFree(ts->secret);
    memorySecureZero(ts->token, sizeof(ts->token));

    tunnelDestroy(t);
}
