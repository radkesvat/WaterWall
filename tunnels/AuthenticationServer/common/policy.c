#include "policy.h"
#include "AuthenticationServer/api.h"
#include "loggers/network_logger.h"
#include "modules/get_all_users/get_all_users.h"
#include "tunnel_flow_advanced.h"
#include "tunnel_progress.h"
#include "wendian.h"

enum
{
    kPolicyMaxBytes       = 64U * 1024U * 1024U,
    kPolicyMaxStallMs     = 60000,
    kPolicyMaxTraversalMs = 120000
};

/* A policy record stores the accounting cut at commit, never the checkpoint
 * at delivery. An intervening reset must not consume a newer local attempt. */
typedef struct policy_record_s
{
    uint64_t commit;
    size_t   bytes;
    char    *row;
    bool     removed;
    uint64_t cuts[];
} policy_record_t;

typedef struct policy_expiry_s
{
    uint64_t when, id;
} policy_expiry_t;

typedef struct policy_deadlines_s
{
    uint64_t wall, accounting;
} policy_deadlines_t;

static int comparePolicyExpiry(const policy_expiry_t *left, const policy_expiry_t *right)
{
    if (left->when != right->when)
        return left->when < right->when ? -1 : 1;
    return (left->id > right->id) - (left->id < right->id);
}

#define i_type policy_expiries
#define i_key  policy_expiry_t
#define i_cmp  comparePolicyExpiry
#include "stc/sset.h"

#define i_type policy_deadlines
#define i_key  uint64_t
#define i_val  policy_deadlines_t
#include "stc/smap.h"

typedef struct authenticationserver_policy_s
{
    tunnel_t        *owner;
    size_t           count, bytes, limit;
    policy_expiries  wall, accounting;
    policy_deadlines deadlines;
    policy_record_t *history[];
} authenticationserver_policy_t;

static void retireOldest(authenticationserver_tstate_t *ts)
{
    authenticationserver_policy_t *p      = ts->policy;
    const size_t                   index  = (ts->policy_revision - p->count) % ts->policy->limit;
    policy_record_t               *record = p->history[index];
    p->history[index]                     = NULL;
    p->count--;
    p->bytes -= record->bytes;
    memorySecureZero(record->row, strlen(record->row));
    cJSON_free(record->row);
    memoryFree(record);
}

void authenticationserverPolicyDestroy(authenticationserver_tstate_t *ts)
{
    if (! ts->policy)
        return;
    while (ts->policy->count)
        retireOldest(ts);
    policy_expiries_drop(&ts->policy->wall);
    policy_expiries_drop(&ts->policy->accounting);
    policy_deadlines_drop(&ts->policy->deadlines);
    memoryFree(ts->policy);
    ts->policy = NULL;
}

uint64_t authenticationserverPolicyFloor(const authenticationserver_tstate_t *ts)
{
    return ts->policy ? ts->policy_revision - ts->policy->count : ts->policy_revision;
}

bool authenticationserverPolicyRetained(const authenticationserver_tstate_t *ts, uint64_t after)
{
    return ts->policy != NULL && after <= ts->policy_revision && after >= authenticationserverPolicyFloor(ts);
}

static void pump(tunnel_t *t, line_t *l);

void authenticationserverPolicyScheduleLocked(authenticationserver_tstate_t *ts, authenticationserver_session_t *s)
{
    if (! s->subscribed || s->pump_pending || (! s->streaming && s->sent_revision == ts->policy_revision))
        return;
    /* Detachment takes the same write lock before returning to the owner.
     * The queued task acquires its own reference and never retains a session. */
    s->pump_pending = true;
    if (lineScheduleTask(s->subscriber, pump, ts->policy->owner, NULL) == kLineTaskSubmitRejectedSettled)
        s->pump_pending = false;
}

void authenticationserverPolicyEndSessionLocked(authenticationserver_tstate_t *ts, authenticationserver_session_t *s)
{
    /* A quiet producer may have all timers disabled. Its owner must learn
     * that this connection no longer carries policy. An already queued pump
     * performs the same token check after this writer releases state_lock. */
    if (s->subscriber != NULL && ! s->pump_pending)
        s->pump_pending =
            lineScheduleTask(s->subscriber, pump, ts->policy->owner, NULL) != kLineTaskSubmitRejectedSettled;
}

/* Only the first applicable deadline should publish an expiry. Index
 * both independently, since wall time can jump without advancing usage age.
 * The reverse index also bounds storage under repeated edits of one ID. */
static void untrackExpiration(authenticationserver_policy_t *policy, uint64_t id)
{
    const policy_deadlines_value *existing = policy_deadlines_get(&policy->deadlines, id);
    if (! existing)
        return;
    if (existing->second.wall)
        policy_expiries_erase(&policy->wall, (policy_expiry_t) {existing->second.wall, id});
    if (existing->second.accounting)
        policy_expiries_erase(&policy->accounting, (policy_expiry_t) {existing->second.accounting, id});
    policy_deadlines_erase(&policy->deadlines, id);
}

static void trackExpiration(authenticationserver_policy_t *policy, user_t *user, uint64_t wall, uint64_t accounting)
{
    const uint64_t id = userGetId(user);
    untrackExpiration(policy, id);
    user_time_info_t times;
    userGetTimeInfo(user, &times);
    policy_deadlines_t next = {.wall = times.expire_at_ms};
    if (times.first_usage_at_ms && times.expire_after_first_usage_ms)
        next.accounting = times.first_usage_at_ms > UINT64_MAX - times.expire_after_first_usage_ms
                              ? UINT64_MAX
                              : times.first_usage_at_ms + times.expire_after_first_usage_ms;
    if ((! next.wall && ! next.accounting) || (next.wall && next.wall <= wall) ||
        (next.accounting && next.accounting <= accounting))
        return;
    policy_deadlines_insert(&policy->deadlines, id, next);
    if (next.wall)
        policy_expiries_insert(&policy->wall, (policy_expiry_t) {next.wall, id});
    if (next.accounting)
        policy_expiries_insert(&policy->accounting, (policy_expiry_t) {next.accounting, id});
}

void authenticationserverPolicyStartLocked(tunnel_t *t)
{
    authenticationserver_tstate_t *ts = tunnelGetState(t);
    if (ts->policy != NULL)
        return;
    size_t limit        = ts->policy_record_limit ? ts->policy_record_limit : kAuthenticationServerMaxPolicyRecords;
    ts->policy          = memoryAllocateZero(sizeof(*ts->policy) + limit * sizeof(policy_record_t *));
    ts->policy->limit   = limit;
    ts->policy->owner   = t;
    const uint64_t wall = getTimeOfDayMS(), accounting = authenticationserverAccountingTimeMS(ts);
    const size_t   count = usersCount(&ts->store.users);
    for (size_t i = 0; i < count; ++i)
        trackExpiration(ts->policy, usersGetAt(&ts->store.users, i), wall, accounting);
}

static void appendRecord(authenticationserver_tstate_t *ts, char *row, bool removed)
{
    authenticationserver_policy_t *p = ts->policy;
    if (UNLIKELY(ts->policy_revision == UINT64_MAX))
    {
        LOGF("AuthenticationServer: exhausted policy revision");
        abortProgramNow(1);
    }
    const size_t length = strlen(row);
    const size_t base   = sizeof(policy_record_t) + length + 1U;
    const bool   retain =
        base <= kPolicyMaxBytes && ts->auth_clients_count <= (kPolicyMaxBytes - base) / sizeof(uint64_t);
    const size_t charge = retain ? base + sizeof(uint64_t) * ts->auth_clients_count : 0;
    while (p->count && (! retain || p->count == p->limit || charge > kPolicyMaxBytes - p->bytes))
        retireOldest(ts);
    if (retain)
    {
        policy_record_t *record = memoryAllocate(charge - length - 1U);
        record->row             = row;
        record->removed         = removed;
        record->bytes           = charge;
        record->commit          = ts->commit_revision;
        for (uint32_t i = 0; i < ts->auth_clients_count; ++i)
            record->cuts[i] = ts->auth_clients[i].last_sequence;
        p->history[ts->policy_revision % ts->policy->limit] = record;
        ++p->count;
        p->bytes += charge;
    }
    else
    {
        /* No contiguous history can cross this revision. Affected subscribers
         * reconnect and receive an image, never an apparent empty delta. */
        memorySecureZero(row, length);
        cJSON_free(row);
    }
    ++ts->policy_revision;
    for (uint32_t i = 0; i < ts->sessions_count; ++i)
        authenticationserverPolicyScheduleLocked(ts, ts->sessions[i]);
}

static void publish(authenticationserver_tstate_t *ts, user_t *user, bool profile)
{
    authenticationserverFeedChangedLocked(ts, userGetId(user), user->membership, false, profile);
    if (! ts->policy)
        return;
    cJSON *json = userToJson(user);
    char  *row  = cJSON_PrintUnformatted(json);
    authenticationserverWipeJsonStrings(json);
    cJSON_Delete(json);
    appendRecord(ts, row, false);
}

void authenticationserverPolicyRetireLocked(authenticationserver_tstate_t *ts, uint64_t id, uint64_t membership)
{
    authenticationserverFeedChangedLocked(ts, id, membership, true, false);
    if (! ts->policy)
        return;
    untrackExpiration(ts->policy, id);
    char key[80];
    int  length = snprintf(key, sizeof(key), "\"id\":\"%" PRIu64 "\",\"membership\":\"%" PRIu64 "\"", id, membership);
    assert(length > 0 && (size_t) length < sizeof(key));
    char *row = cJSON_malloc((size_t) length + 1);
    memoryCopy(row, key, (size_t) length + 1);
    appendRecord(ts, row, true);
}

void authenticationserverPolicyChangedLocked(authenticationserver_tstate_t *ts, uint64_t id, bool profile)
{
    if (ts->policy == NULL && ts->feed == NULL)
        return;
    user_t *user = usersLookupByIdentifier(&ts->store.users, id);
    assert(user != NULL);
    publish(ts, user, profile);
    if (ts->policy == NULL)
        return;
    trackExpiration(ts->policy, user, getTimeOfDayMS(), authenticationserverAccountingTimeMS(ts));
}

static sbuf_t *nextPolicy(authenticationserver_tstate_t *ts, authenticationserver_session_t *s, line_t *l)
{
    policy_record_t *record = ts->policy->history[s->sent_revision % ts->policy->limit];
    const uint64_t   cut    = record->cuts[s->accounting_client - ts->auth_clients];
    char             prefix[256];
    const int        size    = snprintf(prefix,
                              sizeof(prefix),
                              "{\"revision\":\"%" PRIu64 "\",\"cut\":\"%" PRIu64 "\",\"commit\":\"%" PRIu64 "\","
                                        "\"server-time-ms\":\"%" PRIu64 "\",\"accounting-time-ms\":\"%" PRIu64 "\",%s",
                              s->sent_revision + 1U,
                              cut,
                              record->commit,
                              (uint64_t) getTimeOfDayMS(),
                              authenticationserverAccountingTimeMS(ts),
                              record->removed ? "" : "\"user\":");
    const size_t     row_len = strlen(record->row);
    if (size < 0 || (size_t) size >= sizeof(prefix) ||
        row_len > kAuthenticationMaxResponsePayload - kAuthenticationResponseHeaderSize - (size_t) size - 1U)
        return NULL;
    const uint8_t event[4] = {0};
    sbuf_t       *frame = authenticationserverCreateResponseFrame(l, kAuthenticationResponseTypePolicy, event, NULL, 0);
    const size_t  length = (size_t) size + row_len + 1U;
    frame                = sbufReserveSpace(frame, kAuthenticationResponseHeaderSize + length);
    sbufSetLength(frame, kAuthenticationResponseHeaderSize + length);
    uint8_t *body = sbufGetMutablePtr(frame) + kAuthenticationResponseHeaderSize;
    PUT_BE32(body - 4, (uint32_t) length);
    memoryCopy(body, prefix, (size_t) size);
    memoryCopy(body + size, record->row, row_len);
    body[length - 1] = '}';
    ++s->sent_revision;
    return frame;
}

static void pump(tunnel_t *t, line_t *l)
{
    authenticationserver_tstate_t *ts = tunnelGetState(t);
    authenticationserver_lstate_t *ls = lineGetState(l, t);
    if (ls->subscription != t || ! tunnelCanSend(t, l, false))
        return;
    // Sample the level we act on. A release later in the same worker
    // batch must restart a pump that observed a transient hold.
    if (! authenticationserverWatchSubscription(t, l, ls))
    {
        authenticationserverCloseLine(t, l, ls, "could not follow subscription progress");
        return;
    }
    rwlockWriteLock(&ts->state_lock);
    authenticationserver_session_t *s = authenticationserverSessionFindByTokenLocked(t, ls->session_token);
    if (! s || s->subscriber != l)
    {
        rwlockWriteUnlock(&ts->state_lock);
        authenticationserverCloseLine(t, l, ls, "retired subscription");
        return;
    }
    s->pump_pending    = false;
    const uint64_t now = getHRTimeUs() / 1000U;
    if (s->stall_deadline && now < s->stall_deadline)
    {
        rwlockWriteUnlock(&ts->state_lock);
        return;
    }
    sbuf_t *frame = NULL;
    if (! s->stall_deadline && authenticationserverPolicyRetained(ts, s->sent_revision) &&
        (! s->streaming || (s->snapshot && now - s->image_started_ms < kPolicyMaxTraversalMs &&
                            authenticationserverPolicyRetained(ts, s->image_revision))))
    {
        /* Send at most one frame per event-loop turn. An edit during an image
         * reaches warm caches early, then replays against completed staging. */
        if (s->sent_revision < ts->policy_revision && (! s->streaming || ! s->sent_policy))
        {
            frame          = nextPolicy(ts, s, l);
            s->sent_policy = true;
        }
        else if (s->streaming)
        {
            frame          = authenticationserverNextImagePage(t, l, s);
            s->sent_policy = false;
        }
        else
        {
            rwlockWriteUnlock(&ts->state_lock);
            return;
        }
        if (frame)
            authenticationserverPolicyScheduleLocked(ts, s);
    }
    const uint64_t config = ts->store.config_revision, stats = ts->store.stats_revision;
    const bool     brotli = s->brotli_negotiated;
    rwlockWriteUnlock(&ts->state_lock);
    if (! frame)
    {
        authenticationserverCloseLine(t, l, ls, "stalled stream or policy gap");
        return;
    }
    discard authenticationserverDeliverFrame(t, l, frame, config, stats, brotli);
}

/* A subscription's stall deadline applies even between responses. This
 * one decision lasts only as long as that exact live subscription. */
bool authenticationserverWatchSubscription(tunnel_t *t, line_t *l, authenticationserver_lstate_t *ls)
{
    if (! ls->subscription ||
        (tunnelNotifyPending(t, l, false, kNotifyPressure) && ! tunnelPressureChanged(t, l, false)) ||
        ! tunnelCanSend(t, l, false))
        return true;
    authenticationserver_tstate_t *ts     = tunnelGetState(t);
    const bool                     paused = tunnelConsumerPaused(t, l, false);
    rwlockWriteLock(&ts->state_lock);
    authenticationserver_session_t *s       = authenticationserverSessionFindByTokenLocked(t, ls->session_token);
    const bool                      current = s && s->subscriber == l;
    if (current)
    {
        if (paused)
        {
            if (! s->stall_deadline)
                s->stall_deadline = getHRTimeUs() / 1000U + kPolicyMaxStallMs;
        }
        else
        {
            s->stall_deadline = 0;
            authenticationserverPolicyScheduleLocked(ts, s);
        }
    }
    rwlockWriteUnlock(&ts->state_lock);
    return ! current || tunnelNotifyPressure(t, l, false, false);
}

void authenticationserverPolicyTickLocked(authenticationserver_tstate_t *ts)
{
    if (! ts->policy)
        return;
    const uint64_t now = getHRTimeUs() / 1000U;
    for (uint32_t i = 0; i < ts->sessions_count; ++i)
    {
        authenticationserver_session_t *s = ts->sessions[i];
        if (! s->distributed || s->pump_pending)
            continue;
        if (s->stall_deadline != 0)
        {
            if (s->stall_deadline <= now)
                s->pump_pending =
                    lineScheduleTask(s->subscriber, pump, ts->policy->owner, NULL) != kLineTaskSubmitRejectedSettled;
        }
        else
            authenticationserverPolicyScheduleLocked(ts, s);
    }
    const uint64_t wall = getTimeOfDayMS(), accounting = authenticationserverAccountingTimeMS(ts);
    /* Give each clock an equal turn during a large simultaneous expiry. */
    for (unsigned clock_index = 0; clock_index < 2; ++clock_index)
    {
        policy_expiries *queue = clock_index ? &ts->policy->accounting : &ts->policy->wall;
        const uint64_t   due   = clock_index ? accounting : wall;
        for (unsigned i = 0; i < 64 && policy_expiries_size(queue) > 0; ++i)
        {
            const policy_expiry_t item = *policy_expiries_front(queue);
            if (item.when > due)
                break;
            untrackExpiration(ts->policy, item.id);
            user_t *user = usersLookupByIdentifier(&ts->store.users, item.id);
            if (user)
                publish(ts, user, true);
        }
    }
}

sbuf_t *authenticationserverInstalledHandle(const uint8_t correlation_id[4], tunnel_t *t, line_t *l,
                                            authenticationserver_session_t *session, const uint8_t *data,
                                            uint32_t length)
{
    discard t;
    if (! session->subscribed || length != 8 || GET_BE64(data) > session->sent_revision)
        return authenticationserverCreateErrorResponseFrame(l, correlation_id, "invalid-installed-revision");
    session->installed_revision                    = max(session->installed_revision, GET_BE64(data));
    session->accounting_client->installed_revision = session->installed_revision;
    session->accounting_client->subscribed         = true;
    return authenticationserverCreateResponseFrame(l, kAuthenticationResponseTypeOk, correlation_id, NULL, 0);
}
