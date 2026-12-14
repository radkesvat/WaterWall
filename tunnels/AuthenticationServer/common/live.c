#include "live_internal.h"
#include "policy.h"

/* Each session owns a multipart input, an optional contiguous prefix of
 * faster reports, a completed grid interval waiting for other locations and
 * the visible interval. No consumer can observe a staging array. */
typedef struct live_window_s
{
    uint64_t    end_ms;
    size_t      count, capacity;
    live_row_t *rows;
} live_window_t;

typedef struct authenticationserver_live_session_s
{
    live_window_t input, prefix, ready, current;
    uint64_t      sequence, rejected_at_ms;
    uint32_t      next_part, duration_ms, elapsed_ms;
    bool          incompatible;
} live_session_t;

_Static_assert(kAuthenticationLiveMaxIntervalMs <= UINT16_MAX, "measurement remainder exceeds its field");

static void liveRelease(authenticationserver_tstate_t *ts, live_window_t *window)
{
    assert(ts->live_bytes >= window->capacity * sizeof(*window->rows));
    ts->live_bytes -= window->capacity * sizeof(*window->rows);
    memoryFree(window->rows);
    *window = (live_window_t) {0};
}

static bool liveReserve(authenticationserver_tstate_t *ts, live_window_t *window, size_t count)
{
    if (count > kAuthenticationLiveMaxRows)
        return false;
    if (count <= window->capacity)
        return true;
    const size_t capacity = min(max(count, window->capacity * 2U), (size_t) kAuthenticationLiveMaxRows);
    const size_t bytes    = capacity * sizeof(*window->rows);
    /* Include overlap during realloc in the aggregate window budget. */
    if (bytes > kAuthenticationServerLiveMaxBytes - ts->live_bytes)
        return false;
    ts->live_bytes += bytes - window->capacity * sizeof(*window->rows);
    window->rows     = memoryReAllocate(window->rows, bytes);
    window->capacity = capacity;
    return true;
}

static int liveCompareId(const void *left, const void *right)
{
    const live_row_t *a = left, *b = right;
    return (a->id > b->id) - (a->id < b->id);
}

static uint64_t liveAdd(uint64_t a, uint64_t b)
{
    return a > UINT64_MAX - b ? UINT64_MAX : a + b;
}

/* Express every raw byte count over the common grid, preserving the
 * remainder across subwindows and sites. Only the final projection rounds
 * down. Neither bytes * 1000 nor a cross-site byte sum needs to fit in u64. */
static uint64_t liveRate(uint64_t bytes, uint32_t grid, uint16_t *remainder)
{
    const uint64_t whole    = bytes / grid;
    const uint64_t fraction = (bytes % grid) * 1000U;
    *remainder              = (uint16_t) (fraction % grid);
    return whole > UINT64_MAX / 1000U ? UINT64_MAX : liveAdd(whole * 1000U, fraction / grid);
}

static void liveAccumulate(live_row_t *dest, const live_row_t *src, uint32_t grid)
{
    const unsigned up        = dest->upload_remainder + src->upload_remainder;
    const unsigned down      = dest->download_remainder + src->download_remainder;
    dest->upload             = liveAdd(liveAdd(dest->upload, src->upload), up / grid);
    dest->download           = liveAdd(liveAdd(dest->download, src->download), down / grid);
    dest->upload_remainder   = (uint16_t) (up % grid);
    dest->download_remainder = (uint16_t) (down % grid);
}

static bool liveFinalize(authenticationserver_tstate_t *ts, live_window_t *window)
{
    if (window->count > 1)
        qsort(window->rows, window->count, sizeof(*window->rows), liveCompareId);

    size_t used = 0;
    for (size_t i = 0; i < window->count; ++i)
    {
        live_row_t *row = &window->rows[i];
        if (i != 0 && window->rows[i - 1].id == row->id)
            return false;
        /* An edit can retire a membership between capture and completion.
         * Leave the rest of the window usable, without retaining its old row. */
        const user_t *user = usersLookupByIdentifierConst(&ts->store.users, row->id);
        if (user == NULL || user->membership != row->membership)
            continue;
        row->upload          = liveRate(row->upload, ts->live_interval_ms, &row->upload_remainder);
        row->download        = liveRate(row->download, ts->live_interval_ms, &row->download_remainder);
        window->rows[used++] = *row;
    }
    window->count = used;
    return true;
}

/* Both inputs are sorted and unique. An omitted account contributes no
 * final gauges, even if its earlier bytes still count in this grid. */
static bool liveMergePrefix(authenticationserver_tstate_t *ts, live_window_t *prefix, const live_window_t *next)
{
    live_window_t merged = {.end_ms = next->end_ms};
    if (! liveReserve(ts, &merged, min(prefix->count + next->count, (size_t) kAuthenticationLiveMaxRows)))
        return false;

    size_t a = 0, b = 0;
    while (a < prefix->count || b < next->count)
    {
        if (merged.count == merged.capacity)
        {
            liveRelease(ts, &merged);
            return false;
        }
        live_row_t *row = &merged.rows[merged.count++];
        if (b == next->count || (a < prefix->count && prefix->rows[a].id < next->rows[b].id))
        {
            *row     = prefix->rows[a++];
            row->ips = row->connections = row->unknown_sources = 0;
            continue;
        }
        *row = next->rows[b++];
        if (a < prefix->count && prefix->rows[a].id == row->id)
        {
            if (prefix->rows[a].membership == row->membership)
                liveAccumulate(row, &prefix->rows[a], ts->live_interval_ms);
            ++a;
        }
    }
    liveRelease(ts, prefix);
    *prefix = merged;
    return true;
}

static bool liveSameRow(const live_row_t *a, const live_row_t *b)
{
    return a->membership == b->membership && a->upload == b->upload && a->download == b->download && a->ips == b->ips &&
           a->connections == b->connections && a->unknown_sources == b->unknown_sources &&
           a->upload_remainder == b->upload_remainder && a->download_remainder == b->download_remainder;
}

/* Publish differences, including IDs omitted from a complete replacement.
 * The target watermark renews unchanged rates without a per-account event. */
static void liveChanges(authenticationserver_tstate_t *ts, const live_window_t *old, const live_window_t *next)
{
    if (ts->feed == NULL)
        return;
    size_t a = 0, b = 0;
    while (a < old->count || b < next->count)
    {
        const live_row_t *row;
        if (b == next->count || (a < old->count && old->rows[a].id < next->rows[b].id))
            row = &old->rows[a++];
        else
        {
            row = &next->rows[b++];
            if (a < old->count && old->rows[a].id == row->id)
            {
                const live_row_t *prior = &old->rows[a++];
                if (liveSameRow(prior, row))
                    continue;
            }
        }
        const user_t *user = usersLookupByIdentifierConst(&ts->store.users, row->id);
        if (user != NULL && user->membership == row->membership)
            authenticationserverFeedChangedLocked(ts, row->id, row->membership, false, false);
    }
}

static void liveReplace(authenticationserver_tstate_t *ts, live_session_t *site, live_window_t replacement)
{
    liveChanges(ts, &site->current, &replacement);
    liveRelease(ts, &site->current);
    site->current = replacement;
}

void authenticationserverLiveDestroy(authenticationserver_tstate_t *ts, authenticationserver_session_t *session)
{
    live_session_t *site = session->live;
    if (site == NULL)
        return;
    liveRelease(ts, &site->input);
    liveRelease(ts, &site->prefix);
    liveRelease(ts, &site->ready);
    liveRelease(ts, &site->current);
    assert(ts->live_bytes >= sizeof(*site));
    ts->live_bytes -= sizeof(*site);
    memoryFree(site);
    session->live = NULL;
}

void authenticationserverLiveDetachLocked(authenticationserver_tstate_t *ts, authenticationserver_session_t *session)
{
    if (session->live == NULL)
        return;
    liveReplace(ts, session->live, (live_window_t) {0});
    authenticationserverLiveDestroy(ts, session);
    authenticationserverFeedChangedLocked(ts, 0, 0, false, false);
}

static uint64_t liveAge(uint64_t now_ms, uint64_t end_ms)
{
    return now_ms > end_ms ? now_ms - end_ms : 0;
}

/* Publish together when all reporting locations have completed an interval.
 * Allow half a grid for stragglers before publishing partial coverage. */
static void liveAdvance(authenticationserver_tstate_t *ts, uint64_t now_ms)
{
    const uint32_t grid      = ts->live_interval_ms;
    const uint32_t grace     = grid / 2U;
    uint64_t       newest    = 0;
    uint32_t       reporting = 0;
    bool           changed   = false;
    for (uint32_t i = 0; i < ts->sessions_count; ++i)
    {
        live_session_t *site = ts->sessions[i]->live;
        if (site == NULL)
            continue;
        if (site->input.end_ms != 0 && liveAge(now_ms, site->input.end_ms) >= grid + grace)
        {
            liveRelease(ts, &site->input);
            site->next_part = 0;
        }
        if (site->prefix.end_ms != 0 && liveAge(now_ms, site->prefix.end_ms) >= grid + grace)
            liveRelease(ts, &site->prefix);
        if (site->rejected_at_ms != 0 && liveAge(now_ms, site->rejected_at_ms) >= 3U * grid)
        {
            site->rejected_at_ms = 0;
            changed              = true;
        }

        const uint64_t end_ms = site->ready.end_ms;
        if (end_ms == 0 || end_ms > now_ms)
            continue;
        if (end_ms <= ts->live_end_ms || liveAge(now_ms, end_ms) >= grid + grace)
        {
            liveRelease(ts, &site->ready);
            continue;
        }
        if (end_ms > newest)
        {
            newest    = end_ms;
            reporting = 0;
        }
        if (end_ms == newest)
            ++reporting;
    }

    /* A reader can see missing coverage before a delayed sweep runs.
     * Publish active IDs again after this gap even if the new values happen
     * to equal the old ones, so a baseline taken in between can recover. */
    const uint64_t age = liveAge(now_ms, ts->live_end_ms);
    if (ts->live_end_ms != 0 && ! ts->live_missing && age >= grid + grace)
    {
        ts->live_missing = true;
        for (uint32_t i = 0; i < ts->sessions_count; ++i)
            if (ts->sessions[i]->live != NULL)
                liveReplace(ts, ts->sessions[i]->live, (live_window_t) {0});
        changed = true;
    }
    if (ts->live_end_ms != 0 && ! ts->live_stale && age >= 3U * grid)
    {
        ts->live_stale = true;
        changed        = true;
    }
    if (newest != 0 && (reporting == ts->live_expected || liveAge(now_ms, newest) >= grace))
    {
        ts->live_end_ms  = newest;
        ts->live_missing = ts->live_stale = false;
        for (uint32_t i = 0; i < ts->sessions_count; ++i)
        {
            live_session_t *site = ts->sessions[i]->live;
            if (site == NULL)
                continue;
            if (site->ready.end_ms == newest)
            {
                liveReplace(ts, site, site->ready);
                site->ready = (live_window_t) {0};
            }
            else
                liveReplace(ts, site, (live_window_t) {0});
        }
        changed = true;
    }

    if (changed)
        authenticationserverFeedChangedLocked(ts, 0, 0, false, false);
}

void authenticationserverLiveTimerCallback(wtimer_t *timer)
{
    tunnel_t *t = weventGetUserdata(timer);
    if (t == NULL)
        return;
    authenticationserver_tstate_t *ts = tunnelGetState(t);
    rwlockWriteLock(&ts->state_lock);
    /* Expiration and stalled subscriptions need a wakeup even when all
     * producers have opted out of live measurements. */
    authenticationserverPolicyTickLocked(ts);
    if (ts->live_expected != 0)
        liveAdvance(ts, authenticationserverAccountingTimeMS(ts));
    rwlockWriteUnlock(&ts->state_lock);
}

static void liveRejectWindow(authenticationserver_tstate_t *ts, live_session_t *site, uint64_t now_ms,
                             bool incompatible)
{
    const bool changed   = site->rejected_at_ms == 0 || incompatible != site->incompatible;
    site->incompatible   = incompatible;
    site->rejected_at_ms = now_ms;
    if (changed)
        authenticationserverFeedChangedLocked(ts, 0, 0, false, false);
}

static const char *liveComplete(authenticationserver_tstate_t *ts, live_session_t *site, uint64_t now_ms)
{
    const uint32_t grid   = ts->live_interval_ms;
    const uint64_t end_ms = site->input.end_ms;
    if (! liveFinalize(ts, &site->input))
        return "invalid-live-window";

    /* A new grid can follow skipped subwindows. A gap or overlap within a
     * grid never yields a complete contribution. */
    const uint64_t start_ms = end_ms - site->duration_ms;
    if (start_ms % grid == 0)
    {
        liveRelease(ts, &site->prefix);
        site->prefix = site->input;
        site->input  = (live_window_t) {0};
    }
    else if (start_ms != site->prefix.end_ms)
    {
        liveRejectWindow(ts, site, now_ms, true);
        return NULL;
    }
    else if (! liveMergePrefix(ts, &site->prefix, &site->input))
        return "live-resource-limit";

    if (end_ms % grid != 0)
        return NULL;
    site->rejected_at_ms = 0;
    if (end_ms == ts->live_end_ms)
    {
        liveReplace(ts, site, site->prefix);
        authenticationserverFeedChangedLocked(ts, 0, 0, false, false);
    }
    else
    {
        liveRelease(ts, &site->ready);
        site->ready = site->prefix;
    }
    site->prefix = (live_window_t) {0};
    liveAdvance(ts, now_ms);
    return NULL;
}

const char *authenticationserverLiveAcceptLocked(authenticationserver_tstate_t  *ts,
                                                 authenticationserver_session_t *session, const live_part_t *part,
                                                 uint64_t now_ms)
{
    if (session->live == NULL)
    {
        if (sizeof(*session->live) > kAuthenticationServerLiveMaxBytes - ts->live_bytes)
            return "live-resource-limit";
        session->live = memoryAllocateZero(sizeof(*session->live));
        ts->live_bytes += sizeof(*session->live);
    }
    live_session_t *site = session->live;
    if (part->seq < site->sequence ||
        (part->seq == site->sequence && (site->next_part == 0 || part->part < site->next_part)))
        return NULL;
    if (part->seq != site->sequence)
    {
        if (part->part != 0)
            return "invalid-live-part";
        liveRelease(ts, &site->input);
        site->sequence     = part->seq;
        site->next_part    = 0;
        site->input.end_ms = part->end_ms;
        site->duration_ms  = part->duration_ms;
        site->elapsed_ms   = part->elapsed_ms;
    }
    if (part->part != site->next_part || part->end_ms != site->input.end_ms || part->duration_ms != site->duration_ms ||
        part->elapsed_ms != site->elapsed_ms)
        return "invalid-live-part";

    const uint32_t grid     = ts->live_interval_ms;
    const bool incompatible = part->duration_ms < kAuthenticationLiveMinIntervalMs || grid % part->duration_ms != 0 ||
                              part->end_ms % part->duration_ms != 0 || 2ULL * part->elapsed_ms < part->duration_ms ||
                              2ULL * part->elapsed_ms > 3ULL * part->duration_ms ||
                              liveAge(part->end_ms, now_ms) > grid / 4U;
    if (incompatible || part->end_ms < ts->live_end_ms || part->end_ms < site->ready.end_ms ||
        liveAge(now_ms, part->end_ms) >= grid + grid / 2U)
    {
        liveRejectWindow(ts, site, now_ms, incompatible);
        liveRelease(ts, &site->input);
        site->next_part = 0;
        return NULL;
    }
    if (! liveReserve(ts, &site->input, site->input.count + part->count))
    {
        liveRelease(ts, &site->input);
        site->next_part = 0;
        return "live-resource-limit";
    }
    if (part->count != 0)
        memoryCopy(site->input.rows + site->input.count, part->rows, part->count * sizeof(*part->rows));
    site->input.count += part->count;
    ++site->next_part;
    if (! part->last)
        return NULL;

    site->next_part   = 0;
    const char *error = liveComplete(ts, site, now_ms);
    liveRelease(ts, &site->input);
    return error;
}

void authenticationserverLiveCoverageLocked(const authenticationserver_tstate_t *ts, uint64_t now_ms,
                                            authenticationserver_live_coverage_t *out)
{
    *out = (authenticationserver_live_coverage_t) {
        .state       = "disabled",
        .duration_ms = ts->live_interval_ms,
        .end_ms      = ts->live_end_ms,
        .age_ms      = ts->live_end_ms != 0 ? liveAge(now_ms, ts->live_end_ms) : 0,
        .expected    = ts->live_expected,
        .disabled    = ts->auth_clients_count - ts->live_expected,
    };
    if (out->expected == 0)
        return;
    const bool recent = out->end_ms != 0 && out->age_ms < out->duration_ms + out->duration_ms / 2U;
    for (uint32_t i = 0; i < ts->sessions_count; ++i)
    {
        const live_session_t *site = ts->sessions[i]->live;
        if (site == NULL)
            continue;
        if (recent && site->current.end_ms == out->end_ms)
            ++out->contributing;
        else if (site->rejected_at_ms != 0 && liveAge(now_ms, site->rejected_at_ms) < 3U * out->duration_ms)
        {
            if (site->incompatible)
                ++out->incompatible;
            else
                ++out->late;
        }
    }
    out->missing = out->expected - out->contributing;
    out->state   = out->missing == 0                      ? "healthy"
                   : out->contributing != 0               ? "partial"
                   : out->age_ms >= 3U * out->duration_ms ? "stale"
                                                          : "missing";
}

void authenticationserverLiveMetricLocked(const authenticationserver_tstate_t *ts, uint64_t id, uint64_t membership,
                                          const authenticationserver_live_coverage_t *coverage,
                                          authenticationserver_live_metric_t         *out)
{
    *out = (authenticationserver_live_metric_t) {0};
    if (coverage->contributing == 0)
        return;
    live_row_t       total = {0};
    const live_row_t key   = {.id = id};
    for (uint32_t i = 0; i < ts->sessions_count; ++i)
    {
        const live_session_t *site = ts->sessions[i]->live;
        if (site == NULL || site->current.end_ms != coverage->end_ms || site->current.count == 0)
            continue;
        const live_row_t *row = bsearch(&key, site->current.rows, site->current.count, sizeof(*row), liveCompareId);
        if (row == NULL || row->membership != membership)
            continue;
        liveAccumulate(&total, row, coverage->duration_ms);
        out->connected_ips += row->ips;
        out->active_connections += row->connections;
        out->unknown_source_connections += row->unknown_sources;
    }
    out->upload_bps   = total.upload;
    out->download_bps = total.download;
}
