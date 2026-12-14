#include "AuthenticationServer/feed.h"

/* A reader freezes one finite result. Ordinary polling needs only the public
 * identities changed since the preceding watermark. Never keep user pointers,
 * credentials, arbitrary text, worker buffers or producer checkpoints here. */
typedef struct feed_change_s
{
    uint64_t id, membership;
    bool     removed, profile;
} feed_change_t;

typedef struct feed_row_s
{
    authenticationserver_feed_metric_t metric;
    uint32_t                           profile_index; /* One-based, zero means metrics or removal. */
} feed_row_t;

typedef struct feed_read_s
{
    authenticationserver_feed_sample_t sample;
    feed_row_t                        *rows;
    user_public_summary_t             *profiles;
    uint64_t                           serial, opened_ms;
    size_t                             charge, limit, row_bound;
    bool                               completed;
} feed_read_t;

typedef struct authenticationserver_feed_s
{
    feed_change_t history[kAuthenticationServerFeedHistory];
    feed_read_t   reads[kAuthenticationServerFeedReaders];
    size_t        retained, readers;
    uint64_t      watermark, serial, expired, refused, gaps;
    uint8_t       scope[8], key[32];
    char          lineage[33];
} authenticationserver_feed_t;

static void feedRelease(authenticationserver_feed_t *feed, feed_read_t *read)
{
    memoryFree(read->rows);
    memoryFree(read->profiles);
    if (read->serial != 0)
    {
        assert(feed->retained >= read->charge && feed->readers != 0);
        feed->retained -= read->charge;
        --feed->readers;
    }
    *read = (feed_read_t) {0};
}

void authenticationserverFeedDestroy(authenticationserver_tstate_t *ts)
{
    authenticationserver_feed_t *feed = ts->feed;
    if (feed == NULL)
        return;
    for (size_t i = 0; i < ARRAY_SIZE(feed->reads); ++i)
        feedRelease(feed, &feed->reads[i]);
    memorySecureZero(feed->key, sizeof(feed->key));
    memoryFree(feed);
    ts->feed = NULL;
}

void authenticationserverFeedChangedLocked(authenticationserver_tstate_t *ts, uint64_t id, uint64_t membership,
                                           bool removed, bool profile)
{
    authenticationserver_feed_t *feed = ts->feed;
    if (feed == NULL)
        return; /* No cursor issued yet. The first baseline observes current state. */
    if (UNLIKELY(feed->watermark == UINT64_MAX))
    {
        authenticationserverFeedDestroy(ts);
        return;
    }
    feed->history[feed->watermark % kAuthenticationServerFeedHistory] =
        (feed_change_t) {.id = id, .membership = membership, .removed = removed, .profile = profile};
    ++feed->watermark;
}

/* Authenticated cursor fields prevent a damaged/mixed part from silently
 * advancing the reader. A cursor is never permission to access this target.
 * The key is private to one target, process, lineage and feed projection. */
static bool feedTokenPrefix(const authenticationserver_feed_t *feed, uint64_t serial, uint64_t position,
                            uint8_t prefix[16])
{
    const uint64_t fields[2] = {serial, position};
    memoryCopy(prefix, feed->scope, sizeof(feed->scope));
    return wCryptoBlake2s(prefix + 8, 8, feed->key, sizeof(feed->key), (const uint8_t *) fields, sizeof(fields)) ==
           kWCryptoOk;
}

static const char *feedOpen(authenticationserver_tstate_t *ts, const authenticationserver_api_request_t *request)
{
    authenticationserver_feed_t *feed = ts->feed;
    if (feed != NULL && memcmp(feed->lineage, ts->lineage, sizeof(ts->lineage)) != 0)
    {
        authenticationserverFeedDestroy(ts);
        feed = NULL;
    }
    if (feed == NULL)
    {
        if (request->has_cursor)
            return "changed_identity";
        feed = memoryCalloc(1, sizeof(*feed));
        if (! secureRandomBytes(feed->scope, sizeof(feed->scope)) || ! secureRandomBytes(feed->key, sizeof(feed->key)))
        {
            memorySecureZero(feed->key, sizeof(feed->key));
            memoryFree(feed);
            return "busy";
        }
        memoryCopy(feed->lineage, ts->lineage, sizeof(ts->lineage));
        ts->feed = feed;
    }
    if (request->has_cursor)
    {
        if (memcmp(request->instance_id, feed->scope, sizeof(feed->scope)) != 0)
            return "changed_identity";
        uint8_t prefix[16];
        if (! feedTokenPrefix(feed, request->revision, request->position, prefix))
            return "busy";
        if (! wCryptoEqual(prefix, request->instance_id, sizeof(prefix)) ||
            request->continuation != (request->revision != 0))
            return "invalid_cursor";
    }
    return NULL;
}

static void feedExpire(authenticationserver_feed_t *feed, uint64_t now_ms)
{
    for (size_t i = 0; i < ARRAY_SIZE(feed->reads); ++i)
    {
        feed_read_t *read = &feed->reads[i];
        if (read->serial != 0 && now_ms >= read->opened_ms &&
            now_ms - read->opened_ms >= kAuthenticationServerFeedLeaseMs)
        {
            feedRelease(feed, read);
            ++feed->expired;
        }
    }
}

/* Normal fast polling must not fill the lease budget with completed reads.
 * Reclaim oldest terminal reads first. A repeated token then gets expired_read. */
static bool feedReserve(authenticationserver_feed_t *feed, size_t charge, bool need_slot)
{
    while (charge > kAuthenticationServerFeedBytes - feed->retained ||
           (need_slot && feed->readers == ARRAY_SIZE(feed->reads)))
    {
        feed_read_t *oldest = NULL;
        for (size_t i = 0; i < ARRAY_SIZE(feed->reads); ++i)
        {
            feed_read_t *read = &feed->reads[i];
            if (read->completed && (oldest == NULL || read->serial < oldest->serial))
                oldest = read;
        }
        if (oldest == NULL)
            return false;
        feedRelease(feed, oldest);
        ++feed->expired;
    }
    return true;
}

static int feedCompare(const void *lhs, const void *rhs)
{
    const feed_change_t *a = lhs, *b = rhs;
    if (a->id != b->id)
        return a->id < b->id ? -1 : 1;
    return (a->membership > b->membership) - (a->membership < b->membership);
}

/* Retain a removal even when a later membership has the same ID. A profile
 * edit followed by usage must still result in a complete replacement. */
static size_t feedCoalesce(feed_change_t *changes, size_t count, size_t *profiles)
{
    qsort(changes, count, sizeof(*changes), feedCompare);
    size_t unique = 0;
    *profiles     = 0;
    for (size_t i = 0; i < count;)
    {
        feed_change_t change = changes[i++];
        while (i < count && feedCompare(&change, &changes[i]) == 0)
        {
            change.removed |= changes[i].removed;
            change.profile |= changes[i].profile;
            ++i;
        }
        if (change.id == 0)
            continue;
        if (! change.removed && change.profile)
            ++*profiles;
        changes[unique++] = change;
    }
    return unique;
}

/* Each bound includes quotes, separators and worst-case numeric widths.
 * Escaped previews add at most six bytes per source byte. */
enum
{
    kFeedHeaderBytes   = 1152,
    kFeedMetricBytes   = 512,
    kFeedProfileBytes  = 1088,
    kFeedEnvelopeBytes = 512
};

static const char *feedFill(authenticationserver_tstate_t *ts, feed_read_t *read, const feed_change_t *changes,
                            uint64_t deadline_ms)
{
    authenticationserver_feed_sample_t *sample   = &read->sample;
    size_t                              profiles = 0;
    read->row_bound                              = kFeedMetricBytes;
    for (size_t i = 0; i < sample->total; ++i)
    {
        if (authenticationserverApiExpired(deadline_ms))
            return "timeout";
        feed_row_t                         *row    = &read->rows[i];
        authenticationserver_feed_metric_t *metric = &row->metric;
        user_public_summary_t               current;
        const user_public_summary_t        *user = &current;
        if (! sample->delta)
        {
            if (i % USER_PUBLIC_PAGE_MAX == 0)
            {
                const size_t         limit = min((size_t) USER_PUBLIC_PAGE_MAX, sample->total - i);
                size_t               copied, total;
                user_public_result_t result =
                    usersCopyPublicPage(&ts->store.users, i, limit, deadline_ms, read->profiles + i, &copied, &total);
                if (result != kUserPublicOk)
                    return authenticationserverApiPublicError(result);
                if (copied != limit || total != sample->total)
                    return "busy";
            }
            user               = &read->profiles[i];
            row->profile_index = (uint32_t) (i + 1);
        }
        else
        {
            const feed_change_t *change = &changes[i];
            metric->id                  = change->id;
            metric->membership          = change->membership;
            metric->removed             = change->removed;
            if (change->removed)
                continue;
            user_public_result_t result = usersCopyPublicSummaryByIdentifier(
                &ts->store.users, change->id, change->profile, deadline_ms, &current);
            if (result == kUserPublicNotFound || (result == kUserPublicOk && current.membership != change->membership))
            {
                metric->removed = true;
                continue;
            }
            if (result != kUserPublicOk)
                return authenticationserverApiPublicError(result);
            if (change->profile)
            {
                read->profiles[profiles++] = current;
                row->profile_index         = (uint32_t) profiles;
            }
        }
        if (row->profile_index != 0)
            read->row_bound = max(read->row_bound, kFeedProfileBytes + 6 * user->name_preview_length);
        metric->id         = user->id;
        metric->membership = user->membership;
        metric->usage      = user->usage;
        metric->eligible   = userPublicSummaryEligible(user, sample->wall_ms, sample->accounting_ms);
        if (sample->coverage.contributing != 0)
            authenticationserverLiveMetricLocked(
                ts, metric->id, metric->membership, &sample->coverage, &metric->activity);
    }
    return NULL;
}

static const char *feedCapture(authenticationserver_tstate_t *ts, const authenticationserver_api_request_t *request,
                               uint64_t deadline_ms, feed_read_t *read)
{
    authenticationserver_feed_t        *feed   = ts->feed;
    authenticationserver_feed_sample_t *sample = &read->sample;
    sample->delta                              = request->has_cursor;
    sample->watermark                          = feed->watermark;
    sample->wall_ms                            = getTimeOfDayMS();
    sample->accounting_ms                      = authenticationserverAccountingTimeMS(ts);
    authenticationserverLiveCoverageLocked(ts, sample->accounting_ms, &sample->coverage);
    size_t         profiles = 0, scratch = 0;
    feed_change_t *changes = NULL;
    if (! sample->delta)
    {
        user_public_result_t result = usersTryCount(&ts->store.users, deadline_ms, &sample->total);
        if (result != kUserPublicOk)
            return authenticationserverApiPublicError(result);
        if (sample->total > kAuthenticationServerFeedHistory)
            return "resource_limit";
        profiles = sample->total;
    }
    else
    {
        if (request->position > sample->watermark)
            return "invalid_cursor";
        uint64_t pending = sample->watermark - request->position;
        if (pending > kAuthenticationServerFeedHistory)
        {
            ++feed->gaps;
            return "resync_required";
        }
        if (pending != 0)
        {
            scratch = (size_t) pending * sizeof(*changes);
            /* Reserve the copied event range and sorting overlap. */
            if (! feedReserve(feed, 2 * scratch, false))
                return "busy";
            changes = memoryAllocate(scratch);
            for (size_t i = 0; i < (size_t) pending; ++i)
                changes[i] = feed->history[(request->position + i) % kAuthenticationServerFeedHistory];
            sample->total = feedCoalesce(changes, (size_t) pending, &profiles);
        }
    }
    const char *error = NULL;
    read->charge      = sample->total * sizeof(*read->rows) + profiles * sizeof(*read->profiles);
    if (authenticationserverApiExpired(deadline_ms))
        error = "timeout";
    else if (! feedReserve(feed, scratch + read->charge, false))
        error = "busy";
    else
    {
        if (sample->total != 0)
            read->rows = memoryCalloc(sample->total, sizeof(*read->rows));
        if (profiles != 0)
            read->profiles = memoryAllocate(profiles * sizeof(*read->profiles));
        error = feedFill(ts, read, changes, deadline_ms);
    }
    memoryFree(changes);
    return error;
}

static size_t feedPageCharge(size_t count)
{
    return kAuthenticationServerApiScratchCharge + sizeof(authenticationserver_feed_page_t) +
           count * sizeof(authenticationserver_feed_item_t);
}

/* Freeze part boundaries on first use, so a replay cannot skip or duplicate
 * a row if the next gateway has a different limit or pool geometry. */
static bool feedPartFits(const feed_read_t *read, size_t count, const node_api_call_context_t *context)
{
    const size_t      body   = kFeedHeaderBytes + count * read->row_bound;
    const size_t      charge = feedPageCharge(count);
    buffer_pool_fit_t fit;
    return body <= kAuthenticationServerApiBodyCap &&
           2 * body + kFeedEnvelopeBytes <= context->max_response_body_size &&
           charge <= context->working_memory_allowance &&
           bufferpoolQueryBestFit(getCurrentWorkerBufferPool(), body, 0, &fit) &&
           fit.allocation_charge <= context->working_memory_allowance - charge;
}

static const char *feedPart(authenticationserver_feed_t *feed, feed_read_t *read, size_t part,
                            const node_api_call_context_t *context, authenticationserver_feed_page_t *page)
{
    const size_t offset = part * read->limit;
    const size_t count  = min(read->limit, read->sample.total - offset);
    if (! feedPartFits(read, count, context))
        return "response_too_large";
    if (authenticationserverApiExpired(context->deadline_ms))
        return "timeout";
    page->sample      = read->sample;
    page->count       = count;
    page->part        = part + 1;
    page->final       = offset + count == read->sample.total;
    uint64_t serial   = page->final ? 0 : read->serial;
    uint64_t position = page->final ? read->sample.watermark : page->part;
    uint8_t  prefix[16];
    if (! feedTokenPrefix(feed, serial, position, prefix))
        return "busy";
    authenticationserverApiFormatCursor(prefix, serial, position, page->token);
    if (count != 0)
        page->items = memoryCalloc(count, sizeof(*page->items));
    for (size_t i = 0; i < count; ++i)
    {
        const feed_row_t *row = &read->rows[offset + i];
        page->items[i].metric = row->metric;
        if (row->profile_index != 0)
            page->items[i].summary = read->profiles[row->profile_index - 1];
    }
    if (page->final)
        read->completed = true;
    return NULL;
}

static const char *feedReadLocked(authenticationserver_tstate_t *ts, const authenticationserver_api_request_t *request,
                                  const node_api_call_context_t *context, authenticationserver_feed_page_t *page)
{
    const char *error = feedOpen(ts, request);
    if (error != NULL)
        return error;
    authenticationserver_feed_t *feed   = ts->feed;
    const uint64_t               now_ms = nodeApiNowMs();
    feedExpire(feed, now_ms);
    if (request->continuation)
    {
        for (size_t i = 0; i < ARRAY_SIZE(feed->reads); ++i)
        {
            feed_read_t *read = &feed->reads[i];
            if (read->serial != request->revision)
                continue;
            if (request->position == 0 || request->position > (read->sample.total - 1) / read->limit)
                return "invalid_cursor";
            return feedPart(feed, read, (size_t) request->position, context, page);
        }
        return "expired_read";
    }

    feed_read_t capture = {.opened_ms = now_ms};
    error               = feedCapture(ts, request, context->deadline_ms, &capture);
    if (error != NULL)
    {
        feedRelease(feed, &capture);
        return error;
    }
    capture.limit = min(request->limit, capture.sample.total);
    while (capture.limit > 1 && ! feedPartFits(&capture, capture.limit, context))
        --capture.limit;
    feed_read_t *read = &capture;
    if (capture.limit < capture.sample.total)
    {
        if (! feedReserve(feed, capture.charge, true) || feed->serial == UINT64_MAX)
        {
            feedRelease(feed, &capture);
            return "busy";
        }
        size_t slot = 0;
        while (feed->reads[slot].serial != 0)
            ++slot;
        read         = &feed->reads[slot];
        *read        = capture;
        read->serial = ++feed->serial;
        ++feed->readers;
        feed->retained += read->charge;
    }
    read->sample.readers  = feed->readers;
    read->sample.retained = feed->retained;
    read->sample.refused  = feed->refused;
    read->sample.expired  = feed->expired;
    read->sample.gaps     = feed->gaps;
    error                 = feedPart(feed, read, 0, context, page);
    if (error != NULL || read == &capture)
        feedRelease(feed, read);
    return error;
}

const char *authenticationserverFeedPage(authenticationserver_tstate_t            *ts,
                                         const authenticationserver_api_request_t *request,
                                         const node_api_call_context_t *context, authenticationserver_feed_page_t *page)
{
    *page = (authenticationserver_feed_page_t) {0};
    if (context->max_response_body_size < kAuthenticationServerFeedMinEnvelope ||
        context->working_memory_allowance < feedPageCharge(0))
        return "response_too_large";
    if (authenticationserverApiExpired(context->deadline_ms))
        return "timeout";
    if (! rwlockTryWriteLock(&ts->state_lock))
        return "busy";
    const char *error = feedReadLocked(ts, request, context, page);
    if (error != NULL && ts->feed != NULL && strcmp(error, "busy") == 0)
        ++ts->feed->refused;
    rwlockWriteUnlock(&ts->state_lock);
    return error;
}
