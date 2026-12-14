#include "objects/user_activity.h"

/* One slot per installed user, one link per job. Once a user is queued,
 * subsequent packets update only its own counters under stats ownership.
 * Worker 0 cuts the entire window under the exclusive cache lock. */
struct user_activity_tracker_s
{
    wmutex_t         lock;
    struct list_head dirty, live;
    size_t           live_count;
};

user_activity_tracker_t *userActivityTrackerCreate(void)
{
    user_activity_tracker_t *tracker = memoryAllocateZero(sizeof(*tracker));
    if (! mutexTryInit(&tracker->lock))
    {
        memoryFree(tracker);
        return NULL;
    }
    list_init(&tracker->dirty);
    list_init(&tracker->live);
    return tracker;
}

void userActivityTrackerDestroy(user_activity_tracker_t *tracker)
{
    if (tracker == NULL)
        return;
    assert(list_empty(&tracker->dirty) && list_empty(&tracker->live) && tracker->live_count == 0);
    mutexDestroy(&tracker->lock);
    memoryFree(tracker);
}

void userActivityEnqueue(user_activity_t *activity, bool dirty, bool live)
{
    user_activity_tracker_t *tracker = activity->tracker;
    mutexLock(&tracker->lock);
    if (dirty)
    {
        list_add_tail(&activity->dirty_link, &tracker->dirty);
        activity->dirty = true;
    }
    if (live)
    {
        list_add_tail(&activity->live_link, &tracker->live);
        activity->live = true;
        ++tracker->live_count;
    }
    mutexUnlock(&tracker->lock);
}

void userActivityOccupancyLocked(user_runtime_stat_t *runtime)
{
    user_activity_t *activity = runtime->activity;
    if (activity == NULL)
        return;
    activity->sample.ips             = runtime->ip_usage_count;
    activity->sample.connections     = runtime->active_cons_out;
    activity->sample.unknown_sources = runtime->unknown_sources;
    if (runtime->active_cons_out != 0)
        userActivityMarkLocked(activity, false, true);
}

void userActivityAttach(user_activity_tracker_t *tracker, user_t *user)
{
    assert(tracker != NULL && user->id != 0);
    user_runtime_stat_t *runtime = &user->runtime;
    if (runtime->activity != NULL)
    {
        assert(runtime->activity->tracker == tracker && runtime->activity->sample.id == user->id &&
               runtime->activity->sample.membership == user->membership);
        return;
    }
    user_activity_t *activity   = memoryAllocateZero(sizeof(*activity));
    runtime->activity           = activity;
    activity->tracker           = tracker;
    activity->sample.id         = user->id;
    activity->sample.membership = user->membership;
    userActivityOccupancyLocked(runtime);
    if (runtime->unsent.u != 0 || runtime->unsent.d != 0 ||
        (user->client_time.observed && ! user->client_time.observation_acked))
        userActivityMarkLocked(activity, true, false);
}

void userActivityRelease(user_activity_t *activity)
{
    if (activity == NULL)
        return;
    if (activity->dirty || activity->live)
    {
        /* Retired table destruction can overlap first marks in the new table. */
        user_activity_tracker_t *tracker = activity->tracker;
        mutexLock(&tracker->lock);
        if (activity->dirty)
            list_del(&activity->dirty_link);
        if (activity->live)
        {
            list_del(&activity->live_link);
            --tracker->live_count;
        }
        mutexUnlock(&tracker->lock);
    }
    memoryFree(activity);
}

size_t userActivityTakeDirty(user_activity_tracker_t *tracker, user_activity_key_t *keys, size_t limit)
{
    size_t count = 0;
    while (count < limit && ! list_empty(&tracker->dirty))
    {
        user_activity_t *activity = list_first_entry(&tracker->dirty, user_activity_t, dirty_link);
        keys[count++]             = (user_activity_key_t) {activity->sample.id, activity->sample.membership};
        list_del(&activity->dirty_link);
        activity->dirty = false;
    }
    return count;
}

bool userActivityTakeLive(user_activity_tracker_t *tracker, user_live_sample_t **samples, size_t *count, size_t limit)
{
    *samples = NULL;
    *count   = 0;
    size_t     bytes = 0;
    const bool fits =
        tracker->live_count <= limit && memoryTryComputeArraySize(tracker->live_count, sizeof(**samples), &bytes);
    if (fits && bytes != 0)
        *samples = memoryAllocate(bytes);

    struct list_head *item = tracker->live.next;
    while (item != &tracker->live)
    {
        user_activity_t *activity  = list_entry(item, user_activity_t, live_link);
        item                       = item->next;
        user_live_sample_t *sample = &activity->sample;
        if (fits && (sample->raw.u != 0 || sample->raw.d != 0 || sample->connections != 0))
            (*samples)[(*count)++] = *sample;
        sample->raw = (user_ud_t) {0};
        if (sample->connections == 0)
        {
            list_del(&activity->live_link);
            activity->live = false;
            --tracker->live_count;
        }
    }
    return fits;
}
