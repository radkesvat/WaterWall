#pragma once

#include "base/internal_types/list.h"
#include "objects/user.h"

/* Runtime owns the slot. Its address stays fixed across a move, so a queued
 * membership never retains a pointer into a replaceable users_t. The stats
 * lock protects the local flags and counters. Acquire the tracker mutex last,
 * after the cache, collection, user and stats locks. */
struct user_activity_s
{
    user_activity_tracker_t *tracker;
    user_live_sample_t       sample;
    struct list_head         dirty_link, live_link;
    bool                     dirty, live;
};

void userActivityRelease(user_activity_t *activity);
void userActivityEnqueue(user_activity_t *activity, bool dirty, bool live);
void userActivityOccupancyLocked(user_runtime_stat_t *runtime);

static inline void userActivityMarkLocked(user_activity_t *activity, bool dirty, bool live)
{
    dirty &= ! activity->dirty;
    live &= ! activity->live;
    if (dirty || live)
        userActivityEnqueue(activity, dirty, live);
}
