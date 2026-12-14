#pragma once

#include "api.h"
#include "live.h"

enum
{
    kAuthenticationServerFeedHistory     = 131072,
    kAuthenticationServerFeedLeaseMs     = 30000,
    kAuthenticationServerFeedReaders     = 128,
    kAuthenticationServerFeedBytes       = 128U * 1024U * 1024U,
    kAuthenticationServerFeedMinEnvelope = 8192
};

typedef struct authenticationserver_feed_sample_s
{
    authenticationserver_live_coverage_t coverage;
    uint64_t                             wall_ms, accounting_ms, watermark;
    uint64_t                             expired, refused, gaps;
    size_t                               readers, retained, total;
    bool                                 delta;
} authenticationserver_feed_sample_t;

typedef struct authenticationserver_feed_metric_s
{
    uint64_t                           id, membership;
    user_ud_t                          usage;
    authenticationserver_live_metric_t activity;
    bool                               removed, eligible;
} authenticationserver_feed_metric_t;

typedef struct authenticationserver_feed_item_s
{
    authenticationserver_feed_metric_t metric;
    user_public_summary_t              summary; /* A zero ID marks an abbreviated update. */
} authenticationserver_feed_item_t;

typedef struct authenticationserver_feed_page_s
{
    authenticationserver_feed_sample_t sample;
    authenticationserver_feed_item_t  *items;
    size_t                             count, part;
    bool                               final;
    char                               token[65];
} authenticationserver_feed_page_t;

/* A successful page owns items. The caller frees them after rendering. */
const char *authenticationserverFeedPage(authenticationserver_tstate_t            *ts,
                                         const authenticationserver_api_request_t *request,
                                         const node_api_call_context_t            *context,
                                         authenticationserver_feed_page_t         *page);
