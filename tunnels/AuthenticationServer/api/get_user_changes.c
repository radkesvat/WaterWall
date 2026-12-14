#include "AuthenticationServer/feed.h"

static void feedCoverage(authenticationserver_json_writer_t *w, const authenticationserver_live_coverage_t *c)
{
    authenticationserverJsonText(w, "{\"state\":");
    authenticationserverJsonString(w, c->state);
    authenticationserverJsonText(w, ",\"end_ms\":");
    if (c->end_ms == 0)
        authenticationserverJsonText(w, "null");
    else
        authenticationserverJsonU64(w, c->end_ms);
    authenticationserverJsonText(w, ",\"age_ms\":");
    if (c->end_ms == 0)
        authenticationserverJsonText(w, "null");
    else
        authenticationserverJsonU64(w, c->age_ms);
    authenticationserverJsonText(w, ",\"duration_ms\":");
    authenticationserverJsonU64(w, c->duration_ms);
    authenticationserverJsonText(w, ",\"expected\":");
    authenticationserverJsonU64(w, c->expected);
    authenticationserverJsonText(w, ",\"contributing\":");
    authenticationserverJsonU64(w, c->contributing);
    authenticationserverJsonText(w, ",\"missing\":");
    authenticationserverJsonU64(w, c->missing);
    authenticationserverJsonText(w, ",\"late\":");
    authenticationserverJsonU64(w, c->late);
    authenticationserverJsonText(w, ",\"incompatible\":");
    authenticationserverJsonU64(w, c->incompatible);
    authenticationserverJsonText(w, ",\"disabled\":");
    authenticationserverJsonU64(w, c->disabled);
    authenticationserverJsonText(w, "}");
}

static void feedActivity(authenticationserver_json_writer_t *w, const authenticationserver_live_metric_t *metric)
{
    authenticationserverJsonText(w, "{\"upload_bytes_per_second\":");
    authenticationserverJsonU64(w, metric->upload_bps);
    authenticationserverJsonText(w, ",\"download_bytes_per_second\":");
    authenticationserverJsonU64(w, metric->download_bps);
    authenticationserverJsonText(w, ",\"connected_ips\":");
    authenticationserverJsonU64(w, metric->connected_ips);
    authenticationserverJsonText(w, ",\"active_connections\":");
    authenticationserverJsonU64(w, metric->active_connections);
    authenticationserverJsonText(w, ",\"unknown_source_connections\":");
    authenticationserverJsonU64(w, metric->unknown_source_connections);
    authenticationserverJsonText(w, "}");
}

static void feedItem(authenticationserver_json_writer_t *w, const authenticationserver_feed_item_t *item,
                     bool available)
{
    const authenticationserver_feed_metric_t *m = &item->metric;
    authenticationserverJsonText(w, "{\"kind\":");
    authenticationserverJsonString(w, m->removed ? "remove" : item->summary.id != 0 ? "replace" : "metrics");
    authenticationserverJsonText(w, ",\"id\":");
    authenticationserverJsonU64(w, m->id);
    authenticationserverJsonText(w, ",\"membership\":");
    authenticationserverJsonU64(w, m->membership);
    if (! m->removed)
    {
        authenticationserverJsonText(w, ",\"eligible\":");
        authenticationserverJsonText(w, m->eligible ? "true" : "false");
        authenticationserverJsonText(w, ",\"usage\":{\"u\":");
        authenticationserverJsonU64(w, m->usage.u);
        authenticationserverJsonText(w, ",\"d\":");
        authenticationserverJsonU64(w, m->usage.d);
        authenticationserverJsonText(w, "},\"activity\":");
        if (available)
            feedActivity(w, &m->activity);
        else
            authenticationserverJsonText(w, "null");
        if (item->summary.id != 0)
        {
            authenticationserverJsonText(w, ",\"summary\":");
            authenticationserverJsonSummary(w, &item->summary);
        }
    }
    authenticationserverJsonText(w, "}");
}

static void feedRender(authenticationserver_json_writer_t *w, const void *value)
{
    const authenticationserver_feed_page_t   *page   = value;
    const authenticationserver_feed_sample_t *sample = &page->sample;
    authenticationserverJsonText(w, "{\"mode\":");
    authenticationserverJsonString(w, sample->delta ? "delta" : "baseline");
    authenticationserverJsonText(w, ",\"watermark\":");
    authenticationserverJsonU64(w, sample->watermark);
    authenticationserverJsonText(w, ",\"part\":");
    authenticationserverJsonU64(w, page->part);
    authenticationserverJsonText(w, ",\"total\":");
    authenticationserverJsonU64(w, sample->total);
    authenticationserverJsonText(w, ",\"server_time_ms\":");
    authenticationserverJsonU64(w, sample->wall_ms);
    authenticationserverJsonText(w, ",\"accounting_time_ms\":");
    authenticationserverJsonU64(w, sample->accounting_ms);
    authenticationserverJsonText(w, ",\"coverage\":");
    feedCoverage(w, &sample->coverage);
    authenticationserverJsonText(w, ",\"readers\":{\"active\":");
    authenticationserverJsonU64(w, sample->readers);
    authenticationserverJsonText(w, ",\"bytes\":");
    authenticationserverJsonU64(w, sample->retained);
    authenticationserverJsonText(w, ",\"expired\":");
    authenticationserverJsonU64(w, sample->expired);
    authenticationserverJsonText(w, ",\"refused\":");
    authenticationserverJsonU64(w, sample->refused);
    authenticationserverJsonText(w, ",\"gaps\":");
    authenticationserverJsonU64(w, sample->gaps);
    authenticationserverJsonText(w, "},\"changes\":[");
    for (size_t i = 0; i < page->count && ! w->timeout && ! w->overflow; ++i)
    {
        if (i != 0)
            authenticationserverJsonText(w, ",");
        feedItem(w, &page->items[i], sample->coverage.contributing != 0);
    }
    authenticationserverJsonText(
        w, page->final ? "],\"continuation\":null,\"cursor\":" : "],\"cursor\":null,\"continuation\":");
    authenticationserverJsonString(w, page->token);
    authenticationserverJsonText(w, "}");
}

api_result_t authenticationserverApiGetUserChanges(tunnel_t *t, sbuf_t *message, const node_api_call_context_t *context)
{
    authenticationserver_api_request_t request;
    const char                        *error =
        authenticationserverApiParse(message, context, kAuthenticationServerApiGetUserChanges, &request);
    if (error != NULL)
        return authenticationserverApiError(context, error);
    authenticationserver_feed_page_t page;
    error = authenticationserverFeedPage(tunnelGetState(t), &request, context, &page);
    if (error != NULL)
        return authenticationserverApiError(context, error);
    const size_t charge = kAuthenticationServerApiScratchCharge + sizeof(page) + page.count * sizeof(*page.items);
    api_result_t result =
        authenticationserverApiRender(context, kAuthenticationServerApiBodyCap, charge, feedRender, &page);
    memoryFree(page.items);
    if (result.buffer == NULL)
        return authenticationserverApiError(
            context, authenticationserverApiExpired(context->deadline_ms) ? "timeout" : "response_too_large");
    return result;
}
