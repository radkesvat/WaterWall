#include "AuthenticationServer/api.h"
#include "AuthenticationServer/edit_token.h"

void authenticationserverApiFormatCursor(const uint8_t scope[16], uint64_t revision, uint64_t position, char cursor[65])
{
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < 16; ++i)
    {
        cursor[2 * i]     = hex[scope[i] >> 4];
        cursor[2 * i + 1] = hex[scope[i] & 15];
    }
    int length = snprintf(cursor + 32, 33, "%016" PRIx64 "%016" PRIx64, revision, position);
    assert(length == 32);
    discard length;
}

void authenticationserverApiCursor(const authenticationserver_page_view_t *view, size_t emitted, char cursor[65])
{
    authenticationserverApiFormatCursor(view->instance_id, view->config_revision, view->position + emitted, cursor);
}

static void beginPage(authenticationserver_json_writer_t *w, const authenticationserver_page_view_t *view)
{
    authenticationserverJsonText(w, "{\"config_revision\":");
    authenticationserverJsonU64(w, view->config_revision);
    char token[kAuthenticationServerEditTokenChars + 1];
    authenticationserverEditTokenFormat(view->instance_id, view->config_revision, token);
    authenticationserverJsonText(w, ",\"edit_token\":");
    authenticationserverJsonString(w, token);
    authenticationserverJsonText(w, ",\"stats_revision\":");
    authenticationserverJsonU64(w, view->stats_revision);
    authenticationserverJsonText(w, ",\"accounting_time_ms\":");
    authenticationserverJsonU64(w, view->accounting_time_ms);
    authenticationserverJsonText(w, ",\"total_users\":");
    authenticationserverJsonU64(w, view->total);
    authenticationserverJsonText(w, ",\"users\":[");
}

static void endPage(authenticationserver_json_writer_t *w, const authenticationserver_page_view_t *view, size_t emitted)
{
    authenticationserverJsonText(w, "],\"next_cursor\":");
    if (view->position + emitted == view->total)
        authenticationserverJsonText(w, "null");
    else
    {
        char cursor[65];
        authenticationserverApiCursor(view, emitted, cursor);
        authenticationserverJsonString(w, cursor);
    }
    authenticationserverJsonText(w, "}");
}

void authenticationserverJsonSummary(authenticationserver_json_writer_t *w, const user_public_summary_t *u)
{
#define AUTH_JSON_TEXT(s) authenticationserverJsonText(w, s)
#define NUMBER(key, value)                                                                                             \
    do                                                                                                                 \
    {                                                                                                                  \
        AUTH_JSON_TEXT("\"" key "\":");                                                                                \
        authenticationserverJsonU64(w, value);                                                                         \
    } while (0)
    AUTH_JSON_TEXT("{");
    NUMBER("id", u->id);
    AUTH_JSON_TEXT(",");
    NUMBER("gid", u->gid);
    AUTH_JSON_TEXT(",\"enabled\":");
    AUTH_JSON_TEXT(u->enabled ? "true" : "false");
    AUTH_JSON_TEXT(",\"name_preview\":");
    if (u->name_preview_state == kUserPublicNameInvalidEncoding)
        AUTH_JSON_TEXT("null");
    else
        authenticationserverJsonString(w, u->name_preview);
    AUTH_JSON_TEXT(",\"name_preview_state\":");
    authenticationserverJsonString(w,
                                   u->name_preview_state == kUserPublicNameComplete    ? "complete"
                                   : u->name_preview_state == kUserPublicNameTruncated ? "truncated"
                                                                                       : "invalid_encoding");
    AUTH_JSON_TEXT(",\"traffic_limit\":{");
    NUMBER("u", u->traffic_limit.u);
    AUTH_JSON_TEXT(",");
    NUMBER("d", u->traffic_limit.d);
    AUTH_JSON_TEXT(",");
    NUMBER("total", u->traffic_limit.total);
    AUTH_JSON_TEXT("},\"usage\":{");
    NUMBER("u", u->usage.u);
    AUTH_JSON_TEXT(",");
    NUMBER("d", u->usage.d);
    AUTH_JSON_TEXT("},\"time\":{");
    NUMBER("expire_at_ms", u->expire_at_ms);
    AUTH_JSON_TEXT(",");
    NUMBER("expire_after_first_usage_ms", u->expire_after_first_usage_ms);
    AUTH_JSON_TEXT(",");
    NUMBER("first_usage_at_ms", u->first_usage_at_ms);
    AUTH_JSON_TEXT("}}");
#undef NUMBER
#undef AUTH_JSON_TEXT
}

static void page(authenticationserver_json_writer_t *w, const void *value)
{
    const authenticationserver_page_view_t *view = value;
    beginPage(w, view);
    for (size_t i = 0; i < view->count && ! w->overflow && ! w->timeout; ++i)
    {
        if (i != 0)
            authenticationserverJsonText(w, ",");
        authenticationserverJsonSummary(w, &view->users[i]);
    }
    endPage(w, view, view->count);
}

api_result_t authenticationserverApiListUsers(tunnel_t *t, sbuf_t *message, const node_api_call_context_t *context)
{
    authenticationserver_api_request_t request;
    const char *error = authenticationserverApiParse(message, context, kAuthenticationServerApiListUsers, &request);
    if (error != NULL)
        return authenticationserverApiError(context, error);
    authenticationserver_page_view_t view;
    error =
        authenticationserverCopyPageView(t, &request, context->working_memory_allowance, context->deadline_ms, &view);
    if (error != NULL)
        return authenticationserverApiError(context, error);
    const size_t charge = kAuthenticationServerApiScratchCharge + sizeof(view) + view.count * sizeof(*view.users);
    const size_t cap    = min((size_t) kAuthenticationServerApiBodyCap, context->max_response_body_size);
    authenticationserver_json_writer_t measured = {.capacity = cap, .deadline_ms = context->deadline_ms};
    beginPage(&measured, &view);
    size_t                             emitted = 0, measured_size = 0;
    authenticationserver_json_writer_t empty = measured;
    endPage(&empty, &view, 0);
    buffer_pool_fit_t empty_fit;
    if (! empty.overflow && ! empty.timeout &&
        bufferpoolQueryBestFit(getCurrentWorkerBufferPool(), empty.used, 0, &empty_fit) &&
        charge <= context->working_memory_allowance &&
        empty_fit.allocation_charge <= context->working_memory_allowance - charge)
        measured_size = empty.used;
    for (size_t i = 0; i < view.count; ++i)
    {
        if (i != 0)
            authenticationserverJsonText(&measured, ",");
        authenticationserverJsonSummary(&measured, &view.users[i]);
        authenticationserver_json_writer_t complete = measured;
        endPage(&complete, &view, i + 1);
        buffer_pool_fit_t fit;
        if (complete.overflow || complete.timeout ||
            ! bufferpoolQueryBestFit(getCurrentWorkerBufferPool(), complete.used, 0, &fit) ||
            charge > context->working_memory_allowance ||
            fit.allocation_charge > context->working_memory_allowance - charge)
            break;
        emitted       = i + 1;
        measured_size = complete.used;
    }
    api_result_t result = {.result_code = kApiResultError};
    if ((view.count == 0 && measured_size != 0) || emitted != 0)
    {
        view.count = emitted;
        result     = authenticationserverApiRenderMeasured(context, charge, measured_size, page, &view);
    }
    memoryFree(view.users);
    if (result.buffer == NULL)
        return authenticationserverApiError(
            context, authenticationserverApiExpired(context->deadline_ms) ? "timeout" : "response_too_large");
    return result;
}
