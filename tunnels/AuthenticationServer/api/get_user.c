#include "AuthenticationServer/api.h"
#include "AuthenticationServer/edit_token.h"

void authenticationserverJsonDetail(authenticationserver_json_writer_t *w, const user_public_detail_t *u,
                                    const char *password)
{
#define AUTH_JSON_TEXT(s) authenticationserverJsonText(w, s)
#define NUMBER(key, value)                                                                                             \
    do                                                                                                                 \
    {                                                                                                                  \
        AUTH_JSON_TEXT("\"" key "\":");                                                                                \
        authenticationserverJsonU64(w, value);                                                                         \
    } while (0)
#define STRING(key, value)                                                                                             \
    do                                                                                                                 \
    {                                                                                                                  \
        AUTH_JSON_TEXT("\"" key "\":");                                                                                \
        authenticationserverJsonString(w, value);                                                                      \
    } while (0)
    AUTH_JSON_TEXT("{");
    NUMBER("id", u->id);
    AUTH_JSON_TEXT(",");
    NUMBER("gid", u->gid);
    AUTH_JSON_TEXT(",\"enabled\":");
    AUTH_JSON_TEXT(u->enabled ? "true" : "false");
    AUTH_JSON_TEXT(",");
    STRING("name", u->name);
    if (password != NULL)
    {
        AUTH_JSON_TEXT(",");
        STRING("password", password);
    }
    AUTH_JSON_TEXT(",");
    STRING("email", u->email);
    AUTH_JSON_TEXT(",");
    STRING("notes", u->notes);
    AUTH_JSON_TEXT(",");
    STRING("wireguard_allowed_ips", u->wireguard_allowed_ips);
    AUTH_JSON_TEXT(",");
    NUMBER("record_stat_interval_ms", u->record_stat_interval_ms);
    AUTH_JSON_TEXT(",\"limit\":{\"traffic\":{");
    NUMBER("u", u->limit.traffic.u);
    AUTH_JSON_TEXT(",");
    NUMBER("d", u->limit.traffic.d);
    AUTH_JSON_TEXT(",");
    NUMBER("total", u->limit.traffic.total);
    AUTH_JSON_TEXT("},\"bandwidth\":{");
    NUMBER("u", u->limit.bandwidth.u);
    AUTH_JSON_TEXT(",");
    NUMBER("d", u->limit.bandwidth.d);
    AUTH_JSON_TEXT("},");
    NUMBER("ips", u->limit.ips);
    AUTH_JSON_TEXT(",");
    NUMBER("devices", u->limit.devices);
    AUTH_JSON_TEXT(",");
    NUMBER("cons_in", u->limit.cons_in);
    AUTH_JSON_TEXT(",");
    NUMBER("cons_out", u->limit.cons_out);
    AUTH_JSON_TEXT("},\"time\":{");
    NUMBER("created_at_ms", u->timeinfo.created_at_ms);
    AUTH_JSON_TEXT(",");
    NUMBER("expire_at_ms", u->timeinfo.expire_at_ms);
    AUTH_JSON_TEXT(",");
    NUMBER("expire_after_first_usage_ms", u->timeinfo.expire_after_first_usage_ms);
    AUTH_JSON_TEXT(",");
    NUMBER("first_usage_at_ms", u->timeinfo.first_usage_at_ms);
    AUTH_JSON_TEXT("},\"usage\":{");
    NUMBER("u", u->usage.u);
    AUTH_JSON_TEXT(",");
    NUMBER("d", u->usage.d);
    AUTH_JSON_TEXT("}}");
#undef STRING
#undef NUMBER
#undef AUTH_JSON_TEXT
}

static void detail(authenticationserver_json_writer_t *w, const void *value)
{
    const authenticationserver_user_view_t *view = value;
    char                                    token[kAuthenticationServerEditTokenChars + 1];
    authenticationserverEditTokenFormat(view->instance_id, view->config_revision, token);
    authenticationserverJsonText(w, "{\"config_revision\":");
    authenticationserverJsonU64(w, view->config_revision);
    authenticationserverJsonText(w, ",\"edit_token\":");
    authenticationserverJsonString(w, token);
    authenticationserverJsonText(w, ",\"stats_revision\":");
    authenticationserverJsonU64(w, view->stats_revision);
    authenticationserverJsonText(w, ",\"accounting_time_ms\":");
    authenticationserverJsonU64(w, view->accounting_time_ms);
    authenticationserverJsonText(w, ",\"user\":");
    authenticationserverJsonDetail(w, &view->user, view->password);
    authenticationserverJsonText(w, "}");
}

static api_result_t getUser(tunnel_t *t, sbuf_t *message, const node_api_call_context_t *context, bool include_password)
{
    authenticationserver_api_request_t request;
    const char *error = authenticationserverApiParse(message, context, kAuthenticationServerApiGetUser, &request);
    if (error != NULL)
        return authenticationserverApiError(context, error);
    authenticationserver_user_view_t view;
    error = authenticationserverCopyUserView(
        t, request.id, include_password, context->working_memory_allowance, context->deadline_ms, &view);
    if (error != NULL)
        return authenticationserverApiError(context, error);
    api_result_t result = authenticationserverApiRender(context,
                                                        kAuthenticationServerApiBodyCap,
                                                        kAuthenticationServerApiScratchCharge + sizeof(view) +
                                                            view.user.owned_string_bytes,
                                                        detail,
                                                        &view);
    userDetailDestroy(&view.user, &view.password);
    if (result.buffer == NULL)
        return authenticationserverApiError(
            context, authenticationserverApiExpired(context->deadline_ms) ? "timeout" : "record_too_large");
    return result;
}

api_result_t authenticationserverApiGetUser(tunnel_t *t, sbuf_t *message, const node_api_call_context_t *context)
{
    return getUser(t, message, context, false);
}

api_result_t authenticationserverApiGetUserWithPassword(tunnel_t *t, sbuf_t *message,
                                                        const node_api_call_context_t *context)
{
    return getUser(t, message, context, true);
}
