#pragma once

#include "structure.h"

enum
{
    kAuthenticationServerFeedPageLimit = 256,
    kAuthenticationServerApiRequestCap = 4096,
    kAuthenticationServerApiBodyCap    = 256 * 1024,
    /* Includes bounded renderer/call stack and scalar snapshots. Parser storage
     * is charged separately, and is gone before snapshots are allocated. */
    kAuthenticationServerApiScratchCharge = 2048
};

typedef enum authenticationserver_api_kind_e
{
    kAuthenticationServerApiStatus,
    kAuthenticationServerApiGetUser,
    kAuthenticationServerApiListUsers,
    kAuthenticationServerApiGetUserChanges,
    kAuthenticationServerApiConditionalId
} authenticationserver_api_kind_t;

typedef struct authenticationserver_api_request_s
{
    uint64_t id, revision, position;
    uint8_t  instance_id[16];
    size_t   limit;
    bool     include_sync;
    bool     has_cursor;
    bool     continuation;
} authenticationserver_api_request_t;

typedef struct authenticationserver_commit_budget_s
{
    size_t retained;  /* Owned preparation still live when reserving the ACK. */
    size_t required;  /* Minimum scratch needed by the typed commit. */
    size_t allowance; /* Output, including required scratch. */
} authenticationserver_commit_budget_t;

typedef struct authenticationserver_user_view_s
{
    uint64_t             config_revision, stats_revision, accounting_time_ms;
    uint8_t              instance_id[16];
    user_public_detail_t user;
    char                *password;
} authenticationserver_user_view_t;

typedef struct authenticationserver_page_view_s
{
    uint64_t               config_revision, stats_revision, accounting_time_ms;
    uint8_t                instance_id[16];
    size_t                 position, count, total;
    user_public_summary_t *users;
} authenticationserver_page_view_t;

typedef struct authenticationserver_json_writer_s
{
    char    *output;
    size_t   used, capacity;
    uint64_t deadline_ms;
    bool     overflow, timeout;
    bool     clock_checked;
    size_t   checked_at;
} authenticationserver_json_writer_t;

typedef void (*authenticationserver_api_render_fn)(authenticationserver_json_writer_t *, const void *);

bool        authenticationserverRegisterApi(tunnel_t *t);
bool        authenticationserverApiExpired(uint64_t deadline_ms);
const char *authenticationserverApiParse(sbuf_t *message, const node_api_call_context_t *context,
                                         authenticationserver_api_kind_t     kind,
                                         authenticationserver_api_request_t *request);
const char *authenticationserverApiPublicError(user_public_result_t result);
const char *authenticationserverCopyUserView(tunnel_t *t, uint64_t id, bool include_password, size_t allowance,
                                             uint64_t deadline_ms, authenticationserver_user_view_t *view);
const char *authenticationserverCopyPageView(tunnel_t *t, const authenticationserver_api_request_t *request,
                                             size_t allowance, uint64_t deadline_ms,
                                             authenticationserver_page_view_t *view);

void authenticationserverJsonText(authenticationserver_json_writer_t *writer, const char *text);
void authenticationserverJsonString(authenticationserver_json_writer_t *writer, const char *text);
void authenticationserverJsonU64(authenticationserver_json_writer_t *writer, uint64_t value);
void authenticationserverJsonSummary(authenticationserver_json_writer_t *writer, const user_public_summary_t *summary);
void authenticationserverJsonDetail(authenticationserver_json_writer_t *writer, const user_public_detail_t *user,
                                    const char *password);
void authenticationserverApiCursor(const authenticationserver_page_view_t *view, size_t emitted, char cursor[65]);
void authenticationserverApiFormatCursor(const uint8_t scope[16], uint64_t revision, uint64_t position,
                                         char cursor[65]);
api_result_t authenticationserverApiError(const node_api_call_context_t *context, const char *code);
api_result_t authenticationserverApiRender(const node_api_call_context_t *context, size_t body_cap,
                                           size_t retained_charge, authenticationserver_api_render_fn render,
                                           const void *view);

api_result_t authenticationserverApiStatus(tunnel_t *, sbuf_t *, const node_api_call_context_t *);
api_result_t authenticationserverApiGetUser(tunnel_t *, sbuf_t *, const node_api_call_context_t *);
api_result_t authenticationserverApiGetUserWithPassword(tunnel_t *, sbuf_t *, const node_api_call_context_t *);
api_result_t authenticationserverApiListUsers(tunnel_t *, sbuf_t *, const node_api_call_context_t *);
api_result_t authenticationserverApiGetUserChanges(tunnel_t *, sbuf_t *, const node_api_call_context_t *);
api_result_t authenticationserverApiUpdateUser(tunnel_t *, sbuf_t *, const node_api_call_context_t *);
api_result_t authenticationserverApiCreateUser(tunnel_t *, sbuf_t *, const node_api_call_context_t *);
api_result_t authenticationserverApiChangeUserPassword(tunnel_t *, sbuf_t *, const node_api_call_context_t *);
api_result_t authenticationserverApiDeleteUser(tunnel_t *, sbuf_t *, const node_api_call_context_t *);
api_result_t authenticationserverApiResetUserTraffic(tunnel_t *, sbuf_t *, const node_api_call_context_t *);

bool         authenticationserverApiUnsignedDecimal(const char *text, uint64_t *value);
void         authenticationserverWipeJsonStrings(cJSON *json);
const char  *authenticationserverApiReserveAck(const node_api_call_context_t *context, size_t capacity,
                                               authenticationserver_commit_budget_t *budget, sbuf_t **ack);
const char  *authenticationserverApiPrepareAck(sbuf_t *buffer, size_t capacity, uint64_t deadline, uint64_t id,
                                               const uint8_t instance[16], uint64_t revision);
api_result_t authenticationserverApiRenderMeasured(const node_api_call_context_t *context, size_t retained_charge,
                                                   size_t measured, authenticationserver_api_render_fn render,
                                                   const void *view);

bool authenticationserverApiCursorDecode(const char *text, authenticationserver_api_request_t *request);
