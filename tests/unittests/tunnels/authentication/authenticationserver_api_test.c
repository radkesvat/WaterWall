#include "fixtures/user_runtime.h"
/* CTest: waterwall.authenticationserver_api_unit
 * Direct registered provider: strict bodies, scoped password visibility, exact IDs,
 * bounded pagination/cursors, budgets, corrupt records and side-effect freedom.
 * Contention/lifecycle and real transport transactions have separate fixtures. */
#include "AuthenticationServer/api.h"
#include "AuthenticationServer/edit_token.h"
#include "AuthenticationServer/feed.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "loggers/network_logger.h"

static bool        count_clock, advance_clock;
static unsigned    clock_reads;
static uint64_t    feed_clock_offset_ms;
unsigned long long __real_getHRTimeUs(void);
unsigned long long __wrap_getHRTimeUs(void);
unsigned long long __wrap_getHRTimeUs(void)
{
    if (! count_clock)
        return __real_getHRTimeUs() + 1000ULL * feed_clock_offset_ms;
    ++clock_reads;
    return 1000000ULL + (advance_clock ? clock_reads * 1000ULL : 0);
}

static void renderClockGranularity(void)
{
    char value[4097], output[sizeof(value) + 2];
    memset(value, 'x', sizeof(value) - 1);
    value[sizeof(value) - 1]                  = 0;
    authenticationserver_json_writer_t writer = {
        .output = output, .capacity = sizeof(output), .deadline_ms = UINT64_MAX};
    clock_reads = 0;
    count_clock = true;
    authenticationserverJsonString(&writer, value);
    count_clock = false;
    twfRequire(! writer.timeout && ! writer.overflow && writer.used == 4098 && clock_reads <= 18,
               "string renderer sampled time for individual bytes");
    writer = (authenticationserver_json_writer_t) {.output = output, .capacity = sizeof(output), .deadline_ms = 1004};
    clock_reads = 0;
    count_clock = advance_clock = true;
    authenticationserverJsonString(&writer, value);
    count_clock = advance_clock = false;
    twfRequire(writer.timeout && writer.used <= 768, "render ignored mid-span timeout");
}

static twf_worker_env_t        env;
static tunnel_t               *server;
static size_t                  last_body_size;
static node_api_call_context_t context;

static cJSON *callBytes(const char *operation, const char *body, size_t length, const char *expected_error)
{
    const node_api_operation_t *descriptor = nodeApiFind(server, operation);
    twfRequire(descriptor != NULL, "missing descriptor");
    sbuf_t *input = bufferpoolGetBestFit(env.pool, (uint32_t) length, 0);
    memoryCopy(sbufGetMutablePtr(input), body, length);
    sbufSetLength(input, (uint32_t) length);
    context.operation   = operation;
    api_result_t result = descriptor->handler(server, input, &context);
    twfRequire(result.buffer != NULL, "missing bounded response body");
    last_body_size   = sbufGetLength(result.buffer);
    const char *raw  = (const char *) sbufGetRawPtr(result.buffer);
    char       *text = memoryAllocate(last_body_size + 1);
    memoryCopy(text, raw, last_body_size);
    text[last_body_size] = '\0';
    if (expected_error != NULL || strcmp(operation, "get-user-with-password") != 0)
        twfRequire(strstr(text, "CREDENTIAL_SENTINEL") == NULL && strstr(text, "password") == NULL,
                   "traffic-user password leaked in response");
    static const char *secrets[] = {"PRODUCER_SENTINEL",
                                    "SESSION_SENTINEL",
                                    "PRIVATE_PATH_SENTINEL",
                                    "sha224_pass",
                                    "sha256_pass",
                                    "uuid_pass",
                                    "wireguard_publickey",
                                    "client_time",
                                    "runtime"};
    for (size_t i = 0; i < sizeof(secrets) / sizeof(*secrets); ++i)
        twfRequire(strstr(text, secrets[i]) == NULL, "private state leaked in response");
    cJSON *json = cJSON_Parse(text);
    memoryFree(text);
    bufferpoolReuseBuffer(env.pool, result.buffer);
    twfRequire(cJSON_IsObject(json), "response was not a JSON object");
    if (expected_error != NULL)
    {
        const cJSON *code = cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(json, "error"), "code");
        twfRequire(result.result_code == kApiResultError && cJSON_IsString(code) &&
                       strcmp(code->valuestring, expected_error) == 0,
                   "wrong operation failure");
    }
    else
        twfRequire(result.result_code == kApiResultOk && cJSON_GetObjectItemCaseSensitive(json, "error") == NULL,
                   "expected successful operation");
    return json;
}

static cJSON *call(const char *operation, const char *body, const char *error)
{
    return callBytes(operation, body, strlen(body), error);
}

static void expectError(const char *operation, const char *body, const char *error)
{
    cJSON_Delete(call(operation, body, error));
}

static const cJSON *field(const cJSON *object, const char *name)
{
    const cJSON *value = cJSON_GetObjectItemCaseSensitive(object, name);
    twfRequire(value != NULL, "missing public field");
    return value;
}

static void expectString(const cJSON *object, const char *name, const char *expected)
{
    const cJSON *value = field(object, name);
    twfRequire(cJSON_IsString(value) && strcmp(value->valuestring, expected) == 0, "incorrect public string");
}

static void add(uint64_t id)
{
    user_t source;
    char   password[80];
    snprintf(password, sizeof(password), "CREDENTIAL_SENTINEL:\"\\\n\t\342\202\254-%" PRIu64, id);
    twfRequire(userCreate(&source, password), "user setup failed");
    source.id = id;
    if (id == UINT64_MAX)
    {
        source.gid     = 7;
        source.enabled = false;
        memoryFree(source.name);
        source.name                = stringDuplicate("Alice\"\n\t\\\001\342\202\254");
        source.export_strings.name = userMeasureExportString(source.name);
        memoryFree(source.email);
        source.email                = stringDuplicate("alice@example.invalid");
        source.export_strings.email = userMeasureExportString(source.email);
        memoryFree(source.notes);
        source.notes                = stringDuplicate("public notes");
        source.export_strings.notes = userMeasureExportString(source.notes);
        twfRequire(userSetWireGuardAllowedIps(&source, "10.0.0.0/24"), "routing setup failed");
        source.limit    = (user_limit_t) {.traffic   = {11, 12, UINT64_MAX},
                                          .bandwidth = {13, 14},
                                          .ips       = 15,
                                          .devices   = 16,
                                          .cons_in   = 17,
                                          .cons_out  = 18};
        source.timeinfo = (user_time_info_t) {
            .created_at_ms = 19, .expire_at_ms = 20, .expire_after_first_usage_ms = 21, .first_usage_at_ms = 22};
        source.stats.traffic           = (user_ud_t) {23, 24};
        source.record_stat_interval_ms = 25;
    }
    authenticationserver_tstate_t *ts = tunnelGetState(server);
    twfRequire(usersAddUser(&ts->store.users, &source), "could not add fixture user");
    userDestroy(&source);
}

static void parsing(void)
{
    static const char *invalid[] = {"",
                                    "[]",
                                    "null",
                                    "{} trailing",
                                    "{\"x\":1}",
                                    "{\"id\":\"1\",\"id\":\"2\"}",
                                    "{\"id\":\"0\"}",
                                    "{\"id\":\"01\"}",
                                    "{\"id\":\"+1\"}",
                                    "{\"id\":\" 1\"}",
                                    "{\"id\":\"1.0\"}",
                                    "{\"id\":\"18446744073709551616\"}",
                                    "{\"id\":1}",
                                    "{\"id\":true}",
                                    "{\"id\":null}",
                                    "{\"id\":\"1\\u0000suffix\"}",
                                    "{\"id\":\"1\",\"\\u0069d\":\"1\"}",
                                    "{\"id\":[[[\"1\"]]]}",
                                    "{\"id\":\"\300\200\"}"};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i)
        expectError("get-user", invalid[i], "invalid_request");
    expectError("status", "{\"include_accounting\":true}", "invalid_request");
    expectError("status", "{\"include_sync\":1}", "invalid_request");
    expectError("list-users", "{\"limit\":0}", "invalid_request");
    expectError("list-users", "{\"limit\":101}", "invalid_request");
    expectError("list-users", "{\"limit\":1.5}", "invalid_request");
    expectError("list-users", "{\"limit\":1e0}", "invalid_request");
    expectError("list-users", "{\"limit\":true}", "invalid_request");
    expectError("list-users", "{\"cursor\":null}", "invalid_cursor");
    expectError("list-users", "{\"cursor\":\"\"}", "invalid_cursor");
    char oversized[4098];
    memset(oversized, ' ', sizeof(oversized));
    oversized[0] = '{';
    oversized[1] = '}';
    cJSON_Delete(callBytes("status", oversized, sizeof(oversized), "invalid_request"));
    static const char nul[] = "{}\0{}";
    cJSON_Delete(callBytes("status", nul, sizeof(nul) - 1, "invalid_request"));
    context.deadline_ms = nodeApiNowMs();
    expectError("status", "{}", "timeout");
    context.deadline_ms = UINT64_MAX;
}

static void detail(void)
{
    expectError("get-user", "{\"id\":\"999\"}", "not_found");
    cJSON       *body = call("get-user", "{\"id\":\"18446744073709551615\"}", NULL);
    const cJSON *u    = field(body, "user");
    expectString(u, "id", "18446744073709551615");
    expectString(u, "gid", "7");
    twfRequire(cJSON_IsFalse(field(u, "enabled")), "enabled was not Boolean");
    expectString(u, "name", "Alice\"\n\t\\\001\342\202\254");
    expectString(u, "email", "alice@example.invalid");
    expectString(u, "notes", "public notes");
    expectString(u, "wireguard_allowed_ips", "10.0.0.0/24");
    expectString(u, "record_stat_interval_ms", "25");
    const cJSON *limit = field(u, "limit"), *traffic = field(limit, "traffic"), *bandwidth = field(limit, "bandwidth");
    expectString(traffic, "u", "11");
    expectString(traffic, "d", "12");
    expectString(traffic, "total", "18446744073709551615");
    expectString(bandwidth, "u", "13");
    expectString(bandwidth, "d", "14");
    expectString(limit, "ips", "15");
    expectString(limit, "devices", "16");
    expectString(limit, "cons_in", "17");
    expectString(limit, "cons_out", "18");
    const cJSON *time = field(u, "time"), *usage = field(u, "usage");
    expectString(time, "created_at_ms", "19");
    expectString(time, "expire_at_ms", "20");
    expectString(time, "expire_after_first_usage_ms", "21");
    expectString(time, "first_usage_at_ms", "22");
    expectString(usage, "u", "23");
    expectString(usage, "d", "24");
    expectString(body, "config_revision", "84");
    expectString(body, "stats_revision", "1902");
    cJSON_Delete(body);
    body = call("get-user", "{\"id\":\"9007199254740993\"}", NULL);
    u    = field(body, "user");
    expectString(u, "id", "9007199254740993");
    expectString(u, "notes", "");
    expectString(field(field(u, "limit"), "traffic"), "total", "0");
    expectString(field(u, "time"), "first_usage_at_ms", "0");
    expectString(u, "record_stat_interval_ms", "120000");
    cJSON_Delete(body);
}

static void passwordDetail(void)
{
    const char *request = "{\"id\":\"18446744073709551615\"}";
    expectError("get-user", "{\"id\":\"18446744073709551615\",\"include_password\":true}", "invalid_request");
    expectError("get-user-with-password", "{}", "invalid_request");
    expectError("get-user-with-password", "{\"id\":\"999\"}", "not_found");
    cJSON       *public_view = call("get-user", request, NULL);
    const size_t public_size = last_body_size;
    cJSON       *privileged  = call("get-user-with-password", request, NULL);
    cJSON       *user        = cJSON_GetObjectItemCaseSensitive(privileged, "user");
    expectString(user, "password", "CREDENTIAL_SENTINEL:\"\\\n\t\342\202\254-18446744073709551615");
    cJSON_DeleteItemFromObjectCaseSensitive(user, "password");
    twfRequire(cJSON_Compare(user, field(public_view, "user"), true), "privileged read changed other user fields");
    expectString(privileged, "edit_token", field(public_view, "edit_token")->valuestring);
    cJSON_Delete(privileged);
    cJSON_Delete(public_view);
    size_t saved_limit             = context.max_response_body_size;
    context.max_response_body_size = public_size;
    expectError("get-user-with-password", request, "record_too_large");
    context.max_response_body_size = saved_limit;
}

static void editTokenCodec(void)
{
    uint8_t identity[16];
    for (size_t i = 0; i < sizeof(identity); ++i)
        identity[i] = (uint8_t) i;
    char token[kAuthenticationServerEditTokenChars + 1];
    authenticationserverEditTokenFormat(identity, 84, token);
    twfRequire(strcmp(token, "000102030405060708090a0b0c0d0e0f0000000000000054") == 0, "noncanonical edit token");
    uint8_t  decoded[16];
    uint64_t revision = 0;
    twfRequire(authenticationserverEditTokenParse(token, decoded, &revision) && revision == 84 &&
                   memcmp(identity, decoded, sizeof(identity)) == 0,
               "edit token failed exact round trip");
    authenticationserverEditTokenFormat(identity, UINT64_MAX, token);
    twfRequire(strcmp(token + 32, "ffffffffffffffff") == 0 &&
                   authenticationserverEditTokenParse(token, decoded, &revision) && revision == UINT64_MAX,
               "edit token lost maximum revision");
    authenticationserverEditTokenFormat(identity, 0, token);
    twfRequire(authenticationserverEditTokenParse(token, decoded, &revision) && revision == 0,
               "edit token lost zero revision");
    static const char *invalid[] = {"",
                                    "000102030405060708090a0b0c0d0e0f000000000000005",
                                    "000102030405060708090a0b0c0d0e0f00000000000000540",
                                    "000102030405060708090a0b0c0d0e0F0000000000000054",
                                    "000102030405060708090a0b0c0d0e0f000000000000005G",
                                    " 00102030405060708090a0b0c0d0e0f0000000000000054"};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i)
    {
        memset(decoded, 0xa5, sizeof(decoded));
        revision = 123;
        twfRequire(! authenticationserverEditTokenParse(invalid[i], decoded, &revision) && revision == 123,
                   "accepted malformed edit token or changed failed revision");
        for (size_t j = 0; j < sizeof(decoded); ++j)
            twfRequire(decoded[j] == 0xa5, "failed edit token changed instance identity");
    }
}

static void expectReadTokens(const char *expected)
{
    static const char *operations[] = {"status", "get-user", "list-users"};
    static const char *requests[]   = {"{}", "{\"id\":\"9007199254740993\"}", "{}"};
    for (size_t i = 0; i < sizeof(operations) / sizeof(*operations); ++i)
    {
        cJSON *body = call(operations[i], requests[i], NULL);
        expectString(body, "edit_token", expected);
        cJSON_Delete(body);
    }
}

static void editTokens(void)
{
    authenticationserver_tstate_t *ts = tunnelGetState(server);
    char                           expected[kAuthenticationServerEditTokenChars + 1];
    authenticationserverEditTokenFormat(ts->api_instance_id, ts->store.config_revision, expected);
    expectReadTokens(expected);

    authenticationserver_status_t      status;
    authenticationserver_user_view_t   user;
    authenticationserver_page_view_t   page;
    authenticationserver_api_request_t request = {.limit = 1};
    twfRequire(authenticationserverStatusSnapshot(server, 0, &status) == kAuthenticationServerStatusOk &&
                   authenticationserverCopyUserView(server, UINT64_C(9007199254740993), false, 1024 * 1024, 0, &user) ==
                       NULL &&
                   authenticationserverCopyPageView(server, &request, 1024 * 1024, 0, &page) == NULL,
               "owned edit token snapshots failed");
    rwlockWriteLock(&ts->state_lock);
    userAddTraffic(usersLookupByIdentifier(&ts->store.users, UINT64_C(9007199254740993)), 1, 2);
    authenticationserverBumpStatsRevision(server);
    rwlockWriteUnlock(&ts->state_lock);
    expectReadTokens(expected);

    rwlockWriteLock(&ts->state_lock);
    user_config_patch_t patch = {.mask = kUserConfigEnabled, .enabled = true};
    twfRequire(authenticationserverPatchConfigAndBumpRevision(server, UINT64_C(9007199254740993), &patch) ==
                   kUsersUpdateResultOk,
               "same-value configuration transaction failed");
    rwlockWriteUnlock(&ts->state_lock);
    char changed[kAuthenticationServerEditTokenChars + 1];
    authenticationserverEditTokenFormat(ts->api_instance_id, ts->store.config_revision, changed);
    twfRequire(strcmp(expected, changed) != 0, "same-value edit preserved edit token");
    expectReadTokens(changed);

    /* Stand in for a recreated server with a repeated revision. Existing owned
     * snapshots must retain the identity and revision copied before unlocking. */
    rwlockWriteLock(&ts->state_lock);
    ts->api_instance_id[0] ^= 1;
    rwlockWriteUnlock(&ts->state_lock);
    char recreated[kAuthenticationServerEditTokenChars + 1];
    authenticationserverEditTokenFormat(ts->api_instance_id, ts->store.config_revision, recreated);
    twfRequire(strcmp(changed, recreated) != 0, "recreated instance reused edit token");
    expectReadTokens(recreated);
    char owned[kAuthenticationServerEditTokenChars + 1];
    authenticationserverEditTokenFormat(status.instance_id, status.config_revision, owned);
    twfRequire(strcmp(expected, owned) == 0, "status retained live edit-token state");
    authenticationserverEditTokenFormat(user.instance_id, user.config_revision, owned);
    twfRequire(strcmp(expected, owned) == 0, "detail retained live edit-token state");
    authenticationserverEditTokenFormat(page.instance_id, page.config_revision, owned);
    twfRequire(strcmp(expected, owned) == 0, "page retained live edit-token state");
    userPublicDetailDestroy(&user.user);
    memoryFree(page.users);
}

static void continuation(char out[160], const char *cursor, size_t limit)
{
    int length = snprintf(out, 160, "{\"cursor\":\"%s\",\"limit\":%zu}", cursor, limit);
    twfRequire(length > 0 && length < 160, "request overflow");
}

static void pagination(void)
{
    uint64_t ids[127];
    size_t   seen             = 0;
    char     request[160]     = "{\"limit\":1}";
    char     first_cursor[65] = {0};
    for (;;)
    {
        cJSON *body = call("list-users", request, NULL);
        expectString(body, "total_users", "127");
        const cJSON *users = field(body, "users");
        twfRequire(cJSON_IsArray(users) && cJSON_GetArraySize(users) > 0, "zero-progress page");
        const cJSON *entry;
        cJSON_ArrayForEach(entry, users)
        {
            const cJSON *id    = field(entry, "id");
            uint64_t     value = strtoull(id->valuestring, NULL, 10);
            for (size_t i = 0; i < seen; ++i)
                twfRequire(ids[i] != value, "duplicate account in traversal");
            twfRequire(seen < 127, "too many listed accounts");
            ids[seen++] = value;
            twfRequire(cJSON_GetObjectItemCaseSensitive(entry, "email") == NULL &&
                           cJSON_GetObjectItemCaseSensitive(entry, "notes") == NULL &&
                           cJSON_GetObjectItemCaseSensitive(entry, "limit") == NULL,
                       "detail leaked into summary");
        }
        const cJSON *cursor = field(body, "next_cursor");
        if (cJSON_IsNull(cursor))
        {
            cJSON_Delete(body);
            break;
        }
        twfRequire(cJSON_IsString(cursor) && strlen(cursor->valuestring) == 64, "noncanonical cursor");
        if (first_cursor[0] == '\0')
            memoryCopy(first_cursor, cursor->valuestring, 65);
        continuation(request, cursor->valuestring, seen == 1 ? 50 : 100);
        cJSON_Delete(body);
    }
    twfRequire(seen == 127, "omitted accounts");
    cJSON *body = call("list-users", "{}", NULL);
    twfRequire(cJSON_GetArraySize(field(body, "users")) == 50, "default page size changed");
    cJSON_Delete(body);
    body = call("list-users", "{\"limit\":100}", NULL);
    twfRequire(cJSON_GetArraySize(field(body, "users")) == 100, "maximum page size changed");
    cJSON_Delete(body);
    continuation(request, first_cursor, 1);
    authenticationserver_tstate_t *ts = tunnelGetState(server);
    rwlockWriteLock(&ts->state_lock);
    user_config_patch_t patch = {.mask = kUserConfigEnabled, .enabled = true};
    twfRequire(authenticationserverPatchConfigAndBumpRevision(server, 9007199254740993ULL, &patch) ==
                   kUsersUpdateResultOk,
               "configuration transaction failed");
    rwlockWriteUnlock(&ts->state_lock);
    expectError("list-users", request, "stale_cursor");
    body = call("list-users", "{\"limit\":1}", NULL);
    char cursor[65];
    memoryCopy(cursor, field(body, "next_cursor")->valuestring, 65);
    cJSON_Delete(body);
    /* A canonical position equal to the collection count is terminal. */
    char end[65];
    memoryCopy(end, cursor, 65);
    snprintf(end + 48, 17, "%016x", 127);
    continuation(request, end, 100);
    body = call("list-users", request, NULL);
    twfRequire(cJSON_GetArraySize(field(body, "users")) == 0 && cJSON_IsNull(field(body, "next_cursor")),
               "bad terminal page");
    cJSON_Delete(body);
    memset(end + 48, 'f', 16);
    continuation(request, end, 1);
    expectError("list-users", request, "invalid_cursor");
    cursor[0] = cursor[0] == 'a' ? 'b' : 'a';
    continuation(request, cursor, 1);
    expectError("list-users", request, "stale_cursor");
    cursor[0] = 'A';
    continuation(request, cursor, 1);
    expectError("list-users", request, "invalid_cursor");
}

static void budgetsAndRecords(void)
{
    authenticationserver_tstate_t *ts       = tunnelGetState(server);
    cJSON                         *body     = call("list-users", "{\"limit\":1}", NULL);
    size_t                         one_size = last_body_size;
    cJSON_Delete(body);
    buffer_pool_fit_t fit;
    twfRequire(bufferpoolQueryBestFit(env.pool, one_size, 0, &fit), "fit query failed");
    size_t allowance                 = context.working_memory_allowance;
    context.working_memory_allowance = kAuthenticationServerApiScratchCharge +
                                       sizeof(authenticationserver_page_view_t) + sizeof(user_public_summary_t) +
                                       fit.allocation_charge;
    body = call("list-users", "{\"limit\":100}", NULL);
    twfRequire(cJSON_GetArraySize(field(body, "users")) >= 1 && cJSON_IsString(field(body, "next_cursor")),
               "budget lost progress");
    cJSON_Delete(body);
    context.working_memory_allowance = allowance;
    context.max_response_body_size   = 100;
    expectError("list-users", "{}", "response_too_large");
    expectError("get-user", "{\"id\":\"18446744073709551615\"}", "record_too_large");
    context.max_response_body_size = kAuthenticationServerApiBodyCap;
    char *huge                     = memoryAllocate(kAuthenticationServerApiBodyCap + 2);
    memset(huge, 'x', kAuthenticationServerApiBodyCap + 1);
    huge[kAuthenticationServerApiBodyCap + 1] = '\0';
    user_config_patch_t patch = {.mask = kUserConfigNotes | kUserConfigName, .notes = huge, .name = huge};
    rwlockWriteLock(&ts->state_lock);
    twfRequire(authenticationserverPatchConfigAndBumpRevision(server, UINT64_MAX, &patch) == kUsersUpdateResultOk,
               "large config failed");
    rwlockWriteUnlock(&ts->state_lock);
    memoryFree(huge);
    expectError("get-user", "{\"id\":\"18446744073709551615\"}", "record_too_large");
    body               = call("list-users", "{\"limit\":1}", NULL);
    const cJSON *entry = cJSON_GetArrayItem(field(body, "users"), 0);
    expectString(entry, "name_preview_state", "truncated");
    twfRequire(strlen(field(entry, "name_preview")->valuestring) == 256, "preview bound wrong");
    cJSON_Delete(body);
    char *escaped = memoryAllocate(65537);
    memset(escaped, 1, 65536);
    escaped[65536] = '\0';
    patch = (user_config_patch_t) {.mask = kUserConfigName | kUserConfigNotes, .name = "short", .notes = escaped};
    rwlockWriteLock(&ts->state_lock);
    twfRequire(authenticationserverPatchConfigAndBumpRevision(server, UINT64_MAX, &patch) == kUsersUpdateResultOk,
               "escaped configuration setup failed");
    rwlockWriteUnlock(&ts->state_lock);
    memoryFree(escaped);
    expectError("get-user", "{\"id\":\"18446744073709551615\"}", "record_too_large");
    cJSON_Delete(call("list-users", "{\"limit\":1}", NULL));
    patch = (user_config_patch_t) {.mask = kUserConfigName | kUserConfigNotes, .name = "\355\240\200", .notes = ""};
    rwlockWriteLock(&ts->state_lock);
    /* Bypass server admission only to exercise defensive reads of generic
     * objects whose stored text cannot be exported. */
    twfRequire(usersPatchConfigByIdentifier(&ts->store.users, UINT64_MAX, &patch) == kUsersUpdateResultOk,
               "malformed config setup failed");
    rwlockWriteUnlock(&ts->state_lock);
    expectError("get-user", "{\"id\":\"18446744073709551615\"}", "invalid_record_encoding");
    body  = call("list-users", "{\"limit\":1}", NULL);
    entry = cJSON_GetArrayItem(field(body, "users"), 0);
    expectString(entry, "name_preview_state", "invalid_encoding");
    twfRequire(cJSON_IsNull(field(entry, "name_preview")), "malformed prefix was emitted");
    cJSON_Delete(body);
}

static void readOnly(void)
{
    authenticationserver_tstate_t *ts     = tunnelGetState(server);
    uint64_t                       config = ts->store.config_revision, stats = ts->store.stats_revision;
    user_t                        *user = usersLookupByIdentifier(&ts->store.users, UINT64_MAX);
    user_stat_t                    before;
    userGetStats(user, &before);
    user_time_info_t time_before;
    userGetTimeInfo(user, &time_before);
    for (unsigned i = 0; i < 5; ++i)
    {
        cJSON *body = call("status", "{}", NULL);
        expectString(body, "user_count", "127");
        expectString(field(body, "primary_save"), "last_result", "not_attempted");
        twfRequire(cJSON_IsNull(field(field(body, "primary_save"), "last_attempt_age_ms")), "fabricated save history");
        cJSON_Delete(body);
        cJSON_Delete(call("list-users", "{}", NULL));
        cJSON_Delete(call("get-user", "{\"id\":\"9007199254740993\"}", NULL));
    }
    user_stat_t after;
    userGetStats(user, &after);
    user_time_info_t time_after;
    userGetTimeInfo(user, &time_after);
    twfRequire(config == ts->store.config_revision && stats == ts->store.stats_revision &&
                   memcmp(&before, &after, sizeof(before)) == 0 &&
                   memcmp(&time_before, &time_after, sizeof(time_before)) == 0,
               "query changed accounting/configuration");
}

static void feedRequest(char request[160], const char *name, const cJSON *body)
{
    const cJSON *token = field(body, name);
    twfRequire(cJSON_IsString(token) && strlen(token->valuestring) == 64, "missing opaque feed token");
    int n = snprintf(request, 160, "{\"%s\":\"%s\"}", name, token->valuestring);
    twfRequire(n > 0 && n < 160, "feed request overflow");
}

static void feedAdd(authenticationserver_tstate_t *ts, uint64_t membership)
{
    user_t user;
    twfRequire(userCreate(&user, "CREDENTIAL_SENTINEL-Bob"), "feed user setup failed");
    user.id         = 42;
    user.membership = membership;
    twfRequire(usersAddUser(&ts->store.users, &user), "feed insertion failed");
    authenticationserverFeedChangedLocked(ts, user.id, membership, false, true);
    userDestroy(&user);
}

static void feedTest(void)
{
    const char                    *op = "get-user-changes";
    authenticationserver_tstate_t *ts = tunnelGetState(server);
    expectError(op, "{\"cursor\":\"\"}", "invalid_cursor");
    expectError(op, "{\"continuation\":null}", "invalid_cursor");
    expectError(op, "{\"limit\":1.0}", "invalid_request");
    expectError(op, "{\"limit\":257}", "invalid_request");
    expectError(op, "{\"limit\":1,\"\\u006cimit\":2}", "invalid_request");
    const size_t envelope          = context.max_response_body_size;
    context.max_response_body_size = 4096;
    expectError(op, "{}", "response_too_large");
    context.max_response_body_size = envelope;

    /* Alice is on the first part. Another account on the final part changes
     * after the cut. Neither the edit nor Bob's creation can leak into it. */
    rwlockWriteLock(&ts->state_lock);
    user_config_patch_t rename = {.mask = kUserConfigName, .name = "Alice"};
    twfRequire(usersPatchConfigByIdentifier(&ts->store.users, UINT64_MAX, &rename) == kUsersUpdateResultOk,
               "baseline fixture rename failed");
    rwlockWriteUnlock(&ts->state_lock);
    cJSON *first = call(op, "{\"limit\":100}", NULL);
    expectString(first, "mode", "baseline");
    expectString(first, "part", "1");
    expectString(first, "total", "127");
    const cJSON *alice = cJSON_GetArrayItem(field(first, "changes"), 0);
    expectString(alice, "id", "18446744073709551615");
    expectString(alice, "kind", "replace");
    expectString(field(alice, "summary"), "name_preview", "Alice");
    twfRequire(cJSON_IsFalse(field(alice, "eligible")) && cJSON_IsNull(field(alice, "activity")) &&
                   cJSON_IsNull(field(first, "cursor")) &&
                   cJSON_GetObjectItemCaseSensitive(first, "edit_token") == NULL,
               "baseline disclosed authority or invented activity");
    expectString(field(first, "coverage"), "state", "disabled");
    char next[160], cursor[160], bad[160];
    feedRequest(next, "continuation", first);
    snprintf(bad, sizeof(bad), "{\"cursor\":\"%s\"}", field(first, "continuation")->valuestring);
    expectError(op, bad, "invalid_cursor");
    snprintf(bad, sizeof(bad), "{\"continuation\":\"%s\",\"limit\":1}", field(first, "continuation")->valuestring);
    expectError(op, bad, "invalid_request");
    rwlockWriteLock(&ts->state_lock);
    user_t *last     = usersLookupByIdentifier(&ts->store.users, 1124);
    user_t *original = usersLookupByIdentifier(&ts->store.users, UINT64_MAX);
    rename.name      = "Alice edited";
    twfRequire(usersPatchConfigByIdentifier(&ts->store.users, UINT64_MAX, &rename) == kUsersUpdateResultOk,
               "feed edit failed");
    authenticationserverFeedChangedLocked(ts, UINT64_MAX, original->membership, false, true);
    userAddTraffic(original, 1, 1);
    authenticationserverFeedChangedLocked(ts, UINT64_MAX, original->membership, false, false);
    userAddTraffic(last, UINT64_MAX, 1);
    authenticationserverFeedChangedLocked(ts, 1124, last->membership, false, false);
    feedAdd(ts, 1);
    rwlockWriteUnlock(&ts->state_lock);

    cJSON *final = call(op, next, NULL);
    expectString(final, "part", "2");
    expectString(final, "total", "127");
    expectString(final, "watermark", field(first, "watermark")->valuestring);
    twfRequire(cJSON_IsNull(field(final, "continuation")) && cJSON_GetArraySize(field(final, "changes")) == 27,
               "baseline did not retain the last part");
    const cJSON *frozen = cJSON_GetArrayItem(field(final, "changes"), 26);
    expectString(frozen, "id", "1124");
    expectString(field(frozen, "usage"), "u", "0");
    cJSON *retry = call(op, next, NULL);
    twfRequire(cJSON_Compare(retry, final, true), "repeated terminal page changed");
    cJSON_Delete(retry);
    feedRequest(cursor, "cursor", final);
    cJSON_Delete(first);
    cJSON_Delete(final);
    strcpy(bad, cursor);
    bad[strlen(bad) - 3] = bad[strlen(bad) - 3] == '0' ? '1' : '0';
    expectError(op, bad, "invalid_cursor");

    cJSON *delta = call(op, cursor, NULL);
    expectString(delta, "mode", "delta");
    expectString(delta, "total", "3");
    const cJSON *changes = field(delta, "changes");
    const cJSON *bob     = cJSON_GetArrayItem(changes, 0);
    expectString(bob, "kind", "replace");
    expectString(bob, "id", "42");
    expectString(bob, "membership", "1");
    const cJSON *metric = cJSON_GetArrayItem(changes, 1);
    expectString(metric, "kind", "metrics");
    expectString(field(metric, "usage"), "u", "18446744073709551615");
    twfRequire(cJSON_GetObjectItemCaseSensitive(metric, "summary") == NULL, "metrics leaked a profile");
    alice = cJSON_GetArrayItem(changes, 2);
    expectString(alice, "kind", "replace");
    expectString(field(alice, "summary"), "name_preview", "Alice edited");
    expectString(field(alice, "usage"), "d", "25");
    feedRequest(cursor, "cursor", delta);
    cJSON_Delete(delta);
    cJSON *empty = call(op, cursor, NULL);
    expectString(empty, "total", "0");
    twfRequire(cJSON_GetArraySize(field(empty, "changes")) == 0, "empty interval repeated updates");
    cJSON_Delete(empty);

    rwlockWriteLock(&ts->state_lock);
    twfRequire(usersRemoveUserByIdentifier(&ts->store.users, 42), "feed removal failed");
    authenticationserverFeedChangedLocked(ts, 42, 1, true, true);
    feedAdd(ts, 2);
    rwlockWriteUnlock(&ts->state_lock);
    delta = call(op, cursor, NULL);
    expectString(delta, "total", "2");
    changes = field(delta, "changes");
    expectString(cJSON_GetArrayItem(changes, 0), "kind", "remove");
    expectString(cJSON_GetArrayItem(changes, 0), "membership", "1");
    expectString(cJSON_GetArrayItem(changes, 1), "kind", "replace");
    expectString(cJSON_GetArrayItem(changes, 1), "membership", "2");
    /* No administrative delete operation exists on a running target. Expose
     * this synthetic fixture's real removal response for standalone readers. */
    if (getenv("WW_AUTH_FEED_EXAMPLE") != NULL)
    {
        char *example = cJSON_PrintUnformatted(delta);
        puts(example);
        cJSON_free(example);
    }
    feedRequest(cursor, "cursor", delta);
    cJSON_Delete(delta);

    /* A finite inventory must refuse an extra unfinished lease, then recover
     * after expiry. Only the reader affected by a history gap must restart. */
    for (size_t i = 0; i < kAuthenticationServerFeedReaders; ++i)
    {
        first = call(op, "{\"limit\":1}", NULL);
        feedRequest(next, "continuation", first);
        cJSON_Delete(first);
    }
    expectError(op, "{\"limit\":1}", "busy");
    feed_clock_offset_ms = kAuthenticationServerFeedLeaseMs;
    expectError(op, next, "expired_read");
    empty = call(op, cursor, NULL);
    expectString(field(empty, "readers"), "active", "0");
    expectString(field(empty, "readers"), "bytes", "0");
    expectString(field(empty, "readers"), "refused", "1");
    cJSON_Delete(empty);
    feed_clock_offset_ms = 0;
    rwlockWriteLock(&ts->state_lock);
    for (size_t i = 0; i <= kAuthenticationServerFeedHistory; ++i)
        authenticationserverFeedChangedLocked(ts, 0, 0, false, false);
    rwlockWriteUnlock(&ts->state_lock);
    expectError(op, cursor, "resync_required");
    first = call(op, "{}", NULL);
    expectString(first, "mode", "baseline");
    expectString(field(first, "readers"), "gaps", "1");
    cJSON_Delete(first);
    ts->lineage[0] = 'x';
    expectError(op, cursor, "changed_identity");
    /* A maximally escaped name must still make progress at the smallest
     * supported feed envelope. The summary cap ignores unbounded notes. */
    char name[USER_PUBLIC_NAME_PREVIEW_MAX + 1U];
    memset(name, 1, sizeof(name) - 1);
    name[sizeof(name) - 1] = '\0';
    rename.name            = name;
    rwlockWriteLock(&ts->state_lock);
    twfRequire(usersPatchConfigByIdentifier(&ts->store.users, UINT64_MAX, &rename) == kUsersUpdateResultOk,
               "escaped feed row setup failed");
    rwlockWriteUnlock(&ts->state_lock);
    context.max_response_body_size = kAuthenticationServerFeedMinEnvelope;
    first                          = call(op, "{}", NULL);
    twfRequire(cJSON_GetArraySize(field(first, "changes")) == 1 && cJSON_IsString(field(first, "continuation")) &&
                   last_body_size * 2 + 512 <= kAuthenticationServerFeedMinEnvelope,
               "escaped account did not fit the encoded feed envelope");
    expectString(field(cJSON_GetArrayItem(field(first, "changes"), 0), "summary"), "name_preview", name);
    cJSON_Delete(first);
    context.max_response_body_size = envelope;
    authenticationserverFeedDestroy(ts);
}

int main(void)
{
    twfSetCase("AuthenticationServer registered read-only views");
    twfRequire(createNetworkLogger(NULL, false) != NULL && userTestRuntimeInitialize(), "runtime init failed");
    twfWorkerEnvSetup(&env, 8192, 32);
    nodeApiRegistryInitialize();
    server = tunnelCreate(NULL, sizeof(authenticationserver_tstate_t), 0);
    twfRequire(server != NULL, "server allocation failed");
    authenticationserver_tstate_t *ts = tunnelGetState(server);
    rwlockinit(&ts->state_lock);
    twfRequire(usersCreate(&ts->store.users), "users init failed");
    ts->database_loaded       = true;
    ts->live_interval_ms      = kAuthenticationLiveDefaultIntervalMs;
    ts->store.config_revision = 84;
    ts->store.stats_revision  = 1902;
    authenticationserverInitializeAccountingClock(ts);
    authenticationserverInitializeExportLimit(ts);
    memset(ts->api_instance_id, 0x5a, sizeof(ts->api_instance_id));
    twfRequire(authenticationserverRegisterApi(server), "registration failed");
    context      = (node_api_call_context_t) {.principal                = "tester",
                                              .deadline_ms              = UINT64_MAX,
                                              .max_response_body_size   = kAuthenticationServerApiBodyCap,
                                              .working_memory_allowance = 1024 * 1024};
    cJSON *empty = call("list-users", "{}", NULL);
    twfRequire(cJSON_GetArraySize(field(empty, "users")) == 0 && cJSON_IsNull(field(empty, "next_cursor")),
               "empty table failed");
    cJSON_Delete(empty);
    add(UINT64_MAX);
    add(UINT64_C(9007199254740993));
    renderClockGranularity();
    parsing();
    detail();
    passwordDetail();
    editTokenCodec();
    editTokens();
    for (uint64_t id = 1000; id < 1125; ++id)
        add(id);
    pagination();
    budgetsAndRecords();
    readOnly();
    feedTest();
    nodeApiUnregister(server);
    usersDestroy(&ts->store.users);
    rwlockDestroy(&ts->state_lock);
    tunnelDestroy(server);
    nodeApiRegistryDestroy();
    twfWorkerEnvTeardown(&env);
    userTestRuntimeCleanup();
    networkloggerDestroy();
    return 0;
}
