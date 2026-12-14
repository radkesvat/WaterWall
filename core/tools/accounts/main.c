/* One bounded command per process. No event worker, tunnel or network listener
 * is started. The same exclusive store owner and indexed account transactions
 * as AuthenticationServer protect the stopped database. */
#include "AuthenticationServer/config_create.h"
#include "AuthenticationServer/config_fields.h"
#include "AuthenticationServer/config_update.h"
#include "AuthenticationServer/password_change.h"
#include "AuthenticationServer/store.h"
#include "global_state.h"
#include "loggers/network_logger.h"
#include "wcrypto.h"
#include "wfrand.h"

#ifdef OS_WIN
#include "wsocket.h"
#include <fcntl.h>
#include <io.h>
#endif

enum
{
    kMaxInput = 64 * 1024,
    kMaxPath  = 4096
};

typedef enum operation_e
{
    kInitialize,
    kImport,
    kRestore,
    kExport,
    kValidate,
    kList,
    kGet,
    kCreate,
    kUpdate,
    kPassword,
    kReset,
    kDelete
} operation_t;

typedef struct command_s
{
    operation_t         op;
    char               *db_path;
    const char         *path, *password, *if_match, *cursor;
    uint64_t            id;
    size_t              limit;
    user_config_patch_t config;
} command_t;

static bool parseCommand(const cJSON *body, command_t *cmd)
{
    static const char *const operations[] = {[kInitialize] = "initialize",
                                             [kImport]     = "import",
                                             [kRestore]    = "restore",
                                             [kExport]     = "export",
                                             [kValidate]   = "validate",
                                             [kList]       = "list-users",
                                             [kGet]        = "get-user",
                                             [kCreate]     = "create-user",
                                             [kUpdate]     = "update-user",
                                             [kPassword]   = "change-user-password",
                                             [kReset]      = "reset-user-traffic",
                                             [kDelete]     = "delete-user"};
    if (! cJSON_IsObject(body))
        return false;
    const cJSON *name = cJSON_GetObjectItemCaseSensitive(body, "operation");
    if (! cJSON_IsString(name))
        return false;
    size_t index = 0;
    while (index < sizeof(operations) / sizeof(operations[0]) && strcmp(name->valuestring, operations[index]) != 0)
        ++index;
    if (index == sizeof(operations) / sizeof(operations[0]))
        return false;
    const operation_t op         = (operation_t) index;
    const bool        edit       = op == kCreate || op == kUpdate || op == kPassword || op == kReset || op == kDelete;
    const bool        path       = op == kImport || op == kRestore || op == kExport;
    const bool        credential = op == kCreate || op == kPassword;
    *cmd                         = (command_t) {.op = op, .limit = 50};
    const cJSON *field;
    cJSON_ArrayForEach(field, body)
    {
        if (strcmp(field->string, "operation") == 0)
            continue;
        if (strcmp(field->string, "db_path") == 0 || (path && strcmp(field->string, "path") == 0))
        {
            if (! cJSON_IsString(field) || field->valuestring[0] == '\0' || strlen(field->valuestring) > kMaxPath)
                return false;
            if (strcmp(field->string, "db_path") == 0)
                cmd->db_path = field->valuestring;
            else
                cmd->path = field->valuestring;
        }
        else if ((edit || op == kGet) && strcmp(field->string, "id") == 0)
        {
            if (! authenticationserverConfigUnsignedString(field, &cmd->id) || cmd->id == 0)
                return false;
        }
        else if (edit && strcmp(field->string, "if_match") == 0)
        {
            uint8_t  instance[16];
            uint64_t revision;
            if (! cJSON_IsString(field) ||
                ! authenticationserverEditTokenParse(field->valuestring, instance, &revision))
                return false;
            cmd->if_match = field->valuestring;
        }
        else if (credential && strcmp(field->string, "password") == 0)
        {
            if (! cJSON_IsString(field) || field->valuestring[0] == '\0' ||
                strlen(field->valuestring) > kAuthenticationServerPasswordRequestCap)
                return false;
            cmd->password = field->valuestring;
        }
        else if ((op == kCreate && strcmp(field->string, "config") == 0) ||
                 (op == kUpdate && strcmp(field->string, "patch") == 0))
        {
            if (! authenticationserverParseConfigFields(field, &cmd->config, op == kCreate))
                return false;
        }
        else if (op == kList && strcmp(field->string, "limit") == 0)
        {
            int64_t limit;
            if (! jsonGetIntegerInRange(field, 1, USER_PUBLIC_PAGE_MAX, &limit))
                return false;
            cmd->limit = (size_t) limit;
        }
        else if (op == kList && strcmp(field->string, "cursor") == 0 && cJSON_IsString(field))
            cmd->cursor = field->valuestring;
        else
            return false;
    }
    return cmd->db_path != NULL && (! path || cmd->path != NULL) && (! edit || cmd->if_match != NULL) &&
           (! (edit || op == kGet) || cmd->id != 0) && (! credential || cmd->password != NULL) &&
           (op != kUpdate || cmd->config.mask != 0);
}

/* This process owns the unpublished table until the primary is committed.
 * Dropping it on a refusal also discards any private capacity reservations. */
static const char *editTable(authenticationserver_tstate_t *ts, const command_t *cmd)
{
    users_t       *users = &ts->store.users;
    const uint64_t id    = cmd->id;
    switch (cmd->op)
    {
    case kCreate: {
        user_prepared_creation_t *user   = NULL;
        users_add_result_t        result = usersPrepareNewUser(id, cmd->password, &cmd->config, SIZE_MAX, 0, &user);
        if (result == kUsersAddResultOk)
            result =
                usersTryAddPreparedUserWithExportLimit(users, user, SIZE_MAX, ts->max_user_export_bytes, 0, NULL, NULL);
        usersFreePreparedNewUser(user);
        if (result == kUsersAddResultOk)
            usersLookupByIdentifier(users, id)->membership = ts->commit_revision + 1;
        return authenticationserverConfigCreateError(result);
    }
    case kUpdate:
        return authenticationserverConfigUpdateError(
            usersPatchConfigByIdentifierWithExportLimit(users, id, &cmd->config, ts->max_user_export_bytes));
    case kPassword: {
        user_prepared_password_change_t *password = NULL;
        users_password_result_t          result   = usersPreparePasswordChange(cmd->password, SIZE_MAX, 0, &password);
        if (result == kUsersPasswordOk)
            result = usersTryChangePreparedPasswordByIdentifierWithExportLimit(
                users, id, password, SIZE_MAX, ts->max_user_export_bytes, 0, NULL, NULL);
        usersFreePreparedPasswordChange(password);
        return authenticationserverPasswordChangeError(result);
    }
    case kReset:
        return authenticationserverConfigUpdateError(usersTryResetTrafficByIdentifier(users, id, 0));
    case kDelete:
        return usersRemoveUserByIdentifier(users, id) ? NULL : "not_found";
    default:
        return "invalid_request";
    }
}

static void formatToken(const authenticationserver_tstate_t *ts, char token[49])
{
    int written = snprintf(token, 49, "%s%016" PRIx64, ts->lineage, ts->commit_revision);
    assert(written == 48);
    discard written;
}

static const char *applyCommand(authenticationserver_tstate_t *ts, const command_t *cmd)
{
    if (cmd->op == kInitialize || cmd->op == kImport || cmd->op == kRestore)
        return authenticationserverStoreInitialize(ts, cmd->path, cmd->op == kRestore) ? NULL : "initialization_failed";

    if (! authenticationserverStoreOpen(ts))
        return "store_unavailable";
    /* A users-only import has no persistent lineage yet. Do not issue an
     * unusable edit token or silently convert the operator's original. */
    if (! authenticationserverStoreIsManaged(ts))
        return "import_required";
    if (cmd->op == kValidate)
        return usersValidate(&ts->store.users) ? NULL : "invalid_store";
    if (cmd->op == kExport)
        return authenticationserverStoreExport(ts, cmd->path) ? NULL : "export_failed";
    if (cmd->op == kList || cmd->op == kGet)
        return NULL;

    char token[49];
    formatToken(ts, token);
    if (strcmp(cmd->if_match, token) != 0)
        return "conflict";
    if (ts->commit_revision == UINT64_MAX || ts->store.config_revision == UINT64_MAX ||
        (cmd->op == kReset && ts->store.stats_revision == UINT64_MAX))
        return "revision_exhausted";
    const char *error = editTable(ts, cmd);
    if (error != NULL)
        return error;
    ++ts->store.config_revision;
    if (cmd->op == kReset)
        ++ts->store.stats_revision;
    return authenticationserverStoreSave(ts) ? NULL : "save_failed";
}

static const char *listUsers(const users_t *users, const command_t *cmd, const char token[49],
                             authenticationserver_json_writer_t *writer)
{
    authenticationserver_api_request_t page = {0};
    if (cmd->cursor != NULL)
    {
        if (! authenticationserverApiCursorDecode(cmd->cursor, &page))
            return "invalid_cursor";
        if (memcmp(token, cmd->cursor, 48) != 0)
            return "stale_cursor";
        if (page.position > usersCount(users))
            return "invalid_cursor";
    }
    user_public_summary_t *rows  = memoryAllocate(cmd->limit * sizeof(*rows));
    size_t                 count = 0, total = 0;
    const char            *error = authenticationserverApiPublicError(
        usersCopyPublicPage(users, (size_t) page.position, cmd->limit, 0, rows, &count, &total));
    if (error == NULL)
    {
        authenticationserverJsonText(writer, ",\"users\":[");
        for (size_t i = 0; i < count; ++i)
        {
            if (i != 0)
                authenticationserverJsonText(writer, ",");
            authenticationserverJsonSummary(writer, &rows[i]);
        }
        authenticationserverJsonText(writer, "],\"next_cursor\":");
        if (page.position + count == total)
            authenticationserverJsonText(writer, "null");
        else
        {
            char cursor[65];
            snprintf(cursor, sizeof(cursor), "%s%016" PRIx64, token, page.position + count);
            authenticationserverJsonString(writer, cursor);
        }
    }
    memoryFree(rows);
    return error;
}

static const char *reply(const authenticationserver_tstate_t *ts, const command_t *cmd,
                         authenticationserver_json_writer_t *writer)
{
    char token[49];
    formatToken(ts, token);
    authenticationserverJsonText(writer, "{\"lineage\":");
    authenticationserverJsonString(writer, ts->lineage);
    authenticationserverJsonText(writer, ",\"commit_revision\":");
    authenticationserverJsonU64(writer, ts->commit_revision);
    authenticationserverJsonText(writer, ",\"config_revision\":");
    authenticationserverJsonU64(writer, ts->store.config_revision);
    authenticationserverJsonText(writer, ",\"stats_revision\":");
    authenticationserverJsonU64(writer, ts->store.stats_revision);
    authenticationserverJsonText(writer, ",\"edit_token\":");
    authenticationserverJsonString(writer, token);
    authenticationserverJsonText(writer, ",\"total_users\":");
    authenticationserverJsonU64(writer, usersCount(&ts->store.users));
    if (cmd->op == kList)
    {
        const char *error = listUsers(&ts->store.users, cmd, token, writer);
        if (error != NULL)
            return error;
    }
    else if (cmd->op == kGet)
    {
        user_public_detail_t user;
        const char          *error = authenticationserverApiPublicError(
            usersCopyPublicDetailByIdentifier(&ts->store.users, cmd->id, kAuthenticationServerApiBodyCap, 0, &user));
        if (error != NULL)
            return error;
        authenticationserverJsonText(writer, ",\"membership\":");
        authenticationserverJsonU64(writer, usersLookupByIdentifierConst(&ts->store.users, cmd->id)->membership);
        authenticationserverJsonText(writer, ",\"user\":");
        authenticationserverJsonDetail(writer, &user, NULL);
        userPublicDetailDestroy(&user);
    }
    authenticationserverJsonText(writer, "}");
    return writer->overflow ? "record_too_large" : NULL;
}

static const char *execute(const command_t *cmd, authenticationserver_json_writer_t *writer)
{
    authenticationserver_tstate_t ts = {.db_path = cmd->db_path, .store = {.config_revision = 1, .stats_revision = 1}};
    authenticationserverInitializeAccountingClock(&ts);
    authenticationserverInitializeExportLimit(&ts);
    if (! rwlockTryInit(&ts.state_lock))
        return "initialization_failed";
    if (! usersCreate(&ts.store.users))
    {
        rwlockDestroy(&ts.state_lock);
        return "initialization_failed";
    }
    const char *error = applyCommand(&ts, cmd);
    if (error == NULL)
        error = reply(&ts, cmd, writer);
    authenticationserverStoreClose(&ts);
    usersDestroy(&ts.store.users);
    memoryFree(ts.backup_path);
    rwlockDestroy(&ts.state_lock);
    return error;
}

static const char *run(authenticationserver_json_writer_t *writer)
{
    char        *input = memoryAllocate(kMaxInput + 1);
    const size_t size  = fread(input, 1, kMaxInput + 1, stdin);
    cJSON       *body  = NULL;
    if (size <= kMaxInput && ! ferror(stdin) && feof(stdin))
        body = configLexicalParseBoundedQuietWithCleanup(input, size, 4, 80, jsonWipeStrings);
    memorySecureZero(input, size);
    memoryFree(input);
    command_t   cmd;
    const char *error = parseCommand(body, &cmd) ? execute(&cmd, writer) : "invalid_request";
    jsonWipeStrings(body);
    cJSON_Delete(body);
    return error;
}

static const char *runWithRuntime(authenticationserver_json_writer_t *writer)
{
    const char *error = "initialization_failed";
    if (! globalstateInitializeSecureRandom())
        return error;
    if (! frandGlobalInit())
        goto cleanup_random;
    frandInit();
    if (wCryptoGlobalInit() != kWCryptoOk)
        goto cleanup_stream;
#ifdef OS_WIN
    /* Text-mode stdin could hide trailing data after a Ctrl-Z. */
    if (_setmode(_fileno(stdin), _O_BINARY) == -1 || WSATryInit() != 0)
        goto cleanup_crypto;
#endif
    if (createNetworkLogger(NULL, false) != NULL)
    {
        loggerSetLevel(getNetworkLogger(), LOG_LEVEL_SILENT);
        writer->output = memoryAllocate(writer->capacity);
        error          = run(writer);
        networkloggerDestroy();
    }
#ifdef OS_WIN
    WSADeinit();
cleanup_crypto:
#endif
    wCryptoGlobalCleanup();
cleanup_stream:
    frandThreadCleanup();
    frandGlobalCleanup();
cleanup_random:
    globalstateDestroySecureRandom();
    return error;
}

int main(int argc, char **argv)
{
    discard argv;

    authenticationserver_json_writer_t writer  = {.capacity = kAuthenticationServerApiBodyCap};
    const char                        *error   = argc == 1 ? runWithRuntime(&writer) : "invalid_request";
    bool                               success = false;
    if (error != NULL)
        printf("{\"error\":{\"code\":\"%s\"}}\n", error);
    else
        success =
            fwrite(writer.output, 1, writer.used, stdout) == writer.used && putchar('\n') != EOF && fflush(stdout) == 0;
    memoryFree(writer.output);
    return success ? EXIT_SUCCESS : EXIT_FAILURE;
}
