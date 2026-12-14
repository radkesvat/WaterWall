#include "modules/get_all_users/get_all_users.h"
#include "AuthenticationServer/api.h"
#include "common/policy.h"
#include "common/snapshot.h"
#include "wendian.h"

static void pageNumber(cJSON *json, const char *key, uint64_t number)
{
    char text[24];
    snprintf(text, sizeof(text), "%" PRIu64, number);
    cJSON_DeleteItemFromObjectCaseSensitive(json, key);
    discard cJSON_AddStringToObject(json, key, text);
}

static void pagePosition(cJSON *json, const authenticationserver_page_view_t *view, size_t count, bool validated)
{
    char cursor[65];
    authenticationserverApiCursor(view, count, cursor);
    pageNumber(json, "count", count);
    cJSON_DeleteItemFromObjectCaseSensitive(json, "cursor");
    discard cJSON_AddStringToObject(json, "cursor", cursor);
    cJSON_DeleteItemFromObjectCaseSensitive(json, "complete");
    discard cJSON_AddBoolToObject(json, "complete", view->position + count == view->total);
    cJSON_DeleteItemFromObjectCaseSensitive(json, "validated");
    discard cJSON_AddBoolToObject(json, "validated", validated);
}

static bool pageUnsigned(const cJSON *json, const char *key, uint64_t *number)
{
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(json, key);
    return cJSON_IsString(item) && authenticationserverApiUnsignedDecimal(item->valuestring, number);
}

/* Shared by admission geometry and real responses. Each changing number is
 * represented as an exact decimal string; the synthetic page reserves its
 * maximum width even when a live page currently uses a shorter value. */
static cJSON *createPageMetadata(const char *instance, const char *epoch, const char *digest, uint64_t sequence,
                                 uint64_t config, uint64_t stats, uint64_t wall, uint64_t accounting, uint64_t total,
                                 uint64_t position)
{
    cJSON  *page = cJSON_CreateObject();
    discard cJSON_AddStringToObject(page, "instance", instance);
    discard cJSON_AddStringToObject(page, "epoch", epoch);
    discard cJSON_AddStringToObject(page, "digest", digest);
    pageNumber(page, "sequence", sequence);
    pageNumber(page, "config-revision", config);
    pageNumber(page, "stats-revision", stats);
    pageNumber(page, "server-time-ms", wall);
    pageNumber(page, "accounting-time-ms", accounting);
    pageNumber(page, "total", total);
    pageNumber(page, "position", position);
    pageNumber(page, "count", 0);
    char cursor[65];
    memset(cursor, 'f', 64);
    cursor[64] = 0;
    discard cJSON_AddStringToObject(page, "cursor", cursor);
    discard cJSON_AddBoolToObject(page, "complete", false);
    discard cJSON_AddBoolToObject(page, "validated", false);
    discard cJSON_AddArrayToObject(page, "users");
    return page;
}

void authenticationserverInitializeExportLimit(authenticationserver_tstate_t *ts)
{
    char instance[33], token[65];
    memset(instance, 'f', sizeof(instance) - 1);
    memset(token, 'f', sizeof(token) - 1);
    instance[sizeof(instance) - 1] = token[sizeof(token) - 1] = 0;
    cJSON *page                                               = createPageMetadata(
        instance, token, token, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX);
    pageNumber(page, "count", UINT64_MAX);
    pageNumber(page, "policy-revision", UINT64_MAX);
    pageNumber(page, "commit", UINT64_MAX);
    pageNumber(page, "high-water", UINT64_MAX);
    char        *text     = cJSON_PrintUnformatted(page);
    const size_t overhead = strlen(text);
    const size_t data_cap = kAuthenticationServerMaxResponsePayload - kAuthenticationServerResponseHeaderSize;
    assert(overhead < data_cap);
    ts->max_user_export_bytes = data_cap - overhead;
    cJSON_free(text);
    cJSON_Delete(page);
}

static sbuf_t *buildPage(authenticationserver_tstate_t *ts, authenticationserver_session_t *session, line_t *l,
                         const uint8_t correlation_id[4], size_t position, bool validate);
sbuf_t *authenticationserverGetAllUsersHandle(const uint8_t correlation_id[kAuthenticationServerCorrelationIdSize],
                                              tunnel_t *t, line_t *l, authenticationserver_session_t *session,
                                              const uint8_t *request_data, uint32_t request_data_len)
{
    authenticationserver_tstate_t *ts      = tunnelGetState(t);
    const char                    *error   = "invalid-users-page-request";
    cJSON                         *request = NULL;
    if (request_data_len == 0 || request_data_len > 1024)
        goto refused;
    request = configLexicalParseBoundedQuiet((const char *) request_data, request_data_len, 2, 16);
    if (! cJSON_IsObject(request))
        goto refused;
    for (const cJSON *field = request->child; field != NULL; field = field->next)
        if (strcmp(field->string, "epoch") != 0 && strcmp(field->string, "sequence") != 0 &&
            strcmp(field->string, "digest") != 0 && strcmp(field->string, "cursor") != 0 &&
            strcmp(field->string, "total") != 0 && strcmp(field->string, "validate") != 0 &&
            (! session->distributed || strcmp(field->string, "after") != 0))
            goto refused;
    const cJSON *epoch  = cJSON_GetObjectItemCaseSensitive(request, "epoch");
    const cJSON *digest = cJSON_GetObjectItemCaseSensitive(request, "digest");
    uint64_t     sequence;
    uint8_t      decoded[SHA256_DIGEST_SIZE];
    if (! cJSON_IsString(epoch) || epoch->valuestring == NULL || strlen(epoch->valuestring) != 64 ||
        ! cJSON_IsString(digest) || digest->valuestring == NULL || strlen(digest->valuestring) != 64 ||
        ! asciiHexDecodeBytes((const uint8_t *) digest->valuestring, 64, decoded, sizeof(decoded)) ||
        ! pageUnsigned(request, "sequence", &sequence))
        goto refused;
    authenticationserver_auth_client_t *checkpoint = session->accounting_client;
    if (memcmp(epoch->valuestring, checkpoint->accounting_epoch, 64) != 0 || sequence != checkpoint->last_sequence ||
        ! wCryptoEqual(decoded, checkpoint->last_digest, sizeof(decoded)))
    {
        error = "accounting-continuity-lost";
        goto refused;
    }
    authenticationserver_api_request_t cursor      = {0};
    const cJSON                       *cursor_json = cJSON_GetObjectItemCaseSensitive(request, "cursor");
    const cJSON                       *total_json  = cJSON_GetObjectItemCaseSensitive(request, "total");
    const cJSON                       *validation  = cJSON_GetObjectItemCaseSensitive(request, "validate");
    const bool                         validate    = validation != NULL && cJSON_IsTrue(validation);
    if (validation != NULL && ! cJSON_IsTrue(validation))
        goto refused;
    if ((cursor_json == NULL) != (total_json == NULL) || (validate && cursor_json == NULL))
        goto refused;
    const uint64_t now_ms = getHRTimeUs() / 1000U;
    authenticationserverSnapshotsExpire(ts, now_ms);
    const bool resume = cJSON_GetObjectItemCaseSensitive(request, "after") != NULL;
    if (session->distributed)
    {
        if (cursor_json != NULL || session->streaming || GET_BE32(correlation_id) == 0)
            goto refused;
        uint64_t after = 0;
        if (resume && ! pageUnsigned(request, "after", &after))
            goto refused;
        if (resume && authenticationserverPolicyRetained(ts, after))
        {
            session->sent_revision = session->installed_revision = after;
            session->accounting_client->installed_revision       = after;
            session->accounting_client->subscribed               = true;
            session->subscribed                                  = true;
            ++ts->resumes;
            authenticationserverPolicyScheduleLocked(ts, session);
            uint8_t high_water[8];
            PUT_BE64(high_water, ts->policy_revision);
            cJSON_Delete(request);
            return authenticationserverCreateResponseFrame(
                l, kAuthenticationResponseTypeResumed, correlation_id, high_water, sizeof(high_water));
        }
    }
    if (cursor_json != NULL)
    {
        uint64_t supplied_total;
        error = "invalid_cursor";
        if (! cJSON_IsString(cursor_json) || cursor_json->valuestring == NULL ||
            ! authenticationserverApiCursorDecode(cursor_json->valuestring, &cursor) ||
            ! pageUnsigned(request, "total", &supplied_total))
            goto refused;
        if (session->snapshot == NULL ||
            memcmp(cursor.instance_id, session->traversal_id, sizeof(session->traversal_id)) != 0 ||
            cursor.revision != session->snapshot->config_revision || session->snapshot_sequence != sequence)
        {
            error = "stale_cursor";
            goto refused;
        }
        const size_t total = session->snapshot->count;
        if (supplied_total != total || cursor.position > total ||
            (validate ? cursor.position != total : cursor.position == total))
            goto refused;
    }
    else if ((error = authenticationserverSnapshotAcquire(ts, session)) != NULL)
        goto refused;

    cJSON_Delete(request);
    if (! session->distributed)
        return buildPage(ts, session, l, correlation_id, (size_t) cursor.position, validate);

    if (resume)
        ++ts->images_gap;
    else if (session->subscribed)
        ++ts->images_explicit;
    else
        ++ts->images_cold;
    session->image_revision   = ts->policy_revision;
    session->image_commit     = ts->commit_revision;
    session->sent_revision    = session->image_revision;
    session->image_started_ms = now_ms;
    session->image_position   = 0;
    session->sent_policy = session->validate_next = false;
    session->streaming = session->subscribed = true;
    memoryCopy(session->image_correlation, correlation_id, 4);
    sbuf_t *first = authenticationserverNextImagePage(t, l, session);
    authenticationserverPolicyScheduleLocked(ts, session);
    return first;
refused:
    cJSON_Delete(request);
    return authenticationserverCreateErrorResponseFrame(l, correlation_id, error);
}

sbuf_t *authenticationserverNextImagePage(tunnel_t *t, line_t *l, authenticationserver_session_t *session)
{
    authenticationserver_tstate_t *ts = tunnelGetState(t);
    if (! session->snapshot || session->snapshot_sequence != session->accounting_client->last_sequence)
        return NULL;
    return buildPage(ts, session, l, session->image_correlation, session->image_position, session->validate_next);
}

static sbuf_t *buildPage(authenticationserver_tstate_t *ts, authenticationserver_session_t *session, line_t *l,
                         const uint8_t correlation_id[4], size_t position, bool validate)
{
    authenticationserver_auth_client_t *checkpoint     = session->accounting_client;
    char                                epoch_text[65] = {0};
    memoryCopy(epoch_text, checkpoint->accounting_epoch, 64);
    session->snapshot_last_page_ms                  = getHRTimeUs() / 1000U;
    const authenticationserver_snapshot_t *snapshot = session->snapshot;

    authenticationserver_page_view_t view = {
        .config_revision = snapshot->config_revision,
        .position        = position,
        .total           = snapshot->count,
    };
    memoryCopy(view.instance_id, session->traversal_id, sizeof(view.instance_id));
    char instance[33], digest_text[65];
    asciiHexEncodeBytesLower(view.instance_id, sizeof(view.instance_id), (uint8_t *) instance);
    instance[32] = 0;
    asciiHexEncodeBytesLower(checkpoint->last_digest, sizeof(checkpoint->last_digest), (uint8_t *) digest_text);
    digest_text[64] = 0;
    cJSON *page     = createPageMetadata(instance,
                                     epoch_text,
                                     digest_text,
                                     checkpoint->last_sequence,
                                     snapshot->config_revision,
                                     snapshot->stats_revision,
                                     getTimeOfDayMS(),
                                     authenticationserverAccountingTimeMS(ts),
                                     snapshot->count,
                                     view.position);
    if (session->distributed)
    {
        pageNumber(page, "policy-revision", session->image_revision);
        pageNumber(page, "commit", session->image_commit);
        if (validate)
            pageNumber(page, "high-water", ts->policy_revision);
    }
    /* Reserve maximum-width count/cursor metadata once, then append the stored
     * rows directly to a bounded frame. No row strings or JSON trees are copied. */
    pageNumber(page, "count", UINT64_MAX);
    char        *text     = cJSON_PrintUnformatted(page);
    const size_t overhead = strlen(text);
    cJSON_free(text);
    text                = NULL;
    const size_t hard   = kAuthenticationServerMaxResponsePayload - kAuthenticationServerResponseHeaderSize;
    const size_t target = kAuthenticationUsersPageTargetBytes - kAuthenticationServerResponseEnvelopeHeaderSize -
                          kAuthenticationServerResponseHeaderSize;
    size_t count = 0, row_bytes = 0;
    while (! validate && view.position + count < snapshot->count && count < kAuthenticationUsersPageMaxUsers)
    {
        const size_t index   = view.position + count;
        const size_t encoded = snapshot->offsets[index + 1U] - snapshot->offsets[index] - 1U;
        const size_t added   = encoded + (count != 0);
        if (overhead > hard || added > hard - overhead - row_bytes)
        {
            if (count != 0)
                break;
            cJSON_Delete(page);
            session->streaming = false;
            authenticationserverSnapshotRelease(ts, session);
            return authenticationserverCreateErrorResponseFrame(l, correlation_id, "user-too-large");
        }
        if (count != 0 && overhead + row_bytes + added > target)
            break;
        row_bytes += added;
        ++count;
    }
    pagePosition(page, &view, count, validate);
    text              = cJSON_PrintUnformatted(page);
    const char *array = strstr(text, "\"users\":[]");
    assert(array != NULL);
    const size_t prefix        = (size_t) (array + strlen("\"users\":[") - text);
    const size_t metadata_size = strlen(text);
    const size_t length        = metadata_size + row_bytes;
    assert(length <= hard);
    sbuf_t *response =
        authenticationserverCreateResponseFrame(l, kAuthenticationServerResponseTypeUsers, correlation_id, NULL, 0);
    response = sbufReserveSpace(response, length + kAuthenticationServerResponseHeaderSize);
    sbufSetLength(response, length + kAuthenticationServerResponseHeaderSize);
    PUT_BE32(sbufGetMutablePtr(response) + 1 + kAuthenticationServerCorrelationIdSize, (uint32_t) length);
    uint8_t *output = sbufGetMutablePtr(response) + kAuthenticationServerResponseHeaderSize;
    memoryCopy(output, text, prefix);
    size_t used = prefix;
    for (size_t i = 0; i < count; ++i)
    {
        if (i != 0)
            output[used++] = ',';
        const size_t index = view.position + i;
        const size_t size  = snapshot->offsets[index + 1U] - snapshot->offsets[index] - 1U;
        memoryCopy(output + used, snapshot->rows + snapshot->offsets[index], size);
        used += size;
    }
    memoryCopy(output + used, text + prefix, metadata_size - prefix);
    cJSON_Delete(page);
    cJSON_free(text);
    if (session->distributed)
    {
        session->image_position = view.position + count;
        session->validate_next  = session->image_position == snapshot->count;
        if (validate)
        {
            session->streaming     = false;
            session->sent_revision = session->image_revision;
        }
    }
    if (validate)
        authenticationserverSnapshotRelease(ts, session);
    return response;
}
