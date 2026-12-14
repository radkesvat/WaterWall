#include "AuthenticationServer/api.h"
#include "common/live_internal.h"

static bool liveDecimal(const cJSON *item, uint64_t *value)
{
    return cJSON_IsString(item) && authenticationserverApiUnsignedDecimal(item->valuestring, value);
}

static bool liveUint32(const cJSON *item, uint32_t *value)
{
    int64_t number;
    if (! jsonGetIntegerInRange(item, 0, UINT32_MAX, &number))
        return false;
    *value = (uint32_t) number;
    return true;
}

static bool liveParseRow(const cJSON *array, live_row_t *row)
{
    if (! cJSON_IsArray(array))
        return false;
    const int count = cJSON_GetArraySize(array);
    return (count == 6 || count == 7) && liveDecimal(cJSON_GetArrayItem(array, 0), &row->id) && row->id != 0 &&
           liveDecimal(cJSON_GetArrayItem(array, 1), &row->membership) && row->membership != 0 &&
           liveDecimal(cJSON_GetArrayItem(array, 2), &row->upload) &&
           liveDecimal(cJSON_GetArrayItem(array, 3), &row->download) &&
           liveUint32(cJSON_GetArrayItem(array, 4), &row->ips) &&
           liveUint32(cJSON_GetArrayItem(array, 5), &row->connections) &&
           (count == 6 || liveUint32(cJSON_GetArrayItem(array, 6), &row->unknown_sources)) &&
           row->unknown_sources <= row->connections && row->ips <= row->connections - row->unknown_sources;
}

static bool liveParsePart(const cJSON *object, live_part_t *part)
{
    const cJSON *last    = cJSON_GetObjectItemCaseSensitive(object, "last");
    const cJSON *rows    = cJSON_GetObjectItemCaseSensitive(object, "rows");
    const cJSON *elapsed = cJSON_GetObjectItemCaseSensitive(object, "elapsed");
    if (! cJSON_IsObject(object) || ! cJSON_IsBool(last) || ! cJSON_IsArray(rows) ||
        ! liveDecimal(cJSON_GetObjectItemCaseSensitive(object, "seq"), &part->seq) || part->seq == 0 ||
        ! liveDecimal(cJSON_GetObjectItemCaseSensitive(object, "end"), &part->end_ms) || part->end_ms == 0 ||
        ! liveUint32(cJSON_GetObjectItemCaseSensitive(object, "duration"), &part->duration_ms) ||
        ! liveUint32(cJSON_GetObjectItemCaseSensitive(object, "part"), &part->part) ||
        part->part >= kAuthenticationLiveMaxRows)
        return false;

    /* The lexical parser already rejected duplicate decoded keys. */
    unsigned     fields = 0;
    const cJSON *item;
    cJSON_ArrayForEach(item, object)
    {
        ++fields;
    }
    if (fields != (elapsed == NULL ? 6U : 7U))
        return false;
    part->elapsed_ms = part->duration_ms;
    if (elapsed != NULL && ! liveUint32(elapsed, &part->elapsed_ms))
        return false;

    part->last  = cJSON_IsTrue(last);
    part->count = (size_t) cJSON_GetArraySize(rows);
    if (part->count == 0)
        return part->last && part->part == 0;
    if (part->count > kAuthenticationMaxBatchEntries)
        return false;
    part->rows   = memoryAllocateZero(part->count * sizeof(*part->rows));
    size_t index = 0;
    cJSON_ArrayForEach(item, rows)
    {
        if (! liveParseRow(item, &part->rows[index++]))
            return false;
    }
    return true;
}

sbuf_t *authenticationserverLiveHandle(const uint8_t correlation_id[kAuthenticationServerCorrelationIdSize],
                                       tunnel_t *t, line_t *l, authenticationserver_session_t *session,
                                       const uint8_t *request_data, uint32_t request_data_len)
{
    authenticationserver_tstate_t *ts = tunnelGetState(t);
    if (! session->distributed || session->accounting_client == NULL || session->accounting_client->live_disabled ||
        ts->live_interval_ms == 0)
        return authenticationserverCreateErrorResponseFrame(l, correlation_id, "live-disabled");
    if (request_data_len == 0 || request_data_len > kAuthenticationLiveMaxPartBytes)
        return authenticationserverCreateErrorResponseFrame(l, correlation_id, "invalid-live-window");

    /* At most seven metadata pairs and a seven-scalar tuple for each row. */
    cJSON *json = configLexicalParseBoundedQuiet(
        (const char *) request_data, request_data_len, 3, 15U + 8U * kAuthenticationMaxBatchEntries);
    live_part_t part  = {0};
    const bool  valid = liveParsePart(json, &part);
    cJSON_Delete(json);
    const char *error =
        valid ? authenticationserverLiveAcceptLocked(ts, session, &part, authenticationserverAccountingTimeMS(ts))
              : "invalid-live-window";
    memoryFree(part.rows);
    if (error != NULL)
        return authenticationserverCreateErrorResponseFrame(l, correlation_id, error);
    return authenticationserverCreateResponseFrame(l, kAuthenticationServerResponseTypeOk, correlation_id, NULL, 0);
}
