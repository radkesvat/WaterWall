#include "modules/authenticate/authenticate.h"
#include "../../../Internals/AuthenticationCommon/credentials.h"
#include "AuthenticationServer/api.h"

#include "common/policy.h"
#include "loggers/network_logger.h"
#include "wendian.h"

sbuf_t *authenticationserverAuthenticateHandle(const uint8_t correlation_id[kAuthenticationServerCorrelationIdSize],
                                               tunnel_t *t, line_t *l, authenticationserver_session_t *session,
                                               const uint8_t *request_data, uint32_t request_data_len)
{
    discard session;

    if (UNLIKELY(request_data_len == 0 || request_data_len > kAuthenticationAuthenticateDataLimit))
    {
        return authenticationserverCreateErrorResponseFrame(l, correlation_id, "invalid-auth-request");
    }

    cJSON *json = configLexicalParseBoundedQuietWithCleanup(
        (const char *) request_data, request_data_len, 2, 11, authenticationserverWipeJsonStrings);
    if (UNLIKELY(! cJSON_IsObject(json)))
    {
        authenticationserverWipeJsonStrings(json);
        cJSON_Delete(json);
        return authenticationserverCreateErrorResponseFrame(l, correlation_id, "invalid-auth-request");
    }

    const cJSON *field = NULL;
    cJSON_ArrayForEach(field, json)
    {
        if (stringCompare(field->string, "name") != 0 && stringCompare(field->string, "secret") != 0 &&
            stringCompare(field->string, "epoch") != 0 && stringCompare(field->string, "sync") != 0 &&
            stringCompare(field->string, "brotli") != 0)
        {
            authenticationserverWipeJsonStrings(json);
            cJSON_Delete(json);
            return authenticationserverCreateErrorResponseFrame(l, correlation_id, "invalid-auth-request");
        }
    }

    const cJSON *name_json   = cJSON_GetObjectItemCaseSensitive(json, "name");
    const cJSON *secret_json = cJSON_GetObjectItemCaseSensitive(json, "secret");
    if (UNLIKELY(! cJSON_IsString(name_json) || name_json->valuestring == NULL || name_json->valuestring[0] == '\0' ||
                 ! cJSON_IsString(secret_json) || secret_json->valuestring == NULL ||
                 secret_json->valuestring[0] == '\0'))
    {
        authenticationserverWipeJsonStrings(json);
        cJSON_Delete(json);
        return authenticationserverCreateErrorResponseFrame(l, correlation_id, "invalid-auth-request");
    }

    const cJSON *epoch_json = cJSON_GetObjectItemCaseSensitive(json, "epoch");
    uint8_t      decoded[32];
    if (epoch_json != NULL &&
        (! cJSON_IsString(epoch_json) || epoch_json->valuestring == NULL ||
         stringLength(epoch_json->valuestring) != 64 ||
         ! asciiHexDecodeBytes((const uint8_t *) epoch_json->valuestring, 64, decoded, sizeof(decoded))))
    {
        authenticationserverWipeJsonStrings(json);
        cJSON_Delete(json);
        return authenticationserverCreateErrorResponseFrame(l, correlation_id, "invalid-auth-request");
    }
    authenticationserver_tstate_t *ts          = tunnelGetState(t);
    authenticationserver_lstate_t *ls          = lineGetState(l, t);
    int64_t                        version     = 0;
    const cJSON                   *feature     = cJSON_GetObjectItemCaseSensitive(json, "brotli");
    const bool                     distributed = cJSON_GetObjectItemCaseSensitive(json, "sync") != NULL;
    if (ls->subscription != NULL ||
        (distributed &&
         (jsonGetObjectIntegerInRange(json, "sync", kAuthenticationSyncVersion, kAuthenticationSyncVersion, &version) !=
              kJsonValuePresent ||
          ! cJSON_IsBool(feature) || ts->lineage[0] == 0)) ||
        (! distributed && (feature != NULL || ts->storage != NULL)))
    {
        authenticationserverWipeJsonStrings(json);
        cJSON_Delete(json);
        return authenticationserverCreateErrorResponseFrame(l, correlation_id, "unsupported-sync-protocol");
    }
    const bool                      brotli = ts->brotli_enabled && cJSON_IsTrue(feature);
    const char                     *error;
    authenticationserver_session_t *new_session =
        authenticationserverSessionCreate(t,
                                          name_json->valuestring,
                                          secret_json->valuestring,
                                          epoch_json != NULL ? (const uint8_t *) epoch_json->valuestring : NULL,
                                          &error);
    authenticationserverWipeJsonStrings(json);
    cJSON_Delete(json);

    if (UNLIKELY(new_session == NULL))
    {
        return authenticationserverCreateErrorResponseFrame(l, correlation_id, error);
    }

    uint8_t response[kAuthenticationSyncSessionBytes];
    memoryCopy(response, new_session->token, 64);
    memoryCopy(response + 64, new_session->accounting_epoch, 64);
    if (distributed)
    {
        new_session->distributed       = true;
        new_session->brotli_negotiated = brotli;
        new_session->subscriber        = l;
        lineRef(l);
        ls->subscription = t;
        memoryCopy(ls->session_token, new_session->token, 64);
        authenticationserverPolicyStartLocked(t);
        memoryCopy(response + 128, ts->lineage, 32);
        memoryCopy(response + 160, ts->api_instance_id, 16);
        response[176] = kAuthenticationSyncVersion;
        response[177] = brotli ? 1 : 0;
        PUT_BE64(response + 178, authenticationserverAccountingTimeMS(ts));
        PUT_BE32(response + 186,
                 new_session->allow_stats_push && ! new_session->accounting_client->live_disabled ? ts->live_interval_ms
                                                                                                  : 0U);
    }
    sbuf_t *result = authenticationserverCreateResponseFrame(
        l, kAuthenticationServerResponseTypeSession, correlation_id, response, distributed ? sizeof(response) : 128U);
    memorySecureZero(response, sizeof(response));
    return result;
}
