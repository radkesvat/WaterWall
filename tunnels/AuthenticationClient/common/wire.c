#include "internal.h"

#include "../../Internals/AuthenticationCommon/codec.h"
#include "loggers/network_logger.h"
#include "tunnel_stream.h"
#include "wendian.h"

static const char *authenticationclientRequestTypeName(uint8_t request_type)
{
    switch (request_type)
    {
    case kAuthenticationClientRequestTypePing:
        return "Ping";
    case kAuthenticationClientRequestTypeGetUserBySHA256Hex:
        return "GetUserBySHA256Hex";
    case kAuthenticationClientRequestTypeGetUserBySHA256Base64:
        return "GetUserBySHA256Base64";
    case kAuthenticationClientRequestTypeGetUserBySHA256:
        return "GetUserBySHA256";
    case kAuthenticationClientRequestTypeGetUserBySHA224Hex:
        return "GetUserBySHA224Hex";
    case kAuthenticationClientRequestTypeGetUserBySHA224Base64:
        return "GetUserBySHA224Base64";
    case kAuthenticationClientRequestTypeGetUserBySHA224:
        return "GetUserBySHA224";
    case kAuthenticationClientRequestTypeGetUserByPassword:
        return "GetUserByPassword";
    case kAuthenticationClientRequestTypeAddNewUser:
        return "AddNewUser";
    case kAuthenticationClientRequestTypeUpdateUser:
        return "UpdateUser";
    case kAuthenticationClientRequestTypeGetUsersPage:
        return "GetUsersPage";
    case kAuthenticationClientRequestTypeAuthenticate:
        return "Authenticate";
    case kAuthenticationClientRequestTypePushUserStats:
        return "PushUserStats";
    case kAuthenticationRequestTypeInstalled:
        return "Installed";
    case kAuthenticationRequestTypeLive:
        return "Live";
    default:
        return "Unknown";
    }
}

static sbuf_t *authenticationclientCreateRequestMessage(line_t *l, uint8_t request_type, uint32_t correlation_id,
                                                        const uint8_t *request_data, uint32_t request_data_len,
                                                        const uint8_t token[kAuthenticationClientSessionTokenSize])
{
    const uint32_t frame_len   = kAuthenticationClientRequestHeaderSize + request_data_len;
    const uint32_t message_len = kAuthenticationClientRequestEnvelopeHeaderSize + frame_len;

    // Protocol limits are intentionally far below UINT32_MAX; revisit if those limits grow.
    if (UNLIKELY(request_data_len > kAuthenticationClientMaxRequestData ||
                 frame_len > kAuthenticationClientMaxMessagePayload))
    {
        LOGW("AuthenticationClient: refusing oversized request (request_type=%u, data_bytes=%u, "
             "data_limit_bytes=%u, frame_bytes=%u, frame_limit_bytes=%u)",
             (unsigned) request_type,
             request_data_len,
             (unsigned) kAuthenticationClientMaxRequestData,
             frame_len,
             (unsigned) kAuthenticationClientMaxMessagePayload);
        return NULL;
    }

    sbuf_t *message = bufferpoolGetLargeBuffer(lineGetBufferPool(l));
    message         = sbufReserveSpace(message, message_len);
    sbufSetLength(message, message_len);

    uint8_t *ptr = sbufGetMutablePtr(message);
    PUT_BE32(ptr, message_len - kAuthenticationClientMessageHeaderSize);
    memoryCopy(ptr + kAuthenticationClientMessageHeaderSize, token, kAuthenticationClientSessionTokenSize);

    uint8_t *frame = ptr + kAuthenticationClientRequestEnvelopeHeaderSize;
    frame[0]       = request_type;
    PUT_BE32(frame + 1, correlation_id);
    PUT_BE32(frame + 1 + kAuthenticationClientCorrelationIdSize, request_data_len);
    if (request_data_len > 0)
    {
        memoryCopy(frame + kAuthenticationClientRequestHeaderSize, request_data, request_data_len);
    }

    return message;
}

/* One generated control envelope can be larger than a stream handoff.
 * Its correlation is already pending. Publish the suffix before sending and
 * keep other producers stopped until the last piece has moved. */
bool authenticationclientWriteRequest(tunnel_t *t, line_t *line, authenticationclient_lstate_t *ls)
{
    sbuf_t    *piece = tunnelTakeStreamPiece(line, &ls->request);
    const bool more  = ls->request != NULL;
    tunnelNextUpstreamPayload(t, line, piece);
    if (! more || ! lineCanStartWork(line, t))
        return ! more;

    if (tunnelYieldWriter(t, line, true) == kTunnelFlowStopped)
        tunnelFailLine(t, line);
    return false;
}

bool authenticationclientSendRequest(tunnel_t *t, uint8_t request_type, const uint8_t *request_data,
                                     uint32_t request_data_len)
{
    authenticationclient_tstate_t *ts                                           = tunnelGetState(t);
    uint8_t                        token[kAuthenticationClientSessionTokenSize] = {0};
    uint32_t                       correlation_id                               = 0;
    // A previously admitted batch can encounter pressure after its first request.
    if (! authenticationclientCanProduce(t))
        return false;
    uint64_t                       now_ms                                       = wloopNowMonotonicMS(getWorkerLoop(0));

    mutexLock(&ts->control_mutex);
    /* Worker 0 clears write_admitted and the control line together on
     * both local close and received Finish, before scheduling a retry. */
    if (UNLIKELY(! authenticationclientRequestMayBeSentLocked(ts, request_type)))
    {
        if (ts->verbose)
        {
            LOGD("AuthenticationClient: not sending %s request; started=%s stopping=%s write-admitted=%s "
                 "authenticated=%s write-paused=%s control-line=%s",
                 authenticationclientRequestTypeName(request_type),
                 boolToTrueFalse(ts->started),
                 boolToTrueFalse(ts->stopping),
                 boolToTrueFalse(ts->write_admitted),
                 boolToTrueFalse(ts->authenticated),
                 boolToTrueFalse(ts->write_paused),
                 ts->control_line != NULL ? "present" : "none");
        }
        mutexUnlock(&ts->control_mutex);
        return false;
    }

    correlation_id = ts->next_correlation_id++;
    if (UNLIKELY(ts->next_correlation_id == 0))
    {
        ts->next_correlation_id = 1U;
    }

    if (UNLIKELY(! authenticationclientPendingAppend(ts, correlation_id, request_type, now_ms)))
    {
        const uint32_t pending_count = ts->pending_count;
        const uint32_t pending_limit = ts->max_pending_requests;
        mutexUnlock(&ts->control_mutex);
        LOGW("AuthenticationClient: refusing request: pending request admission failed "
             "(request_type=%u, pending_requests=%u, max_pending_requests=%u)",
             (unsigned) request_type,
             pending_count,
             pending_limit);
        return false;
    }
    authenticationclientMarkRequestInFlightLocked(ts, request_type, true);

    if (request_type != kAuthenticationClientRequestTypeAuthenticate)
    {
        memoryCopy(token, ts->token, sizeof(token));
    }

    const bool brotli = ts->brotli_negotiated;
    line_t    *line   = ts->control_line;
    assert(line != NULL && lineIsAlive(line));
    lineRef(line);
    mutexUnlock(&ts->control_mutex);

    authenticationclientUpdateRequestTimer(t);

    sbuf_t *message = authenticationclientCreateRequestMessage(
        line, request_type, correlation_id, request_data, request_data_len, token);
    if (UNLIKELY(message == NULL))
    {
        authenticationclientRemovePendingById(t, correlation_id);

        lineUnref(line);
        return false;
    }

    if (ts->verbose)
    {
        LOGD("AuthenticationClient: sending %s request correlation-id=%u payload=%u",
             authenticationclientRequestTypeName(request_type),
             (unsigned int) correlation_id,
             (unsigned int) request_data_len);
    }

    if (brotli)
        authenticationCodecEncode(message, kAuthenticationClientRequestEnvelopeHeaderSize, ts->compression_min_bytes);
    if (tunnelStreamNeedsSplit(message))
    {
        authenticationclient_lstate_t *ls = lineGetState(line, t);
        assert(ls->request == NULL);
        ls->request = message;
        mutexLock(&ts->control_mutex);
        ts->write_paused = true;
        mutexUnlock(&ts->control_mutex);
        discard authenticationclientWriteRequest(t, line, ls);
    }
    else
        tunnelNextUpstreamPayload(t, line, message);
    bool alive = lineCanStartWork(line, t);
    if (UNLIKELY(! alive) && ts->verbose)
    {
        LOGD("AuthenticationClient: control line closed while sending %s request correlation-id=%u",
             authenticationclientRequestTypeName(request_type),
             (unsigned int) correlation_id);
    }
    lineUnref(line);
    return alive;
}

static bool authenticationclientSendJsonRequest(tunnel_t *t, uint8_t request_type, cJSON *json)
{
    char      *text      = cJSON_PrintUnformatted(json);
    const bool sensitive = request_type == kAuthenticationClientRequestTypeAuthenticate;
    if (sensitive)
    {
        cJSON *secret = cJSON_GetObjectItemCaseSensitive(json, "secret");
        if (cJSON_IsString(secret) && secret->valuestring != NULL)
            memorySecureZero(secret->valuestring, strlen(secret->valuestring) + 1);
    }
    cJSON_Delete(json);
    if (UNLIKELY(text == NULL))
    {
        return false;
    }

    const size_t length = stringLength(text);
    bool         ok     = authenticationclientSendRequest(t, request_type, (const uint8_t *) text, (uint32_t) length);
    if (sensitive)
        memorySecureZero(text, length + 1);
    cJSON_free(text);
    return ok;
}

bool authenticationclientSendAuthenticate(tunnel_t *t)
{
    authenticationclient_tstate_t *ts = tunnelGetState(t);

    cJSON  *json = cJSON_CreateObject();
    discard cJSON_AddStringToObject(json, "name", ts->name);
    discard cJSON_AddStringToObject(json, "secret", ts->secret);
    if (ts->accounting_epoch[0] != '\0')
        discard cJSON_AddStringToObject(json, "epoch", ts->accounting_epoch);

    if (ts->distributed)
    {
        discard cJSON_AddNumberToObject(json, "sync", kAuthenticationSyncVersion);
        discard cJSON_AddBoolToObject(json, "brotli", ts->brotli_enabled);
    }
    return authenticationclientSendJsonRequest(t, kAuthenticationClientRequestTypeAuthenticate, json);
}

bool authenticationclientSendPing(tunnel_t *t)
{
    static const char ping_request[] = "ping";

    return authenticationclientSendRequest(t,
                                           kAuthenticationClientRequestTypePing,
                                           (const uint8_t *) ping_request,
                                           (uint32_t) (sizeof(ping_request) - 1U));
}

static bool authenticationclientValidateResponsePayload(sbuf_t *payload)
{
    const uint8_t *ptr       = sbufGetRawPtr(payload);
    uint32_t       remaining = sbufGetLength(payload);
    uint32_t       offset    = 0;
    uint32_t       count     = 0;

    while (remaining > 0)
    {
        if (++count > kAuthenticationMaxFramesPerEnvelope)
            return false;
        if (UNLIKELY(remaining < kAuthenticationClientResponseHeaderSize))
        {
            LOGW("AuthenticationClient: rejecting response: truncated frame header (remaining_bytes=%u, "
                 "header_bytes=%u)",
                 remaining,
                 (unsigned) kAuthenticationClientResponseHeaderSize);
            return false;
        }

        const uint8_t *frame = ptr + offset;
        /* Any standalone compressed frame was already expanded. */
        if (authenticationCodecFlagged(frame[0]))
            return false;
        const uint32_t response_data_len = GET_BE32(frame + 1 + kAuthenticationClientCorrelationIdSize);
        if (UNLIKELY(response_data_len > kAuthenticationClientMaxResponsePayload))
        {
            LOGW("AuthenticationClient: rejecting response: frame data exceeds protocol limit "
                 "(declared_data_bytes=%u, limit_bytes=%u)",
                 response_data_len,
                 (unsigned) kAuthenticationClientMaxResponsePayload);
            return false;
        }
        if (UNLIKELY(response_data_len > remaining - kAuthenticationClientResponseHeaderSize))
        {
            LOGW("AuthenticationClient: rejecting response: incomplete frame data "
                 "(declared_data_bytes=%u, available_data_bytes=%u)",
                 response_data_len,
                 remaining - kAuthenticationClientResponseHeaderSize);
            return false;
        }

        const uint32_t consumed = kAuthenticationClientResponseHeaderSize + response_data_len;
        offset += consumed;
        remaining -= consumed;
    }

    return count != 0;
}

void authenticationclientProcessResponses(tunnel_t *t, line_t *l, stream_input_t *stream)
{
    authenticationclient_tstate_t *ts = tunnelGetState(t);

    while (streamAvailable(stream) >= kAuthenticationClientMessageHeaderSize)
    {
        const uint8_t *header = streamPeek(stream, kAuthenticationClientMessageHeaderSize);
        if (! header)
            return;
        const uint32_t message_body_len = GET_BE32(header);
        if (UNLIKELY(message_body_len < kAuthenticationClientRevisionHeaderSize))
        {
            LOGW("AuthenticationClient: reconnecting: response body smaller than protocol minimum "
                 "(body_bytes=%u, minimum_bytes=%u)",
                 message_body_len,
                 (unsigned) kAuthenticationClientRevisionHeaderSize);
            authenticationclientRecordFailure(t, kAuthenticationClientFailureInvalidResponse, 0);
            authenticationclientCloseControlLine(t, l);
            return;
        }
        if (UNLIKELY(message_body_len >
                     kAuthenticationClientMaxResponsePayload + kAuthenticationClientRevisionHeaderSize))
        {
            LOGW("AuthenticationClient: reconnecting: response body exceeds protocol limit "
                 "(body_bytes=%u, limit_bytes=%u)",
                 message_body_len,
                 (unsigned) (kAuthenticationClientMaxResponsePayload + kAuthenticationClientRevisionHeaderSize));
            authenticationclientRecordFailure(t, kAuthenticationClientFailureInvalidResponse, 0);
            authenticationclientCloseControlLine(t, l);
            return;
        }

        const size_t message_len = (size_t) kAuthenticationClientMessageHeaderSize + (size_t) message_body_len;
        if (streamAvailable(stream) < message_len)
        {
            return;
        }

        /* Include framing/JSON construction and subsequent lock waits in the
         * receipt-to-install elapsed time, including a maximum-sized pull. */
        const uint64_t received_at_ms = authenticationclientLocalTimeMS();
        sbuf_t        *payload        = streamTakeBytes(stream, message_len);
        if (! payload)
            return;
        sbufShiftRight(payload, kAuthenticationClientMessageHeaderSize);

        const uint8_t *revision_ptr    = sbufGetRawPtr(payload);
        const uint64_t config_revision = GET_BE64(revision_ptr);
        const uint64_t stats_revision  = GET_BE64(revision_ptr + sizeof(uint64_t));
        sbufShiftRight(payload, kAuthenticationClientRevisionHeaderSize);

        buffer_pool_t *pool       = lineGetBufferPool(l);
        const bool     compressed = sbufGetLength(payload) != 0 && authenticationCodecFlagged(sbufReadUI8(payload));
        if (UNLIKELY((compressed && (! ts->brotli_negotiated || ! authenticationCodecDecode(pool, &payload, false))) ||
                     ! authenticationclientValidateResponsePayload(payload)))
        {
            lineReuseBuffer(l, payload);
            authenticationclientRecordFailure(t, kAuthenticationClientFailureInvalidResponse, 0);
            authenticationclientCloseControlLine(t, l);
            return;
        }

        if (ts->verbose)
        {
            LOGD("AuthenticationClient: processing response message body=%u frame-payload=%zu config-revision=%" PRIu64
                 " stats-revision=%" PRIu64,
                 (unsigned int) message_body_len,
                 sbufGetLength(payload),
                 config_revision,
                 stats_revision);
        }

        const uint8_t *ptr       = sbufGetRawPtr(payload);
        uint32_t       remaining = sbufGetLength(payload);
        uint32_t       offset    = 0;
        while (remaining > 0)
        {
            const uint8_t *frame             = ptr + offset;
            const uint8_t  response_type     = frame[0];
            const uint32_t correlation_id    = GET_BE32(frame + 1);
            const uint32_t response_data_len = GET_BE32(frame + 1 + kAuthenticationClientCorrelationIdSize);
            const uint8_t *response_data     = frame + kAuthenticationClientResponseHeaderSize;

            if (! authenticationclientHandleResponseFrame(t,
                                                          l,
                                                          response_type,
                                                          correlation_id,
                                                          response_data,
                                                          response_data_len,
                                                          config_revision,
                                                          stats_revision,
                                                          received_at_ms))
            {
                if (compressed)
                    memorySecureZero(sbufGetMutablePtr(payload), sbufGetLength(payload));
                bufferpoolReuseBuffer(pool, payload);
                return;
            }
            const uint32_t consumed = kAuthenticationClientResponseHeaderSize + response_data_len;
            offset += consumed;
            remaining -= consumed;
        }

        if (compressed)
            memorySecureZero(sbufGetMutablePtr(payload), sbufGetLength(payload));
        bufferpoolReuseBuffer(pool, payload);
    }
}
