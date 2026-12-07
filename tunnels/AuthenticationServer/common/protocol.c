#include "../../Internals/AuthenticationCommon/credentials.h"
#include "../../Internals/AuthenticationCommon/stream.h"
#include "AuthenticationServer/api.h"
#include "modules/dispatcher.h"
#include "structure.h"

#include "loggers/network_logger.h"

static void authenticationserverWriteNetworkUI32(uint8_t *dest, uint32_t value)
{
    uint32_t network_value = htonl(value);
    sbufByteCopy(dest, &network_value, sizeof(network_value));
}

static uint32_t authenticationserverReadNetworkUI32(const uint8_t *src)
{
    uint32_t network_value = 0;
    sbufByteCopy(&network_value, src, sizeof(network_value));
    return ntohl(network_value);
}

static void authenticationserverWriteNetworkUI64(uint8_t *dest, uint64_t value)
{
    dest[0] = (uint8_t) (value >> 56U);
    dest[1] = (uint8_t) (value >> 48U);
    dest[2] = (uint8_t) (value >> 40U);
    dest[3] = (uint8_t) (value >> 32U);
    dest[4] = (uint8_t) (value >> 24U);
    dest[5] = (uint8_t) (value >> 16U);
    dest[6] = (uint8_t) (value >> 8U);
    dest[7] = (uint8_t) value;
}

sbuf_t *authenticationserverCreateResponseFrame(line_t *l, uint8_t response_type,
                                                const uint8_t  correlation_id[kAuthenticationServerCorrelationIdSize],
                                                const uint8_t *response_data, uint32_t response_data_len)
{
    if (UNLIKELY(response_data_len > kAuthenticationServerMaxResponsePayload - kAuthenticationServerResponseHeaderSize))
    {
        LOGW("AuthenticationServer: refusing response frame: payload limit exceeded "
             "(response_data_bytes=%u, data_limit_bytes=%u, frame_limit_bytes=%u)",
             response_data_len,
             (unsigned) (kAuthenticationServerMaxResponsePayload - kAuthenticationServerResponseHeaderSize),
             (unsigned) kAuthenticationServerMaxResponsePayload);
        return NULL;
    }

    const uint32_t frame_len = kAuthenticationServerResponseHeaderSize + response_data_len;
    buffer_pool_t *pool      = lineGetBufferPool(l);
    sbuf_t        *frame     = bufferpoolGetBestFit(pool, frame_len, bufferpoolGetSmallBufferPadding(pool));
    sbufSetLength(frame, frame_len);

    uint8_t *ptr = sbufGetMutablePtr(frame);
    ptr[0]       = response_type;
    memoryCopy(ptr + 1, correlation_id, kAuthenticationServerCorrelationIdSize);
    authenticationserverWriteNetworkUI32(ptr + 1 + kAuthenticationServerCorrelationIdSize, response_data_len);

    if (response_data_len > 0)
    {
        memoryCopy(ptr + kAuthenticationServerResponseHeaderSize, response_data, response_data_len);
    }

    return frame;
}

sbuf_t *authenticationserverCreateErrorResponseFrame(
    line_t *l, const uint8_t correlation_id[kAuthenticationServerCorrelationIdSize], const char *error)
{
    return authenticationserverCreateResponseFrame(l,
                                                   kAuthenticationServerResponseTypeError,
                                                   correlation_id,
                                                   (const uint8_t *) error,
                                                   (uint32_t) stringLength(error));
}

static bool authenticationserverResponseDataTooLarge(size_t response_data_len)
{
    return response_data_len > kAuthenticationServerMaxResponsePayload - kAuthenticationServerResponseHeaderSize;
}

char *authenticationserverSerializeResponseJson(const cJSON *json)
{
    /* cJSON's preallocated printer needs up to five spare bytes. No failed
     * attempt is retained while allocating the next, capped attempt. */
    const size_t maximum  = kAuthenticationServerMaxResponsePayload - kAuthenticationServerResponseHeaderSize + 6U;
    size_t       capacity = 4096;
    for (;;)
    {
        char *text = cJSON_malloc(capacity);
        if (cJSON_PrintPreallocated((cJSON *) json, text, (int) capacity, false) &&
            ! authenticationserverResponseDataTooLarge(stringLength(text)))
            return text;
        memorySecureZero(text, capacity);
        cJSON_free(text);
        if (capacity == maximum)
            return NULL;
        capacity = min(capacity * 2U, maximum);
    }
}

sbuf_t *authenticationserverCreateUserJsonResponseFrame(
    line_t *l, const uint8_t correlation_id[kAuthenticationServerCorrelationIdSize], cJSON *user_json,
    const char *module_name)
{
    if (UNLIKELY(user_json == NULL))
    {
        return authenticationserverCreateErrorResponseFrame(l, correlation_id, "user-not-found");
    }

    char *user_json_text = authenticationserverSerializeResponseJson(user_json);
    authenticationserverWipeJsonStrings(user_json);
    cJSON_Delete(user_json);

    if (UNLIKELY(user_json_text == NULL))
    {
        LOGW("AuthenticationServer: %s failed to serialize matching user", module_name);
        return authenticationserverCreateErrorResponseFrame(l, correlation_id, "user-json-serialize-failed");
    }

    const size_t user_json_text_len = stringLength(user_json_text);
    sbuf_t      *response           = authenticationserverCreateResponseFrame(l,
                                                               kAuthenticationServerResponseTypeUser,
                                                               correlation_id,
                                                               (const uint8_t *) user_json_text,
                                                               (uint32_t) user_json_text_len);
    memorySecureZero(user_json_text, user_json_text_len);
    cJSON_free(user_json_text);
    return response;
}

bool authenticationserverUserJsonWireGuardAllowedIpsValid(const cJSON *user_json)
{
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(user_json, "wireguard-allowed-ips");

    if (item == NULL || cJSON_IsNull(item))
    {
        return true;
    }
    if (UNLIKELY(! cJSON_IsString(item) || item->valuestring == NULL))
    {
        return false;
    }
    return userWireGuardAllowedIpsStringValid(item->valuestring);
}

void authenticationserverCloseLine(tunnel_t *t, line_t *l, authenticationserver_lstate_t *ls, const char *reason)
{
    // Reasons contain only local diagnostic text and measured scalars, never peer text or credentials.
    LOGW("AuthenticationServer: closing logical connection: %s (retained_input_bytes=%zu, "
         "retained_input_charge_bytes=%zu)",
         reason,
         bufferstreamGetLength(&ls->read_stream),
         bufferstreamGetCharge(&ls->read_stream));

    authenticationserverLinestateDestroy(ls);
    tunnelPrevDownStreamFinish(t, l);
}

bool authenticationserverFlushResponses(tunnel_t *t, line_t *l, authenticationserver_lstate_t *ls)
{
    if (ls->response_draining)
    {
        return true;
    }
    ls->response_draining = true;
    while (! ls->response_paused)
    {
        if (ls->active_response == NULL)
        {
            ls->active_response = bufferqueuePopFrontReserved(&ls->response_queue, &ls->active_response_cost);
            if (ls->active_response == NULL)
            {
                break;
            }
        }
        sbuf_t        *backing   = ls->active_response;
        const uint32_t remaining = sbufGetLength(backing);
        const uint32_t length    = min(remaining, (uint32_t) kAuthenticationServerOutputChunkSize);
        sbuf_t        *chunk;
        if (length == remaining)
        {
            chunk               = backing;
            ls->active_response = NULL;
            bufferbudgetReservationRelease(&ls->active_response_cost);
        }
        else
        {
            chunk = bufferpoolGetBestFit(ls->pool, length, bufferpoolGetSmallBufferPadding(ls->pool));
            sbufSetLength(chunk, length);
            memoryCopy(sbufGetMutablePtr(chunk), sbufGetRawPtr(backing), length);
            sbufShiftRight(backing, length);
            bufferbudgetReservationSetBytes(&ls->active_response_cost, remaining - length);
        }
        /* A final tail of a large backing allocation must also be compacted;
         * transports budget allocation charge, not just its remaining length. */
        buffer_pool_fit_t fit;
        const bool fits = bufferpoolQueryBestFit(ls->pool, length, bufferpoolGetSmallBufferPadding(ls->pool), &fit);
        assert(fits);
        discard fits;
        if (sbufGetAllocationCharge(chunk) > fit.allocation_charge)
        {
            sbuf_t *compact = bufferpoolGetBestFit(ls->pool, length, bufferpoolGetSmallBufferPadding(ls->pool));
            sbufSetLength(compact, length);
            memoryCopy(sbufGetMutablePtr(compact), sbufGetRawPtr(chunk), length);
            bufferpoolReuseBuffer(ls->pool, chunk);
            chunk = compact;
        }
        /* Finish can retire this endpoint while an intermediate node still drains the borrowed line. */
        if (UNLIKELY(! lineCallWithRefWithBuf(l, tunnelPrevDownStreamPayload, t, chunk) || ! ls->response_draining))
        {
            return false;
        }
    }
    ls->response_draining = false;
    return true;
}

static bool authenticationserverSendOrQueueResponse(tunnel_t *t, line_t *l, authenticationserver_lstate_t *ls,
                                                    sbuf_t *response)
{
    if (! bufferqueueTryPushBack(&ls->response_queue, &response))
    {
        lineReuseBuffer(l, response);
        authenticationserverCloseLine(t, l, ls, "response storage limit");
        return false;
    }
    return authenticationserverFlushResponses(t, l, ls);
}

static bool authenticationserverReadMessageHeader(authenticationserver_lstate_t *ls, uint32_t *message_body_len)
{
    uint8_t header[kAuthenticationServerMessageHeaderSize];

    if (bufferstreamGetLength(&ls->read_stream) < kAuthenticationServerMessageHeaderSize)
    {
        return false;
    }

    bufferstreamCopyBytesAt(&ls->read_stream, 0, header, sizeof(header));
    *message_body_len = authenticationserverReadNetworkUI32(header);
    return true;
}

bool authenticationserverInputTokenValid(tunnel_t *t, buffer_stream_t *stream, const sbuf_t *input)
{
    const size_t buffered = bufferstreamGetLength(stream);
    const size_t incoming = input == NULL ? 0 : sbufGetLength(input);
    if (buffered < kAuthenticationServerRequestEnvelopeHeaderSize &&
        incoming < kAuthenticationServerRequestEnvelopeHeaderSize - buffered)
        return false;
    uint8_t      header[kAuthenticationServerRequestEnvelopeHeaderSize];
    const size_t prefix = min(buffered, sizeof(header));
    if (prefix != 0)
        bufferstreamCopyBytesAt(stream, 0, header, prefix);
    if (prefix < sizeof(header))
        memoryCopy(header + prefix, sbufGetRawPtr(input), sizeof(header) - prefix);
    authenticationserver_tstate_t *ts = tunnelGetState(t);
    rwlockReadLock(&ts->state_lock);
    const bool valid =
        authenticationserverSessionFindByTokenLocked(t, header + kAuthenticationServerMessageHeaderSize) != NULL;
    rwlockReadUnlock(&ts->state_lock);
    return valid;
}

/* Nested input cannot drain now. Inspect every retained envelope boundary so
 * one valid token cannot lend its larger allowance to an unknown successor.
 * Incomplete headers and all unvalidated envelopes share the small allowance. */
bool authenticationserverInputAllowance(tunnel_t *t, buffer_stream_t *stream, const sbuf_t *input, bool *ordinary_out)
{
    const size_t buffered = bufferstreamGetLength(stream);
    const size_t incoming = input == NULL ? 0 : sbufGetLength(input);
    const size_t maximum  = kAuthenticationServerMaxMessagePayload + kAuthenticationServerRequestEnvelopeHeaderSize +
                           kAuthenticationStreamReentryHeadroom;
    const size_t preauth = kAuthenticationPreAuthPayloadLimit + kAuthenticationServerRequestEnvelopeHeaderSize;
    *ordinary_out        = false;
    if (buffered > maximum || incoming > maximum - buffered)
        return false;
    const size_t                   total       = buffered + incoming;
    size_t                         unvalidated = 0;
    authenticationserver_tstate_t *ts          = tunnelGetState(t);
    for (size_t offset = 0; offset < total;)
    {
        const size_t available = total - offset;
        if (available < kAuthenticationServerRequestEnvelopeHeaderSize)
            return available <= preauth - unvalidated;
        uint8_t      header[kAuthenticationServerRequestEnvelopeHeaderSize];
        const size_t from_stream = offset < buffered ? min(sizeof(header), buffered - offset) : 0;
        if (from_stream != 0)
            bufferstreamCopyBytesAt(stream, offset, header, from_stream);
        if (from_stream < sizeof(header))
        {
            const size_t input_offset = offset + from_stream - buffered;
            memoryCopy(header + from_stream, sbufGetRawPtr(input) + input_offset, sizeof(header) - from_stream);
        }
        const uint32_t body = authenticationserverReadNetworkUI32(header);
        if (body < kAuthenticationServerSessionTokenSize ||
            body > kAuthenticationServerSessionTokenSize + kAuthenticationServerMaxMessagePayload)
            return false;
        rwlockReadLock(&ts->state_lock);
        const bool valid =
            authenticationserverSessionFindByTokenLocked(t, header + kAuthenticationServerMessageHeaderSize) != NULL;
        rwlockReadUnlock(&ts->state_lock);
        const size_t retained = min(available, (size_t) body + kAuthenticationServerMessageHeaderSize);
        if (valid)
            *ordinary_out = true;
        else
        {
            if (body > kAuthenticationServerSessionTokenSize + kAuthenticationPreAuthPayloadLimit ||
                retained > preauth - unvalidated)
                return false;
            unvalidated += retained;
        }
        offset += retained;
    }
    return true;
}

static sbuf_t *authenticationserverCreateResponseMessage(line_t *l)
{
    buffer_pool_t *pool    = lineGetBufferPool(l);
    sbuf_t        *message = bufferpoolGetBestFit(
        pool, kAuthenticationServerResponseEnvelopeHeaderSize, bufferpoolGetSmallBufferPadding(pool));

    message = sbufReserveSpace(message, kAuthenticationServerResponseEnvelopeHeaderSize);
    sbufSetLength(message, kAuthenticationServerResponseEnvelopeHeaderSize);
    return message;
}

static bool authenticationserverAppendResponseFrame(line_t *l, sbuf_t **message, sbuf_t *frame)
{
    const uint32_t message_len = sbufGetLength(*message);
    const uint32_t frame_len   = sbufGetLength(frame);
    const uint32_t payload_len = message_len - kAuthenticationServerResponseEnvelopeHeaderSize;

    if (UNLIKELY(frame_len > kAuthenticationServerMaxResponsePayload ||
                 payload_len > kAuthenticationServerMaxResponsePayload - frame_len))
    {
        LOGW("AuthenticationServer: response payload would exceed %u bytes",
             (unsigned int) kAuthenticationServerMaxResponsePayload);
        lineReuseBuffer(l, frame);
        return false;
    }

    const uint32_t needed = message_len + frame_len;
    if (sbufGetWritableCapacity(*message) < needed)
    {
        const uint32_t maximum =
            kAuthenticationServerMaxResponsePayload + kAuthenticationServerResponseEnvelopeHeaderSize;
        uint32_t capacity = sbufGetWritableCapacity(*message);
        while (capacity < needed)
            capacity = capacity > maximum / 2U ? maximum : capacity * 2U;
        *message = sbufReserveSpace(*message, capacity);
    }
    sbufSetLength(*message, message_len + frame_len);
    memoryCopyLarge(sbufGetMutablePtr(*message) + message_len, sbufGetRawPtr(frame), frame_len);
    lineReuseBuffer(l, frame);
    return true;
}

static void authenticationserverFinalizeResponseMessage(sbuf_t *message, uint64_t config_revision,
                                                        uint64_t stats_revision)
{
    const uint32_t message_len = sbufGetLength(message);
    uint8_t       *ptr         = sbufGetMutablePtr(message);

    assert(message_len >= kAuthenticationServerResponseEnvelopeHeaderSize);

    authenticationserverWriteNetworkUI32(ptr, message_len - kAuthenticationServerMessageHeaderSize);
    authenticationserverWriteNetworkUI64(ptr + kAuthenticationServerMessageHeaderSize, config_revision);
    authenticationserverWriteNetworkUI64(ptr + kAuthenticationServerMessageHeaderSize + sizeof(uint64_t),
                                         stats_revision);
}

typedef struct authenticationserver_frame_s
{
    const authenticationserver_module_t *module;
    const uint8_t                       *correlation_id, *data;
    uint32_t                             length;
    uint8_t                              type;
} authenticationserver_frame_t;

static bool authenticationserverValidateRequestPayload(
    sbuf_t *payload, authenticationserver_frame_t frames[kAuthenticationServerMaxFramesPerEnvelope], size_t *count,
    bool *write_lock)
{
    const uint8_t *ptr       = sbufGetRawPtr(payload);
    size_t         remaining = sbufGetLength(payload);
    *count                   = 0;
    *write_lock              = false;
    while (remaining != 0)
    {
        if (*count == kAuthenticationServerMaxFramesPerEnvelope || remaining < kAuthenticationServerRequestHeaderSize)
            return false;
        const uint32_t length = authenticationserverReadNetworkUI32(ptr + 1 + kAuthenticationServerCorrelationIdSize);
        if (length > kAuthenticationServerMaxRequestData || length > remaining - kAuthenticationServerRequestHeaderSize)
            return false;
        const authenticationserver_module_t *module = authenticationserverFindModule(ptr[0]);
        frames[(*count)++]                          = (authenticationserver_frame_t) {.module         = module,
                                                                                      .type           = ptr[0],
                                                                                      .correlation_id = ptr + 1,
                                                                                      .data   = ptr + kAuthenticationServerRequestHeaderSize,
                                                                                      .length = length};
        *write_lock |= module != NULL && module->write_lock;
        const size_t consumed = kAuthenticationServerRequestHeaderSize + length;
        ptr += consumed;
        remaining -= consumed;
    }
    return *count != 0;
}

static bool authenticationserverBuildResponseMessageLocked(tunnel_t *t, line_t *l,
                                                           const uint8_t token[kAuthenticationServerSessionTokenSize],
                                                           sbuf_t *payload, const authenticationserver_frame_t *frames,
                                                           size_t frame_count, sbuf_t **response_out)
{
    authenticationserver_tstate_t  *ts                = tunnelGetState(t);
    authenticationserver_session_t *session           = authenticationserverSessionFindByTokenLocked(t, token);
    uint32_t                        count             = 0;
    sbuf_t                         *response          = authenticationserverCreateResponseMessage(l);
    bool                            authenticate_seen = false;

    /* The token may have been replaced while the large envelope was arriving. */
    if (session == NULL && sbufGetLength(payload) > kAuthenticationPreAuthPayloadLimit)
    {
        lineReuseBuffer(l, response);
        return false;
    }

    authenticationserverSessionTouch(session, getTickMS());

    if (ts->verbose)
    {
        LOGD("AuthenticationServer: building response for request message payload=%zu session=%s",
             sbufGetLength(payload),
             session != NULL && session->client_name != NULL ? session->client_name : "none");
    }

    for (uint32_t pass = 0; pass < 2U; ++pass)
    {
        const bool write_pass = pass == 0U;
        for (size_t i = 0; i < frame_count; ++i)
        {
            const authenticationserver_frame_t *frame          = &frames[i];
            const uint8_t                       request_type   = frame->type;
            const uint8_t                      *correlation_id = frame->correlation_id;
            sbuf_t                             *response_frame = NULL;
            if ((frame->module != NULL && frame->module->mutates_store) != write_pass)
                continue;
            if (UNLIKELY(request_type == kAuthenticationServerRequestTypeAuthenticate &&
                         (session != NULL || authenticate_seen)))
            {
                response_frame =
                    authenticationserverCreateErrorResponseFrame(l, correlation_id, "already-authenticated");
            }
            else
            {
                response_frame = authenticationserverDispatchModule(
                    frame->module, correlation_id, t, l, session, frame->data, frame->length);
            }
            if (request_type == kAuthenticationServerRequestTypeAuthenticate)
            {
                authenticate_seen = true;
                if (response_frame != NULL && sbufReadUI8(response_frame) != kAuthenticationServerResponseTypeSession)
                {
                    authenticationserver_lstate_t *ls = lineGetState(l, t);
                    ls->reject_further_input          = true;
                }
            }

            if (UNLIKELY(response_frame == NULL))
            {
                LOGW("AuthenticationServer: module for request type %u did not return a response frame",
                     (unsigned int) request_type);
                lineReuseBuffer(l, response);
                return false;
            }

            /* Preserve one correlated refusal slot for every remaining frame.
             * A large read after a committed mutation must not discard the
             * mutation's acknowledgement or close an otherwise valid envelope. */
            static const char too_large[] = "response-too-large";
            const size_t      error_size  = kAuthenticationServerResponseHeaderSize + sizeof(too_large) - 1U;
            const size_t      reserved    = (frame_count - count - 1U) * error_size;
            const size_t      used        = sbufGetLength(response) - kAuthenticationServerResponseEnvelopeHeaderSize;
            if (sbufGetLength(response_frame) > kAuthenticationServerMaxResponsePayload - reserved - used)
            {
                lineReuseBuffer(l, response_frame);
                response_frame = authenticationserverCreateErrorResponseFrame(l, correlation_id, too_large);
            }

            if (UNLIKELY(! authenticationserverAppendResponseFrame(l, &response, response_frame)))
            {
                lineReuseBuffer(l, response);
                return false;
            }

            ++count;
        }
    }

    authenticationserverFinalizeResponseMessage(response, ts->store.config_revision, ts->store.stats_revision);
    *response_out = response;

    if (ts->verbose)
    {
        LOGD("AuthenticationServer: processed %u request frame(s); response bytes=%zu config-revision=%" PRIu64
             " stats-revision=%" PRIu64,
             (unsigned int) count,
             sbufGetLength(response),
             ts->store.config_revision,
             ts->store.stats_revision);
    }
    return true;
}

static bool authenticationserverBuildResponseMessage(tunnel_t *t, line_t *l,
                                                     const uint8_t token[kAuthenticationServerSessionTokenSize],
                                                     sbuf_t *payload, sbuf_t **response_out)
{
    authenticationserver_tstate_t *ts     = tunnelGetState(t);
    bool                           result = false;

    authenticationserver_frame_t frames[kAuthenticationServerMaxFramesPerEnvelope];
    size_t                       count;
    bool                         write_lock;
    if (LIKELY(authenticationserverValidateRequestPayload(payload, frames, &count, &write_lock)))
    {
        /* Anonymous non-public operations only produce bounded refusals. Check
         * their token under a shared lock before admitting exclusive work. A
         * session pointer never survives the unlock; dispatch revalidates it. */
        rwlockReadLock(&ts->state_lock);
        if (write_lock)
        {
            bool public_write = false;
            for (size_t i = 0; i < count; ++i)
                public_write |=
                    frames[i].module != NULL && frames[i].module->write_lock && frames[i].module->public_access;
            write_lock = public_write || authenticationserverSessionFindByTokenLocked(t, token) != NULL;
            if (write_lock)
            {
                rwlockReadUnlock(&ts->state_lock);
                rwlockWriteLock(&ts->state_lock);
            }
        }
        result = authenticationserverBuildResponseMessageLocked(t, l, token, payload, frames, count, response_out);
        if (write_lock)
        {
            rwlockWriteUnlock(&ts->state_lock);
        }
        else
        {
            rwlockReadUnlock(&ts->state_lock);
        }
    }
    return result;
}

bool authenticationserverProcessRequests(tunnel_t *t, line_t *l, authenticationserver_lstate_t *ls)
{
    authenticationserver_tstate_t *ts = tunnelGetState(t);
    assert(! ls->processing_requests);
    ls->processing_requests = true;

    while (true)
    {
        if (ls->reject_further_input)
        {
            if (bufferstreamGetLength(&ls->read_stream) != 0)
            {
                authenticationserverCloseLine(t, l, ls, "input after rejected authentication");
                return false;
            }
            ls->processing_requests = false;
            return true;
        }
        uint32_t message_body_len = 0;
        if (! authenticationserverReadMessageHeader(ls, &message_body_len))
        {
            ls->processing_requests = false;
            return true;
        }

        if (UNLIKELY(message_body_len < kAuthenticationServerSessionTokenSize))
        {
            char reason[160];
            snprintf(reason,
                     sizeof(reason),
                     "message body smaller than protocol minimum (body_bytes=%u, minimum_bytes=%u)",
                     message_body_len,
                     (unsigned) kAuthenticationServerSessionTokenSize);
            authenticationserverCloseLine(t, l, ls, reason);
            return false;
        }

        if (UNLIKELY(message_body_len > kAuthenticationServerMaxMessagePayload + kAuthenticationServerSessionTokenSize))
        {
            char reason[160];
            snprintf(reason,
                     sizeof(reason),
                     "message payload exceeds protocol limit (body_bytes=%u, limit_bytes=%u)",
                     message_body_len,
                     (unsigned) (kAuthenticationServerMaxMessagePayload + kAuthenticationServerSessionTokenSize));
            authenticationserverCloseLine(t, l, ls, reason);
            return false;
        }

        const size_t message_len = (size_t) kAuthenticationServerMessageHeaderSize + (size_t) message_body_len;
        if (bufferstreamGetLength(&ls->read_stream) < kAuthenticationServerRequestEnvelopeHeaderSize)
        {
            ls->processing_requests = false;
            return true;
        }
        if (message_body_len > kAuthenticationServerSessionTokenSize + kAuthenticationPreAuthPayloadLimit &&
            ! authenticationserverInputTokenValid(t, &ls->read_stream, NULL))
        {
            char reason[160];
            snprintf(reason,
                     sizeof(reason),
                     "unauthenticated message exceeds protocol limit (body_bytes=%u, limit_bytes=%u)",
                     message_body_len,
                     (unsigned) (kAuthenticationServerSessionTokenSize + kAuthenticationPreAuthPayloadLimit));
            authenticationserverCloseLine(t, l, ls, reason);
            return false;
        }
        if (bufferstreamGetLength(&ls->read_stream) < message_len)
        {
            ls->processing_requests = false;
            return true;
        }

        sbuf_t *payload = authenticationStreamReadExact(&ls->read_stream, (uint32_t) message_len);
        sbufShiftRight(payload, kAuthenticationServerMessageHeaderSize);

        uint8_t token[kAuthenticationServerSessionTokenSize];
        memoryCopy(token, sbufGetRawPtr(payload), sizeof(token));
        sbufShiftRight(payload, kAuthenticationServerSessionTokenSize);

        if (ts->verbose)
        {
            LOGD("AuthenticationServer: processing request message body=%u frame-payload=%zu",
                 (unsigned int) message_body_len,
                 sbufGetLength(payload));
        }

        sbuf_t *response = NULL;
        if (UNLIKELY(! authenticationserverBuildResponseMessage(t, l, token, payload, &response)))
        {
            lineReuseBuffer(l, payload);
            authenticationserverCloseLine(t, l, ls, "malformed request message");
            return false;
        }

        lineReuseBuffer(l, payload);

        if (UNLIKELY(! authenticationserverSendOrQueueResponse(t, l, ls, response)))
        {
            return false;
        }
    }
}
