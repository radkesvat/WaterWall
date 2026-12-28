#include "../../Internals/AuthenticationCommon/codec.h"
#include "../../Internals/AuthenticationCommon/credentials.h"
#include "../../Internals/AuthenticationCommon/stream.h"
#include "AuthenticationServer/api.h"
#include "modules/dispatcher.h"
#include "policy.h"
#include "store_internal.h"
#include "structure.h"
#include "tunnel_progress.h"

#include "loggers/network_logger.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"
#include "wendian.h"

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
    PUT_BE32(ptr + 1 + kAuthenticationServerCorrelationIdSize, response_data_len);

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

    tunnelCloseFrom(t, l);
}

/* A reversed handoff can still be queued after the caller returns. Keep
 * the charge of its last chunk until the worker has delivered it, including
 * any pressure or retirement it generated. */
static void settleResponse(authenticationserver_lstate_t *ls)
{
    if (ls->active_response != NULL || ls->active_response_cost.budget == NULL)
        return;
    bufferbudgetReservationRelease(&ls->active_response_cost);
    if (ls->reserved_charge != 0)
    {
        const size_t remaining = bufferbudgetGetUsage(&ls->response_budget).charge;
        assert(ls->reserved_charge >= remaining);
        discard atomicSubU64(&ls->response_owner->response_charge, ls->reserved_charge - remaining);
        ls->reserved_charge = remaining;
    }
}

static bool drainResponses(tunnel_t *t, line_t *l, authenticationserver_lstate_t *ls, bool fresh);

void authenticationserverResponseWritable(tunnel_t *t, line_t *l)
{
    discard drainResponses(t, l, lineGetState(l, t), false);
}

void authenticationserverProgress(tunnel_t *t, line_t *l)
{
    authenticationserver_lstate_t *ls = lineGetState(l, t);
    if (tunnelNotified(t, l, false, kNotifyPressure) && ! authenticationserverWatchSubscription(t, l, ls))
    {
        authenticationserverCloseLine(t, l, ls, "could not follow subscription progress");
        return;
    }
    if (tunnelNotified(t, l, false, kNotifyDelivery))
        discard drainResponses(t, l, ls, false);
}

static void responseDeferred(void *userdata)
{
    authenticationserver_lstate_t *ls = userdata;
    if (tunnelDispatchAdmitCallback(ls->response_line, ls->response_tunnel))
        discard drainResponses(ls->response_tunnel, ls->response_line, ls, false);
}

static bool responseScheduled(tunnel_t *t, line_t *l, authenticationserver_lstate_t *ls)
{
    return wloopDeferPending(&ls->response_wake) || tunnelNotifyPending(t, l, false, kNotifyDelivery) ||
           tunnelRetryPending(t, l, false);
}

static bool waitForResponseTurn(tunnel_t *t, line_t *l, authenticationserver_lstate_t *ls)
{
    if (responseScheduled(t, l, ls))
        return true;
    if (tunnelPayloadPending(l, false))
    {
        if (tunnelNotifyDelivery(t, l, false, false))
            return true;
    }
    else
    {
        ls->response_line   = l;
        ls->response_tunnel = t;
        if (wloopDefer(getWorkerLoop(lineGetWID(l)), &ls->response_wake, responseDeferred, ls))
            return true;
    }
    authenticationserverCloseLine(t, l, ls, "could not resume response delivery");
    return false;
}

static bool drainResponses(tunnel_t *t, line_t *l, authenticationserver_lstate_t *ls, bool fresh)
{
    if (ls->response_draining || responseScheduled(t, l, ls))
    {
        return true;
    }
    /* A new unpaused response can make its first submission in the
     * request frame. A backlog must observe feedback before each chunk. */
    unsigned remaining_chunks = kTunnelPayloadHandoffBytes / kAuthenticationServerOutputChunkSize;
    for (;;)
    {
        if (ls->active_response_cost.budget == NULL && bufferqueueGetEntryCount(&ls->response_queue) == 0)
            return true;
        /* A new response may submit one chunk in the request's turn.
         * A held consumer can stop later chunks without a queued event. */
        if (tunnelPayloadPending(l, false))
            return waitForResponseTurn(t, l, ls);
        settleResponse(ls);
        if (ls->active_response == NULL && bufferqueueGetEntryCount(&ls->response_queue) == 0)
            return true;
        if (! fresh || tunnelConsumerPaused(t, l, false))
        {
            const tunnel_progress_t writer = tunnelWriteDownstream(t, l);
            if (writer == kTunnelFlowWaiting)
                return true;
            if (writer == kTunnelFlowStopped)
            {
                authenticationserverCloseLine(t, l, ls, "response writer stopped");
                return false;
            }
        }
        if (remaining_chunks == 0)
            return waitForResponseTurn(t, l, ls);
        --remaining_chunks;
        fresh = false;
        if (ls->active_response == NULL)
        {
            ls->active_response = bufferqueuePopFrontReserved(&ls->response_queue, &ls->active_response_cost);
            assert(ls->active_response != NULL);
        }
        sbuf_t        *backing   = ls->active_response;
        const uint32_t remaining = sbufGetLength(backing);
        const uint32_t length    = min(remaining, (uint32_t) kAuthenticationServerOutputChunkSize);
        sbuf_t        *chunk;
        if (length == remaining)
        {
            chunk               = backing;
            ls->active_response = NULL;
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
        /* A direct handoff outside the loop can still deliver a nested
         * request or retire this session before the helper returns. */
        ls->response_draining = true;
        tunnelPrevDownstreamPayload(t, l, chunk);
        if (! lineCanStartWork(l, t))
            return false;
        ls->response_draining = false;
    }
}

static bool authenticationserverReserveResponseCharge(authenticationserver_tstate_t *ts,
                                                      authenticationserver_lstate_t *ls, size_t charge)
{
    uint64_t used = atomicLoadU64Relaxed(&ts->response_charge);
    do
    {
        if (charge > kAuthenticationServerMaxTotalResponseCharge - used)
            return false;
    } while (! atomicCompareExchangeWeakU64Explicit(
        &ts->response_charge, &used, used + charge, memory_order_relaxed, memory_order_relaxed));
    ls->response_owner = ts;
    ls->reserved_charge += charge;
    return true;
}

static bool authenticationserverSendOrQueueResponse(tunnel_t *t, line_t *l, authenticationserver_lstate_t *ls,
                                                    sbuf_t *response)
{
    /* A policy task can also start a response. Its last chunk stays
     * reserved across reverse feedback and pending dispatch work. */
    if (! ls->response_draining && ! tunnelDeliveryPending(l, false))
        settleResponse(ls);
    const bool fresh = ls->active_response == NULL && ls->active_response_cost.budget == NULL &&
                       bufferqueueGetEntryCount(&ls->response_queue) == 0;
    if (! authenticationserverReserveResponseCharge(tunnelGetState(t), ls, sbufGetQueueCharge(response)) ||
        ! bufferqueueTryPushBack(&ls->response_queue, &response))
    {
        lineReuseBuffer(l, response);
        authenticationserverCloseLine(t, l, ls, "response storage limit");
        return false;
    }
    if (! authenticationserverWatchSubscription(t, l, ls))
    {
        authenticationserverCloseLine(t, l, ls, "could not follow subscription progress");
        return false;
    }
    return drainResponses(t, l, ls, fresh);
}

static bool authenticationserverReadMessageHeader(authenticationserver_lstate_t *ls, uint32_t *message_body_len)
{
    uint8_t header[kAuthenticationServerMessageHeaderSize];

    if (bufferstreamGetLength(&ls->read_stream) < kAuthenticationServerMessageHeaderSize)
    {
        return false;
    }

    bufferstreamCopyBytesAt(&ls->read_stream, 0, header, sizeof(header));
    *message_body_len = GET_BE32(header);
    return true;
}

/* A distributed session grants bulk admission and codec capabilities only
 * to its own line. Never retain the subscription or session across unlock. */
static authenticationserver_session_t *authenticationserverInputSessionLocked(
    tunnel_t *t, const line_t *l, const uint8_t token[kAuthenticationServerSessionTokenSize])
{
    authenticationserver_session_t *session = authenticationserverSessionFindByTokenLocked(t, token);
    if (session != NULL && session->distributed && session->subscriber != l)
        return NULL;
    return session;
}

bool authenticationserverInputTokenValid(tunnel_t *t, const line_t *l, buffer_stream_t *stream)
{
    uint8_t token[kAuthenticationServerSessionTokenSize];
    bufferstreamCopyBytesAt(stream, kAuthenticationServerMessageHeaderSize, token, sizeof(token));
    authenticationserver_tstate_t *ts = tunnelGetState(t);
    rwlockReadLock(&ts->state_lock);
    const bool valid = authenticationserverInputSessionLocked(t, l, token) != NULL;
    rwlockReadUnlock(&ts->state_lock);
    return valid;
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

    PUT_BE32(ptr, message_len - kAuthenticationServerMessageHeaderSize);
    PUT_BE64(ptr + kAuthenticationServerMessageHeaderSize, config_revision);
    PUT_BE64(ptr + kAuthenticationServerMessageHeaderSize + sizeof(uint64_t), stats_revision);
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
        const uint32_t length = GET_BE32(ptr + 1 + kAuthenticationServerCorrelationIdSize);
        if (authenticationCodecFlagged(ptr[0]) || length > kAuthenticationServerMaxRequestData ||
            length > remaining - kAuthenticationServerRequestHeaderSize)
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
                                                           authenticationserver_session_t *session, sbuf_t *payload,
                                                           const authenticationserver_frame_t *frames,
                                                           size_t frame_count, sbuf_t **response_out)
{
    authenticationserver_tstate_t *ts                = tunnelGetState(t);
    uint32_t                       count             = 0;
    sbuf_t                        *response          = authenticationserverCreateResponseMessage(l);
    bool                           authenticate_seen = false;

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
                                                     sbuf_t *payload, bool compressed, sbuf_t **response_out)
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
            write_lock = public_write || authenticationserverInputSessionLocked(t, l, token) != NULL;
            if (write_lock)
            {
                rwlockReadUnlock(&ts->state_lock);
                authenticationserverStoreWriteLock(ts);
            }
        }
        authenticationserver_session_t *session = authenticationserverInputSessionLocked(t, l, token);
        const bool                      brotli  = session != NULL && session->brotli_negotiated;
        if (! compressed || brotli)
            result =
                authenticationserverBuildResponseMessageLocked(t, l, session, payload, frames, count, response_out);
        if (write_lock)
        {
            authenticationserverStoreWriteUnlock(ts);
        }
        else
        {
            rwlockReadUnlock(&ts->state_lock);
        }
        if (result && brotli)
            authenticationCodecEncode(
                *response_out, kAuthenticationServerResponseEnvelopeHeaderSize, ts->compression_min_bytes);
    }
    return result;
}

void authenticationserverProcessRequests(tunnel_t *t, line_t *l, authenticationserver_lstate_t *ls)
{
    authenticationserver_tstate_t *ts = tunnelGetState(t);
    bool                           bulk = false;

    while (true)
    {
        if (ls->reject_further_input)
        {
            if (bufferstreamGetLength(&ls->read_stream) != 0)
            {
                authenticationserverCloseLine(t, l, ls, "input after rejected authentication");
                return;
            }
            return;
        }
        uint32_t message_body_len = 0;
        if (! authenticationserverReadMessageHeader(ls, &message_body_len))
        {
            break;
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
            return;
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
            return;
        }

        const size_t message_len = (size_t) kAuthenticationServerMessageHeaderSize + (size_t) message_body_len;
        if (bufferstreamGetLength(&ls->read_stream) < kAuthenticationServerRequestEnvelopeHeaderSize)
        {
            break;
        }
        const bool incomplete = bufferstreamGetLength(&ls->read_stream) < message_len;
        const bool large =
            message_body_len > kAuthenticationServerSessionTokenSize + kAuthenticationPreAuthPayloadLimit;
        if (large || incomplete)
        {
            /* Only this envelope can use its token's allowance. A short
             * successor header below always starts with pre-auth bounds. */
            const bool valid = authenticationserverInputTokenValid(t, l, &ls->read_stream);
            if (large && ! valid)
            {
                char reason[160];
                snprintf(reason,
                         sizeof(reason),
                         "unauthenticated message exceeds protocol limit (body_bytes=%u, limit_bytes=%u)",
                         message_body_len,
                         (unsigned) (kAuthenticationServerSessionTokenSize + kAuthenticationPreAuthPayloadLimit));
                authenticationserverCloseLine(t, l, ls, reason);
                return;
            }
            if (incomplete)
            {
                bulk = valid;
                break;
            }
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

        const bool compressed = sbufGetLength(payload) != 0 && authenticationCodecFlagged(sbufReadUI8(payload));
        if (compressed)
        {
            /* Check admission before decoder work. Dispatch checks the session
             * again after decoding, under its own store lock. */
            rwlockReadLock(&ts->state_lock);
            const authenticationserver_session_t *session  = authenticationserverInputSessionLocked(t, l, token);
            const bool                            admitted = session != NULL && session->brotli_negotiated;
            rwlockReadUnlock(&ts->state_lock);
            if (! admitted || ! authenticationCodecDecode(ls->pool, &payload, true))
            {
                lineReuseBuffer(l, payload);
                authenticationserverCloseLine(t, l, ls, "invalid compressed request");
                return;
            }
        }
        sbuf_t *response = NULL;
        if (UNLIKELY(! authenticationserverBuildResponseMessage(t, l, token, payload, compressed, &response)))
        {
            lineReuseBuffer(l, payload);
            authenticationserverCloseLine(t, l, ls, "malformed request message");
            return;
        }

        lineReuseBuffer(l, payload);

        if (UNLIKELY(! authenticationserverSendOrQueueResponse(t, l, ls, response)))
        {
            return;
        }
    }

    /* All complete envelopes have drained. A future delivery cannot enter
     * this slot until this callback returns. */
    if (bufferstreamGetLength(&ls->read_stream) == 0)
        return;
    if (bulk)
    {
        authenticationStreamCompactIncomplete(
            &ls->read_stream, kAuthenticationServerMaxMessagePayload + kAuthenticationServerRequestEnvelopeHeaderSize);
        return;
    }
    const uint32_t    preauth_max = kAuthenticationPreAuthPayloadLimit + kAuthenticationServerRequestEnvelopeHeaderSize;
    buffer_pool_fit_t fit;
    const bool fits = bufferpoolQueryBestFit(ls->pool, preauth_max, bufferpoolGetSmallBufferPadding(ls->pool), &fit);
    assert(fits);
    discard fits;
    authenticationStreamCompactIncompleteBounded(
        &ls->read_stream, preauth_max, max((size_t) (128U * 1024U), fit.allocation_charge));
}

bool authenticationserverDeliverFrame(tunnel_t *t, line_t *l, sbuf_t *frame, uint64_t config, uint64_t stats,
                                      bool brotli)
{
    authenticationserver_lstate_t *ls      = lineGetState(l, t);
    sbuf_t                        *message = authenticationserverCreateResponseMessage(l);
    if (! authenticationserverAppendResponseFrame(l, &message, frame))
    {
        lineReuseBuffer(l, message);
        authenticationserverCloseLine(t, l, ls, "oversized subscription frame");
        return false;
    }
    authenticationserverFinalizeResponseMessage(message, config, stats);
    if (brotli)
        authenticationCodecEncode(message,
                                  kAuthenticationServerResponseEnvelopeHeaderSize,
                                  ((authenticationserver_tstate_t *) tunnelGetState(t))->compression_min_bytes);
    return authenticationserverSendOrQueueResponse(t, l, ls, message);
}
