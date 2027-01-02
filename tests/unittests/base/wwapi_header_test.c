/*
 * CTest: waterwall.wwapi_header_unit
 * Keep wwapi.h as the sole include until every node API check has run.
 * The portable target also compiles the component headers in isolation.
 */
#include "wwapi.h"

#if defined(WW_LOG_H_) || defined(LOGGER_CHOSEN) || defined(wlog) || defined(LOGD) || defined(LOGI) ||                 \
    defined(LOGW) || defined(LOGE) || defined(LOGF)
#error "wwapi.h must not include logging headers or select a logger"
#endif

#if defined(X509_NAME) || defined(PKCS7_SIGNER_INFO)
#error "wwapi.h must leave BoringSSL type names free of Windows macros"
#endif

_Static_assert(_Generic(((tunnel_t *) 0)->fnPayloadU,
                   input_result_t (*)(tunnel_t *, line_t *, input_t *): 1,
                   default: 0),
               "receivers borrow input and return readiness");
_Static_assert(_Generic(((tunnel_t *) 0)->fnPayloadD, TunnelFlowRoutinePayload: 1, default: 0),
               "both directions must share one receiving signature");
_Static_assert(_Generic(&tunnelNextUpstreamPayload, TunnelPayloadSender: 1, default: 0),
               "upstream sends must still transfer an owned buffer");
_Static_assert(_Generic(&tunnelPrevDownstreamPayload, void (*)(tunnel_t *, line_t *, sbuf_t *): 1, default: 0),
               "downstream sends must still transfer an owned buffer");
_Static_assert(_Generic(((packet_lifecycle_anchor_t *) 0)->publication_callback, TunnelPayloadSender: 1, default: 0),
               "packet device publication must use the owned sender signature");
_Static_assert(_Generic(&tunnelInput, input_t *(*) (tunnel_t *, line_t *, bool): 1, default: 0) &&
                   _Generic(&tunnelResumeInput, void (*)(tunnel_t *, line_t *, bool): 1, default: 0) &&
                   _Generic(&tunnelYieldInput, void (*)(tunnel_t *, line_t *, bool): 1, default: 0),
               "WW must expose input to the owning handler and support directional wakeups");
_Static_assert(_Generic(&lineResolveInputTransport, void (*)(tunnel_t *, line_t *, uint8_t): 1, default: 0) &&
                   _Generic(&lineSelectInputTransport, uint8_t (*)(tunnel_t *, line_t *, uint8_t): 1, default: 0),
               "nodes can resolve a pending transport explicitly or by selecting an allowed protocol");
_Static_assert(_Generic((stream_input_t *) 0, input_t *: 0, default: 1),
               "byte operations must require the distinct stream view");
_Static_assert(_Generic(&inputHasItem, bool (*)(const input_t *): 1, default: 0),
               "input presence must be independent of length");
_Static_assert(_Generic(&inputForward, void (*)(input_t *): 1, default: 0) &&
                   _Generic(&inputDrop, void (*)(input_t *): 1, default: 0) &&
                   _Generic(&inputTake, sbuf_t *(*) (input_t *): 1, default: 0),
               "item operations must use the common view");
_Static_assert(_Generic(&inputStream, stream_input_t *(*) (input_t *): 1, default: 0) &&
                   _Generic(&streamAvailable, size_t (*)(const stream_input_t *): 1, default: 0) &&
                   _Generic(&streamPeek, const uint8_t *(*) (stream_input_t *, size_t): 1, default: 0) &&
                   _Generic(&streamConsume, void (*)(stream_input_t *, size_t): 1, default: 0) &&
                   _Generic(&streamTakeBytes, sbuf_t *(*) (stream_input_t *, size_t): 1, default: 0),
               "wwapi.h must expose typed stream operations");

_Static_assert(_Generic(((tunnel_t *) 0)->onRetryUpstream, TunnelProgressFn: 1, default: 0),
               "wwapi.h must expose the upstream retry");
_Static_assert(_Generic(((tunnel_t *) 0)->onRetryDownstream, TunnelProgressFn: 1, default: 0),
               "wwapi.h must expose the downstream retry");
_Static_assert(_Generic(&tunnelHoldInput, void (*)(tunnel_t *, line_t *, bool): 1, default: 0),
               "wwapi.h must expose managed input holds");
_Static_assert(_Generic(&tunnelReleaseInput, void (*)(tunnel_t *, line_t *, bool): 1, default: 0),
               "wwapi.h must expose managed input releases");
_Static_assert(_Generic(&tunnelRunCallback,
                   tunnel_callback_result_t (*)(tunnel_t *, line_t *, TunnelCallbackFn, void *): 1,
                   default: 0),
               "wwapi.h must expose protected callbacks");
_Static_assert(_Generic(&tunnelProduce, tunnel_progress_t (*)(tunnel_t *, line_t *, bool): 1, default: 0),
               "wwapi.h must expose producer checks");
_Static_assert(_Generic(&tunnelWrite, tunnel_progress_t (*)(tunnel_t *, line_t *, bool): 1, default: 0),
               "wwapi.h must expose writer checks");
_Static_assert(_Generic(&tunnelHoldUpstreamInput, TunnelProgressFn: 1, default: 0),
               "wwapi.h must expose directional input holds");
_Static_assert(_Generic(&tunnelReleaseDownstreamInput, TunnelProgressFn: 1, default: 0),
               "wwapi.h must expose directional input releases");
_Static_assert(_Generic(&tunnelProduceDownstream, tunnel_progress_t (*)(tunnel_t *, line_t *): 1, default: 0),
               "wwapi.h must expose directional producer checks");
_Static_assert(_Generic(&tunnelWriteUpstream, tunnel_progress_t (*)(tunnel_t *, line_t *): 1, default: 0),
               "wwapi.h must expose directional writer checks");
_Static_assert(_Generic(&tunnelCancelRetry, void (*)(tunnel_t *, line_t *, bool): 1, default: 0),
               "wwapi.h must expose retry cancellation");
_Static_assert(_Generic(&tunnelCancelUpstreamRetry, TunnelProgressFn: 1, default: 0),
               "wwapi.h must expose upstream retry cancellation");
_Static_assert(_Generic(&tunnelCancelDownstreamRetry, TunnelProgressFn: 1, default: 0),
               "wwapi.h must expose downstream retry cancellation");

_Static_assert(_Generic(&wwLwipRuntimeGet, ww_lwip_engine_t *(*) (uint8_t): 1, default: 0),
               "wwapi.h must expose the lwIP runtime API");
_Static_assert(_Generic(&wwLwipCapacityRegisterApi, bool (*)(tunnel_t *): 1, default: 0),
               "wwapi.h must expose lwIP stack statistics registration");
_Static_assert(_Generic(&wwLwipBridgeCancelCredit, void (*)(ww_lwip_bridge_credit_t *, line_t *): 1, default: 0) &&
                   _Generic(&wwLwipBridgeWriteInput, err_t (*)(struct tcp_pcb *, stream_input_t *): 1, default: 0),
               "wwapi.h must expose TCP bridge credit and stream writes");
_Static_assert(_Generic(&closeDrainIsActive, bool (*)(const close_drain_t *): 1, default: 0),
               "wwapi.h must expose close drains");
_Static_assert(_Generic(&bufferqueueConsumeFrontPrefix, void (*)(buffer_queue_t *, size_t): 1, default: 0),
               "wwapi.h must expose partial consumption of ordinary queued buffers");
_Static_assert(_Generic(&sbufDiscardRange, void (*)(sbuf_t *, size_t): 1, default: 0),
               "wwapi.h must expose exact range discard");
_Static_assert(_Generic(&packettunnelCreate, tunnel_t *(*) (node_t *, size_t): 1, default: 0),
               "packet tunnels reserve only tunnel state");
_Static_assert(_Generic(&ratebucketInit, void (*)(rate_bucket_t *, uint64_t): 1, default: 0),
               "wwapi.h must expose rate buckets");
_Static_assert(_Generic(&packetAffinityCreate, packet_affinity_t *(*) (tunnel_t *, LineTaskFnWithBuf): 1, default: 0),
               "wwapi.h must expose packet affinity");
_Static_assert(_Generic(&configLexicalCheckEncoding, bool (*)(const char *, size_t): 1, default: 0),
               "wwapi.h must expose configuration lexical checks");

_Static_assert(_Generic(&lineSetWatchEOFWhilePaused, void (*)(line_t *, bool): 1, default: 0),
               "wwapi.h must expose the listener EOF watch request");
_Static_assert(_Generic(&wloopEnterOperation, void (*)(void): 1, default: 0) &&
                   _Generic(&wloopLeaveOperation, void (*)(wloop_t *): 1, default: 0),
               "wwapi.h must expose operation boundaries without private event layouts");

_Static_assert(_Generic(&tunnelDispatchAdmitCallback, bool (*)(line_t *, tunnel_t *): 1, default: 0),
               "wwapi.h must expose callback admission on linked lines");
_Static_assert(_Generic(&tunnelOutputSealed, bool (*)(tunnel_t *, line_t *, bool): 1, default: 0),
               "wwapi.h must expose output edge queries");

_Static_assert(_Generic(&tunnelRequireControlInput, void (*)(tunnel_t *, line_t *, bool, bool): 1, default: 0),
               "wwapi.h must expose protocol control input");
_Static_assert(_Generic(&tunnelHoldPressure, void (*)(tunnel_t *, line_t *, bool): 1, default: 0),
               "wwapi.h must expose pressure-only holds");
_Static_assert(_Generic(&tunnelReleaseInputThen, void (*)(tunnel_t *, line_t *, bool, TunnelProgressFn): 1, default: 0),
               "wwapi.h must expose release completion");
_Static_assert(_Generic(&tunnelReleaseStartupInputThen,
                   void (*)(tunnel_t *, line_t *, TunnelProgressFn): 1,
                   default: 0),
               "wwapi.h must expose startup release completion");
_Static_assert(_Generic(&tunnelWriteDrain, tunnel_progress_t (*)(tunnel_t *, line_t *, bool): 1, default: 0),
               "wwapi.h must expose the deferred writer check");
_Static_assert(_Generic(&tunnelCheckListenerRead, tunnel_progress_t (*)(tunnel_t *, line_t *): 1, default: 0),
               "wwapi.h must expose the listener handoff check");
_Static_assert(_Generic(&tunnelConsumerPaused, bool (*)(tunnel_t *, line_t *, bool): 1, default: 0),
               "wwapi.h must expose consumer pressure");
_Static_assert(_Generic(&tunnelInputHeld, bool (*)(tunnel_t *, line_t *, bool): 1, default: 0),
               "wwapi.h must expose managed input holds");
_Static_assert(_Generic(&tunnelInputGated, bool (*)(tunnel_t *, line_t *, bool): 1, default: 0),
               "wwapi.h must expose input gates");
_Static_assert(_Generic(&tunnelInputReleasing, bool (*)(tunnel_t *, line_t *, bool): 1, default: 0),
               "wwapi.h must expose pending input release");
_Static_assert(_Generic(&tunnelRetryPending, bool (*)(tunnel_t *, line_t *, bool): 1, default: 0),
               "wwapi.h must expose pending retries");

_Static_assert(_Generic(&tunnelSelectAndPublishTransport, uint8_t (*)(tunnel_t *, line_t *, uint8_t): 1, default: 0),
               "wwapi.h must expose transport selection and publication");

_Static_assert(_Generic(((tunnel_t *) 0)->onProtocolProgress, TunnelProgressFn: 1, default: 0),
               "wwapi.h must expose the protocol progress hook");
_Static_assert(_Generic(&tunnelNotifyDelivery, bool (*)(tunnel_t *, line_t *, bool, bool): 1, default: 0),
               "wwapi.h must expose delivery notifications");
_Static_assert(_Generic(&tunnelPressureChanged, bool (*)(tunnel_t *, line_t *, bool): 1, default: 0),
               "wwapi.h must expose the sampled pressure query");
_Static_assert(_Generic(&tunnelRetainDrain, bool (*)(tunnel_t *, line_t *, tunnel_drain_t *): 1, default: 0),
               "wwapi.h must expose retained drains");

_Static_assert(_Generic(&trafficshaperPending, size_t (*)(const traffic_shaper_t *): 1, default: 0),
               "wwapi.h must expose traffic shaping");
_Static_assert(_Generic(&tunnelStreamItemFits, bool (*)(const input_t *): 1, default: 0),
               "wwapi.h must expose bounded stream handoffs");
_Static_assert(_Generic(&tunnelStreamBufferFits, bool (*)(const sbuf_t *): 1, default: 0),
               "wwapi.h must expose framed stream handoff limits");
_Static_assert(_Generic(&streamTakeHandoff, sbuf_t *(*) (stream_input_t *): 1, default: 0),
               "wwapi.h must expose bounded stream extraction");
_Static_assert(_Generic(&streamTakeBody, sbuf_t *(*) (input_t *, uint16_t): 1, default: 0) &&
                   _Generic(&tunnelPrependStreamHeader,
                       sbuf_t *(*) (tunnel_t *, line_t *, sbuf_t *, uint16_t): 1,
                       default: 0),
               "wwapi.h must expose bounded opening frames");
_Static_assert(_Generic(&udpIngressDrop, void (*)(udp_ingress_t **, line_t *, tunnel_t *): 1, default: 0),
               "wwapi.h must expose UDP ingress queues");
_Static_assert(_Generic(&domainPatternCompile, domain_pattern_t (*)(const char *, uint32_t): 1, default: 0),
               "wwapi.h must expose domain patterns");
_Static_assert(_Generic(&usersCommitSyncChange, void (*)(users_t *, users_sync_change_t *): 1, default: 0),
               "wwapi.h must expose replica synchronization");
_Static_assert(_Generic(&deviceIpv4ChecksumValidity,
                   device_packet_checksum_validity_t (*)(const uint8_t *, uint32_t): 1,
                   default: 0),
               "wwapi.h must expose device checksum validity");

#ifndef WW_HTTP_METHOD_MAP
#error "wwapi.h must expose HTTP methods"
#endif

#include "loggers/network_logger.h"

#define WWAPI_TEST_STRINGIFY_IMPL(value) #value
#define WWAPI_TEST_STRINGIFY(value)      WWAPI_TEST_STRINGIFY_IMPL(value)

int main(void)
{
    if (strcmp(WWAPI_TEST_STRINGIFY(LOGGER_CHOSEN), "NetworkLogger") != 0)
    {
        fputs("wwapi.h prevented explicit network logger selection\n", stderr);
        return EXIT_FAILURE;
    }

    quiescence_gate_t gate;
    quiescenceGateInit(&gate);
    if (! quiescenceGateOpen(&gate) || ! quiescenceGateEnter(&gate))
    {
        fputs("quiescence gate is not usable through wwapi.h\n", stderr);
        return EXIT_FAILURE;
    }
    quiescenceGateLeave(&gate);
    quiescenceGateCloseAndQuiesce(&gate, quiescenceGateYieldThread, NULL);
    if (! quiescenceGateIsClosedAndQuiesced(&gate))
    {
        fputs("quiescence gate did not close\n", stderr);
        return EXIT_FAILURE;
    }

    puts("wwapi header isolation tests passed");
    return EXIT_SUCCESS;
}
