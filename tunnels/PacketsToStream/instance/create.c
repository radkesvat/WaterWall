#include "structure.h"

#include "loggers/network_logger.h"

static bool packetstostreamLoadTransportOffer(packetstostream_tstate_t *ts, node_t *node)
{
    const cJSON *settings = node->node_settings_json;
    if (! jsonObjectFieldStringsAreExact(settings, "protocol"))
    {
        LOGF("JSON Error: PacketsToStream->settings->protocol must be an exact string");
        return false;
    }
    const cJSON *protocol = cJSON_GetObjectItemCaseSensitive(settings, "protocol");
    const char  *name     = protocol == NULL ? "both" : cJSON_GetStringValue(protocol);
    if (name != NULL && stringCompare(name, "both") == 0)
    {
        ts->transport_offer = kAddressContextTransportBoth;
        return true;
    }

    if (name != NULL && stringCompare(name, "tcp") == 0)
    {
        ts->transport_offer         = kAddressContextTransportTcp;
        node->layer_group_next_node = kNodeLayer4Stream;
        return true;
    }

    if (name != NULL && stringCompare(name, "udp") == 0)
    {
        ts->transport_offer         = kAddressContextTransportUdp;
        node->layer_group_next_node = kNodeLayer4Datagram;
        return true;
    }

    LOGF("JSON Error: PacketsToStream->settings->protocol must be both, tcp, or udp");
    return false;
}

static bool packetstostreamLoadPacketValidationLevel(packetstostream_packet_validation_level_t *level,
                                                     const cJSON                               *settings)
{
    const cJSON *jlevel = cJSON_GetObjectItemCaseSensitive(settings, "packet-validation-level");

    *level = kPacketsToStreamPacketValidationNone;

    if (jlevel == NULL)
    {
        return true;
    }

    if (! cJSON_IsString(jlevel) || jlevel->valuestring == NULL)
    {
        LOGF("JSON Error: PacketsToStream->settings->packet-validation-level (string field) : expected none, loose, or "
             "hard");
        return false;
    }

    if (stringCompare(jlevel->valuestring, "none") == 0)
    {
        *level = kPacketsToStreamPacketValidationNone;
        return true;
    }

    if (stringCompare(jlevel->valuestring, "loose") == 0)
    {
        *level = kPacketsToStreamPacketValidationLoose;
        return true;
    }

    if (stringCompare(jlevel->valuestring, "hard") == 0)
    {
        *level = kPacketsToStreamPacketValidationHard;
        return true;
    }

    LOGF("JSON Error: PacketsToStream->settings->packet-validation-level (string field) : expected none, loose, or "
         "hard");
    return false;
}

static bool packetstostreamLoadSettings(packetstostream_tstate_t *ts, const cJSON *settings)
{
    int interval_ms  = kSensitiveDefaultIntervalMs;
    int tolerance_ms = kSensitiveDefaultToleranceMs;

    getBoolFromJsonObjectOrDefault(&ts->sensitive_mode, settings, "sensitive-mode", false);
    getIntFromJsonObjectOrDefault(&interval_ms, settings, "interval-ms", kSensitiveDefaultIntervalMs);
    getIntFromJsonObjectOrDefault(&tolerance_ms, settings, "tolerance-ms", kSensitiveDefaultToleranceMs);

    if (interval_ms < 1)
    {
        LOGF("JSON Error: PacketsToStream->settings->interval-ms (int field) : expected a value >= 1");
        return false;
    }

    if (tolerance_ms < 1)
    {
        LOGF("JSON Error: PacketsToStream->settings->tolerance-ms (int field) : expected a value >= 1");
        return false;
    }

    if (! packetstostreamLoadPacketValidationLevel(&ts->packet_validation_level, settings))
    {
        return false;
    }

    ts->interval_ms  = (uint32_t) interval_ms;
    ts->tolerance_ms = (uint32_t) tolerance_ms;

    return true;
}

tunnel_t *packetstostreamTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(packetstostream_tstate_t), sizeof(packetstostream_lstate_t));
    if (! t)
    {
        return NULL;
    }

    packetstostream_tstate_t *ts = tunnelGetState(t);

    t->onLineCleanup   = packetstostreamRetireOutputLine;
    t->onProtocolProgress = packetstostreamProgress;
    t->fnInitU         = &packetstostreamTunnelUpstreamInit;
    t->fnEstU          = &packetstostreamTunnelUpstreamEst;
    t->fnFinishU       = &packetstostreamTunnelUpstreamFinish;
    t->fnPayloadU      = &packetstostreamTunnelUpstreamPayload;
    t->fnPacketPauseU  = &packetstostreamTunnelUpstreamPause;
    t->fnPacketResumeU = &packetstostreamTunnelUpstreamResume;

    t->fnInitD    = &packetstostreamTunnelDownstreamInit;
    t->fnEstD     = &packetstostreamTunnelDownstreamEst;
    t->fnFinishD  = &packetstostreamTunnelDownstreamFinish;
    t->fnPayloadD = &packetstostreamTunnelDownstreamPayload;

    t->onStart = &packetstostreamTunnelOnStart;

    t->onWorkerQuiesce = &packetstostreamTunnelOnWorkerQuiesce;
    t->onWorkerStop    = &packetstostreamTunnelOnWorkerStop;
    t->onDestroy       = &packetstostreamTunnelDestroy;

    ts->worker_timers           = NULL;
    ts->worker_timeout_timers   = NULL;
    ts->interval_ms             = kSensitiveDefaultIntervalMs;
    ts->tolerance_ms            = kSensitiveDefaultToleranceMs;
    ts->packet_validation_level = kPacketsToStreamPacketValidationNone;
    ts->sensitive_mode          = false;

    if (! packetstostreamLoadSettings(ts, node->node_settings_json) || ! packetstostreamLoadTransportOffer(ts, node))
    {
        tunnelDestroy(t);
        return NULL;
    }
    if (ts->transport_offer & kAddressContextTransportTcp)
        t->required_input_downstream = kMaxAllowedPacketLength;

    if (ts->sensitive_mode)
    {
        const int workers_count = getWorkersCount();
        if (workers_count <= 0)
        {
            LOGF("PacketsToStream: at least one worker is required");
            tunnelDestroy(t);
            return NULL;
        }

        /* The worker count is 8-bit, so the pointer array cannot overflow. */
        const size_t timer_array_bytes = (size_t) workers_count * sizeof(wtimer_t *);
        ts->worker_timers              = memoryAllocateZero(timer_array_bytes);
        ts->worker_timeout_timers      = memoryAllocateZero(timer_array_bytes);
    }

    t->separate_input_lines = true;
    return t;
}
