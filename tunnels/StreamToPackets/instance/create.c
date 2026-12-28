#include "structure.h"

#include "loggers/network_logger.h"

static bool streamtopacketsLoadPacketValidationLevel(streamtopackets_packet_validation_level_t *level,
                                                     const cJSON                               *settings)
{
    const cJSON *jlevel = cJSON_GetObjectItemCaseSensitive(settings, "packet-validation-level");

    *level = kStreamToPacketsPacketValidationNone;

    if (jlevel == NULL)
    {
        return true;
    }

    if (! cJSON_IsString(jlevel) || jlevel->valuestring == NULL)
    {
        LOGF("JSON Error: StreamToPackets->settings->packet-validation-level (string field) : expected none, loose, or "
             "hard");
        return false;
    }

    if (stringCompare(jlevel->valuestring, "none") == 0)
    {
        *level = kStreamToPacketsPacketValidationNone;
        return true;
    }

    if (stringCompare(jlevel->valuestring, "loose") == 0)
    {
        *level = kStreamToPacketsPacketValidationLoose;
        return true;
    }

    if (stringCompare(jlevel->valuestring, "hard") == 0)
    {
        *level = kStreamToPacketsPacketValidationHard;
        return true;
    }

    LOGF("JSON Error: StreamToPackets->settings->packet-validation-level (string field) : expected none, loose, or "
         "hard");
    return false;
}

static bool streamtopacketsLoadSettings(streamtopackets_tstate_t *ts, const cJSON *settings)
{
    getBoolFromJsonObjectOrDefault(&ts->sensitive_mode, settings, "sensitive-mode", false);
    return streamtopacketsLoadPacketValidationLevel(&ts->packet_validation_level, settings);
}

tunnel_t *streamtopacketsTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(streamtopackets_tstate_t), sizeof(streamtopackets_lstate_t));
    if (! t)
    {
        return NULL;
    }

    streamtopackets_tstate_t *ts = tunnelGetState(t);

    t->required_input_upstream = kMaxAllowedPacketLength;
    t->payloadAdmissionU       = &streamtopacketsAdmission;
    t->onLineCleanup = streamtopacketsRetireLine;
    t->onProtocolProgress = streamtopacketsProgress;
    t->fnInitU       = &streamtopacketsTunnelUpstreamInit;
    t->fnEstU        = &streamtopacketsTunnelUpstreamEst;
    t->fnFinishU     = &streamtopacketsTunnelUpstreamFinish;
    t->fnPayloadU    = &streamtopacketsTunnelUpstreamPayload;

    t->fnInitD         = &streamtopacketsTunnelDownstreamInit;
    t->fnEstD          = &streamtopacketsTunnelDownstreamEst;
    t->fnFinishD       = &streamtopacketsTunnelDownstreamFinish;
    t->fnPayloadD      = &streamtopacketsTunnelDownstreamPayload;
    t->fnPacketPauseD  = &streamtopacketsTunnelDownstreamPause;
    t->fnPacketResumeD = &streamtopacketsTunnelDownstreamResume;

    t->onPrepare        = &streamtopacketsTunnelOnPrepair;
    t->onQuiesceRequest = &streamtopacketsTunnelOnQuiesceRequest;
    t->onDestroy        = &streamtopacketsTunnelDestroy;

    ts->packet_validation_level = kStreamToPacketsPacketValidationNone;
    ts->sensitive_mode          = false;

    if (UNLIKELY(! streamtopacketsOwnershipInitialize(ts)))
    {
        LOGF("StreamToPackets: failed to initialize ownership lock");
        tunnelDestroy(t);
        return NULL;
    }

    if (! streamtopacketsLoadSettings(ts, node->node_settings_json))
    {
        // onDestroy is not invoked on this path, so the registry lock this
        // function initialized has to be released here.
        rwlockDestroy(&ts->lines_lock);
        tunnelDestroy(t);
        return NULL;
    }

    t->separate_input_lines = true;
    return t;
}
