#include "structure.h"

#include "loggers/network_logger.h"

tunnel_t *obfuscatorserverTunnelCreate(node_t *node)
{
    bool stream_records = false;
    getBoolFromJsonObjectOrDefault(&stream_records, node->node_settings_json, "tls_record_header", false);
    const bool legacy_header = getBoolFromJsonObject(&stream_records, node->node_settings_json, "tls_header");
    tunnel_t *t = stream_records
                      ? tunnelCreate(node, sizeof(obfuscatorserver_tstate_t), sizeof(obfuscatorserver_lstate_t))
                      : packettunnelCreate(node, sizeof(obfuscatorserver_tstate_t), 0);
    if (! t)
    {
        return NULL;
    }

    t->fnPayloadU = &obfuscatorserverTunnelUpstreamPayload;
    t->fnPayloadD = &obfuscatorserverTunnelDownstreamPayload;

    if (stream_records)
    {
        assert(node->required_padding_left >= kObfuscatorTlsRecordHeaderSize);
        t->fnInitU   = obfuscatorserverTunnelUpstreamInit;
        t->fnInitD   = tunnelPrevDownstreamInit;
        t->fnEstU    = tunnelNextUpstreamEst;
        t->fnFinishU = obfuscatorserverTunnelUpstreamFinish;
        t->fnFinishD = obfuscatorserverTunnelDownstreamFinish;
    }

    obfuscatorserver_tstate_t *ts = tunnelGetState(t);

    const cJSON    *settings = node->node_settings_json;
    dynamic_value_t skip     = parseDynamicNumericValueFromJsonObject(settings, "skip", 3, "none", "ipv4", "transport");

    const uint32_t method = parseDynamicNumericValueFromJsonObject(settings, "method", 1, "xor").status;
    ts->skip   = (skip.status == kDvsEmpty) ? kObfuscatorSkipNone : skip.status;

    if (method == kObfuscatorMethodXor)
    {
        int i_xor_key = 0;
        if (! getIntFromJsonObject(&i_xor_key, settings, "xor_key"))
        {
            LOGF("ObfuscatorServer: 'xor_key' not set");
            tunnelDestroy(t);
            return NULL;
        }

        ts->xor_key = (uint8_t) i_xor_key;
    }
    else
    {
        LOGF("ObfuscatorServer: 'method' not set or unsupported");
        tunnelDestroy(t);
        return NULL;
    }

    if (ts->skip != kObfuscatorSkipNone && ts->skip != kObfuscatorSkipIpv4 && ts->skip != kObfuscatorSkipTransport)
    {
        LOGF("ObfuscatorServer: 'skip' must be one of 'none', 'ipv4', or 'transport'");
        tunnelDestroy(t);
        dynamicvalueDestroy(skip);
        return NULL;
    }

    ts->tls_record_header = stream_records;
    if (legacy_header)
    {
        LOGW("ObfuscatorServer: 'tls_header' is deprecated, use 'tls_record_header'");
    }

    dynamicvalueDestroy(skip);
    if (stream_records)
    {
        node->layer_group_prev_node = kNodeLayer3 | kNodeLayer4Stream | kNodeLayerSameAsNext;
        node->layer_group_next_node = kNodeLayer3 | kNodeLayer4Stream | kNodeLayerSameAsPrev;
    }
    return t;
}
