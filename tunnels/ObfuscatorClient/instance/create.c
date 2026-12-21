#include "structure.h"

#include "loggers/network_logger.h"

tunnel_t *obfuscatorclientTunnelCreate(node_t *node)
{
    bool stream_records = false;
    getBoolFromJsonObjectOrDefault(&stream_records, node->node_settings_json, "tls_record_header", false);
    const bool legacy_header = getBoolFromJsonObject(&stream_records, node->node_settings_json, "tls_header");
    tunnel_t *t = stream_records
                      ? tunnelCreate(node, sizeof(obfuscatorclient_tstate_t), sizeof(obfuscatorclient_lstate_t))
                      : packettunnelCreate(node, sizeof(obfuscatorclient_tstate_t), 0);
    if (! t)
    {
        return NULL;
    }

    t->fnPayloadU = &obfuscatorclientTunnelUpstreamPayload;
    t->fnPayloadD = &obfuscatorclientTunnelDownstreamPayload;

    if (stream_records)
    {
        assert(node->required_padding_left >= kObfuscatorTlsRecordHeaderSize);
        t->fnInitU   = obfuscatorclientTunnelUpstreamInit;
        t->fnInitD   = tunnelPrevDownstreamInit;
        t->fnEstU    = tunnelNextUpstreamEst;
        t->fnFinishU = obfuscatorclientTunnelUpstreamFinish;
        t->fnFinishD = obfuscatorclientTunnelDownstreamFinish;
    }

    obfuscatorclient_tstate_t *ts = tunnelGetState(t);

    const cJSON    *settings = node->node_settings_json;
    dynamic_value_t skip     = parseDynamicNumericValueFromJsonObject(settings, "skip", 3, "none", "ipv4", "transport");

    const uint32_t method = parseDynamicNumericValueFromJsonObject(settings, "method", 1, "xor").status;
    ts->skip   = (skip.status == kDvsEmpty) ? kObfuscatorSkipNone : skip.status;

    if (method == kObfuscatorMethodXor)
    {
        int i_xor_key = 0;
        if (! getIntFromJsonObject(&i_xor_key, settings, "xor_key"))
        {
            LOGF("ObfuscatorClient: 'xor_key' not set");
            tunnelDestroy(t);
            return NULL;
        }

        ts->xor_key = (uint8_t) i_xor_key;
    }
    else
    {
        LOGF("ObfuscatorClient: 'method' not set or unsupported");
        tunnelDestroy(t);
        return NULL;
    }

    if (ts->skip != kObfuscatorSkipNone && ts->skip != kObfuscatorSkipIpv4 && ts->skip != kObfuscatorSkipTransport)
    {
        LOGF("ObfuscatorClient: 'skip' must be one of 'none', 'ipv4', or 'transport'");
        tunnelDestroy(t);
        dynamicvalueDestroy(skip);
        return NULL;
    }

    ts->tls_record_header = stream_records;
    if (legacy_header)
    {
        LOGW("ObfuscatorClient: 'tls_header' is deprecated, use 'tls_record_header'");
    }

    dynamicvalueDestroy(skip);
    if (stream_records)
    {
        node->layer_group_prev_node = kNodeLayer3 | kNodeLayer4Stream | kNodeLayerSameAsNext;
        node->layer_group_next_node = kNodeLayer3 | kNodeLayer4Stream | kNodeLayerSameAsPrev;
    }
    return t;
}
