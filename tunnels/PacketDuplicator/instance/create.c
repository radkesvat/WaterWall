#include "structure.h"

#include "loggers/network_logger.h"

static bool readBranch(node_t *owner, const cJSON *object, packetduplicator_tstate_t *state, size_t index)
{
    if (! cJSON_IsObject(object))
    {
        LOGF("PacketDuplicator: settings.upstreams[%zu] must be an object", index);
        return false;
    }

    const cJSON *target  = cJSON_GetObjectItemCaseSensitive(object, "node");
    const cJSON *ttl     = cJSON_GetObjectItemCaseSensitive(object, "ttl");
    const cJSON *invalid = cJSON_GetObjectItemCaseSensitive(object, "invalid-checksum");
    const cJSON *field;
    cJSON_ArrayForEach(field, object)
    {
        // Only the first occurrence of each supported key matches a lookup.
        if ((field != target && field != ttl && field != invalid) ||
            ! jsonObjectFieldStringsAreExact(object, field->string))
        {
            LOGF("PacketDuplicator: unknown, duplicate or malformed field in settings.upstreams[%zu]", index);
            return false;
        }
    }

    if (! cJSON_IsString(target) || target->valuestring[0] == '\0')
    {
        LOGF("PacketDuplicator: settings.upstreams[%zu].node must be a nonempty node name", index);
        return false;
    }
    packetduplicator_branch_t *branch = &state->branches[index];
    branch->node                      = nodemanagerGetConfigNodeByName(owner->node_manager_config, target->valuestring);
    if (! branch->node || branch->node == owner)
    {
        LOGF("PacketDuplicator: settings.upstreams[%zu].node must name another node in this configuration", index);
        return false;
    }
    for (size_t i = 0; i < index; ++i)
    {
        if (state->branches[i].node == branch->node)
        {
            LOGF("PacketDuplicator: settings.upstreams[%zu] and [%zu] must name different nodes", i, index);
            return false;
        }
    }

    int64_t value = 0;
    if (ttl && ! jsonGetIntegerInRange(ttl, 0, UINT8_MAX, &value))
    {
        LOGF("PacketDuplicator: settings.upstreams[%zu].ttl must be an integer from 0 to 255", index);
        return false;
    }
    if (invalid && ! cJSON_IsBool(invalid))
    {
        LOGF("PacketDuplicator: settings.upstreams[%zu].invalid-checksum must be a boolean", index);
        return false;
    }
    branch->has_ttl          = ttl != NULL;
    branch->ttl              = (uint8_t) value;
    branch->invalid_checksum = cJSON_IsTrue(invalid);
    return true;
}

tunnel_t *packetduplicatorTunnelCreate(node_t *node)
{
    if (nodeHasNext(node) || cJSON_GetObjectItemCaseSensitive(node->node_json, "next") != NULL)
    {
        LOGF("PacketDuplicator: omit top-level next and specify destinations in settings.upstreams");
        return NULL;
    }
    const cJSON *settings  = node->node_settings_json;
    const cJSON *upstreams = cJSON_GetObjectItemCaseSensitive(settings, "upstreams");
    if (! cJSON_IsObject(settings) || cJSON_GetArraySize(settings) != 1 ||
        ! jsonObjectFieldStringsAreExact(settings, "upstreams") || ! cJSON_IsArray(upstreams) || ! upstreams->child)
    {
        LOGF("PacketDuplicator: settings must contain only a nonempty upstreams array");
        return NULL;
    }

    // The duplicator and its predecessor also need slots. Topology accounts for any additional hops.
    size_t       count = 0;
    const cJSON *item;
    cJSON_ArrayForEach(item, upstreams)
    {
        if (++count > kMaxChainLen - 2)
        {
            LOGF("PacketDuplicator: settings.upstreams would exceed the maximum of %d nodes per chain", kMaxChainLen);
            return NULL;
        }
    }

    tunnel_t *t =
        packettunnelCreate(node, sizeof(packetduplicator_tstate_t) + count * sizeof(packetduplicator_branch_t));
    if (! t)
        return NULL;

    packetduplicator_tstate_t *ts = tunnelGetState(t);
    ts->count                     = count;
    size_t index                  = 0;
    cJSON_ArrayForEach(item, upstreams)
    {
        if (! readBranch(node, item, ts, index++))
        {
            tunnelDestroy(t);
            return NULL;
        }
    }

    t->onDescribe      = packetduplicatorTunnelDescribe;
    t->fnInitU         = packetduplicatorTunnelUpstreamInit;
    t->fnEstU          = packetduplicatorTunnelUpstreamEst;
    t->fnFinishU       = packetduplicatorTunnelUpstreamFinish;
    t->fnPacketPauseU  = packetduplicatorTunnelUpstreamPause;
    t->fnPacketResumeU = packetduplicatorTunnelUpstreamResume;
    t->fnPayloadU      = packetduplicatorTunnelUpstreamPayload;
    t->fnPayloadD      = packetduplicatorTunnelDownstreamPayload;
    return t;
}
