#include "structure.h"

#include "loggers/network_logger.h"

static bool preconnectclientLoadSettings(preconnectclient_tstate_t *ts, const cJSON *settings)
{
    if (settings != NULL && ! cJSON_IsObject(settings))
    {
        LOGF("JSON Error: PreConnectClient->settings (object field) : expected an object");
        return false;
    }

    int64_t value = kPreConnectClientDefaultMinimumUnused;
    if (jsonGetObjectIntegerInRange(settings, "minimum-unused", 1, kPreConnectClientMaxMinimumUnused, &value) ==
        kJsonValueInvalid)
    {
        LOGF("PreConnectClient: settings.minimum-unused must be an integer in range [1, %d]",
             kPreConnectClientMaxMinimumUnused);
        return false;
    }
    ts->minimum_unused = (uint32_t) value;

    value = kPreConnectClientDefaultUnusedTimeout;
    if (jsonGetObjectIntegerInRange(settings, "unused-timeout-ms", 1, INT32_MAX, &value) == kJsonValueInvalid)
    {
        LOGF("PreConnectClient: settings.unused-timeout-ms must be an integer in range [1, %d]", INT32_MAX);
        return false;
    }
    ts->unused_timeout_ms = (uint32_t) value;
    return true;
}

static bool rejectHop(const tunnel_t *hop, const char *reason)
{
    LOGF("PreConnectClient: incompatible upstream node %s (%s): %s",
         configPolicyDiagnostic(hop->node->name ? hop->node->name : "<unnamed>"),
         configPolicyDiagnostic(hop->node->type ? hop->node->type : "<unnamed>"),
         reason);
    return false;
}

/* Follow the solved Init path. Alternate branches have a unique predecessor
 * and the builder has already rejected cycles. */
static bool validateSparePath(const tunnel_t *hop, uint8_t transport, uint8_t available)
{
    for (; hop != NULL; hop = hop->next)
    {
        const tunnel_startup_context_t startup = hop->startup;
        const uint8_t                  missing = startup.needs & ~available;
        if (missing & kStartupApplication)
            return rejectHop(hop, "spare lacks application context or payload");
        if (missing & kStartupPayload)
            return rejectHop(hop, "spare waits for establishment before sending application bytes");
        if (missing & kStartupDestinationAddress)
            return rejectHop(hop, "spare lacks destination address");
        if (missing & kStartupDestinationPort)
            return rejectHop(hop, "spare lacks destination port");

        const unsigned input = nodeLayerDeclaredL4Kinds(hop->node, kTunnelLayerSidePrev);
        const unsigned kind  = transport == kAddressContextTransportTcp ? kNodeLayer4Stream : kNodeLayer4Datagram;
        if (! (input & kind) || (startup.tcp_carrier_inputs && ! (startup.tcp_carrier_inputs & transport)))
            return rejectHop(hop, "incompatible spare transport");

        // Packet routing after the stream endpoint belongs to another path.
        if (tunnelchainGetResolvedNextLayer(hop->chain, hop->chain_index) == kLayerDomainL3)
            break;

        if (startup.tcp_carrier_inputs)
        {
            // Direct TCP publishes its selected target. A UDP association
            // opens an independent TCP carrier or control connection.
            available = transport == kAddressContextTransportTcp ? kStartupDestination : 0;
            transport = kAddressContextTransportTcp;
        }
        else
        {
            if (hop->separate_input_lines)
                available &= startup.copies_destination ? kStartupDestination : 0;
            const unsigned output = nodeLayerDeclaredL4Kinds(hop->node, kTunnelLayerSideNext);
            if (output == (kNodeLayer4Stream & kNodeLayer4QualifierMask))
                transport = kAddressContextTransportTcp;
            else if (output == (kNodeLayer4Datagram & kNodeLayer4QualifierMask))
                transport = kAddressContextTransportUdp;
        }
        available |= startup.provides;

        if (startup.opens_all_branches)
        {
            const tunnel_array_t *group = &hop->chain->tunnels;
            for (uint16_t i = 0; i < group->len; ++i)
            {
                const tunnel_t *entry = group->tuns[i];
                if (entry->prev == hop && entry != hop->next && ! validateSparePath(entry, transport, available))
                    return false;
            }
        }
    }
    return true;
}

static bool preconnectclientValidateTopology(const tunnel_t *t)
{
    return validateSparePath(t->next, kAddressContextTransportTcp, 0);
}

tunnel_t *preconnectclientTunnelCreate(node_t *node)
{
    const int wc = getWorkersCount();
    tunnel_t *t  = tunnelCreate(node,
                               sizeof(preconnectclient_tstate_t) + (wc * sizeof(preconnectclient_worker_pool_t)),
                               sizeof(preconnectclient_lstate_t));
    if (! t)
    {
        return NULL;
    }

    t->fnInitU       = &preconnectclientTunnelUpstreamInit;
    t->onProtocolProgress = preconnectclientProgress;
    t->onLineCleanup = preconnectclientCleanup;
    t->fnPayloadU    = &preconnectclientTunnelUpstreamPayload;

    t->fnEstD     = &preconnectclientTunnelDownstreamEst;
    t->fnFinishD  = &preconnectclientTunnelDownstreamFinish;
    t->fnPayloadD = &preconnectclientTunnelDownstreamPayload;

    t->onValidateTopology = preconnectclientValidateTopology;
    t->onStart         = &preconnectclientTunnelOnStart;
    t->onWorkerQuiesce = &preconnectclientTunnelOnWorkerQuiesce;
    t->onWorkerStop    = &preconnectclientTunnelOnWorkerStop;
    t->onStop          = &preconnectclientTunnelOnStop;
    t->onDestroy       = &preconnectclientTunnelDestroy;

    preconnectclient_tstate_t *ts = tunnelGetState(t);

    if (! preconnectclientLoadSettings(ts, node->node_settings_json))
    {
        tunnelDestroy(t);
        return NULL;
    }

    for (wid_t wid = 0; wid < wc; ++wid)
    {
        preconnectclient_worker_pool_t *pool = &ts->workers[wid];
        list_init(&pool->owned_spares);
        list_init(&pool->ready_spares);
        pool->refill = (spare_refill_t) {
            .owner = t, .open = preconnectclientOpenSpare, .report_refusal = preconnectclientReportQueueRefusal};
    }
    return t;
}
