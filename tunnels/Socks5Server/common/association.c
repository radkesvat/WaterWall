#include "internal.h"

#include "AuthenticationClient/interface.h"
#include "loggers/network_logger.h"

const socks5server_assoc_entry_t *socks5serverFindWorkerAssociation(tunnel_t                             *t,
                                                                    udplistener_dynamic_endpoint_handle_t handle)
{
    assert(t != NULL);
    const socks5server_tstate_t *ts  = tunnelGetState(t);
    const wid_t                  wid = handle.owner_wid;
    if (! udplistenerDynamicEndpointHandleIsValid(handle) || ! ts->worker_associations || wid >= ts->workers_count ||
        ! currentThreadOwnsWorker(wid))
    {
        return NULL;
    }

    const socks5server_assoc_map_t_value *item =
        socks5server_assoc_map_t_get(&ts->worker_associations[wid], handle.generation);
    return item ? &item->second : NULL;
}

const socks5server_assoc_entry_t *socks5serverFindActiveAssociation(tunnel_t *t, line_t *client,
                                                                    udplistener_dynamic_endpoint_handle_t handle)
{
    const uint16_t port = lineGetRoutingContext(client)->local_listener_port;
    if (handle.owner_wid != lineGetWID(client) || port == 0)
    {
        return NULL;
    }

    const socks5server_assoc_entry_t *entry = socks5serverFindWorkerAssociation(t, handle);
    if (! entry || entry->assigned_port != port || ! tunnelDispatchAdmitCallback(entry->control, t))
    {
        return NULL;
    }
    return entry;
}

/* Validate the provider's metadata at Init and again on first ingress. */
udplistener_dynamic_endpoint_handle_t socks5serverUdpClientHandle(tunnel_t *t, line_t *client)
{
    const socks5server_tstate_t          *ts       = tunnelGetState(t);
    const udplistener_dynamic_provider_t *provider = &ts->dynamic_provider;
    udplistener_dynamic_line_info_t info = {0};
    if (! provider->instance || ! provider->get_line_info ||
        ! provider->get_line_info(provider->instance, client, &info) || ! info.is_dynamic ||
        info.expected_wid != lineGetWID(client) || info.generation != info.handle.generation ||
        info.bound_local_port != lineGetRoutingContext(client)->local_listener_port)
    {
        return (udplistener_dynamic_endpoint_handle_t) {0};
    }
    return info.handle;
}

/* The provider terminal callback runs after invalidating its handle. It can
 * fire during a write on the UDP client. Remove exactly that generation
 * before asking WW to settle its control, even before first ingress. */
static void providerRetired(tunnel_t *t, udplistener_dynamic_endpoint_handle_t handle)
{
    const socks5server_assoc_entry_t *entry = socks5serverFindWorkerAssociation(t, handle);
    if (! entry)
        return;
    line_t                *control = entry->control;
    socks5server_lstate_t *ls      = lineGetState(control, t);
    assert(udplistenerDynamicEndpointHandleEquals(ls->dynamic_handle, handle));
    discard socks5serverDetachUdpAssociation(t, ls);
    tunnelFailLine(t, control);
}

bool socks5serverRegisterUdpAssociation(tunnel_t *t, line_t *l, const user_handle_t *user_handle,
                                        const address_context_t *udp_peer_hint, uint16_t *assigned_port_out)
{
    assert(assigned_port_out != NULL);
    socks5server_tstate_t *ts  = tunnelGetState(t);
    wid_t                  wid = lineGetWID(l);

    if (ts->worker_associations == NULL || wid >= ts->workers_count || ! currentThreadOwnsWorker(wid) ||
        ! lineIsAuthenticated(l) || ! lineIsAlive(l))
    {
        return false;
    }

    if (ts->dynamic_provider.instance == NULL || ts->dynamic_provider.open == NULL ||
        ts->dynamic_provider.activate == NULL || ts->dynamic_provider.close == NULL)
    {
        return false;
    }

    const address_context_t *src_ctx = lineGetSourceAddressContext(l);
    if (! addresscontextIsIp(src_ctx))
    {
        return false;
    }

    ip_addr_t expected_peer_ip = src_ctx->ip_address;
    normalizeIpAddr(&expected_peer_ip);
    if (ipAddrIsWildcard(&expected_peer_ip))
    {
        return false;
    }

    uint16_t expected_source_port = 0;

    if (udp_peer_hint != NULL && addresscontextIsIp(udp_peer_hint))
    {
        ip_addr_t requested_peer_ip = udp_peer_hint->ip_address;
        normalizeIpAddr(&requested_peer_ip);
        if (! ipAddrIsWildcard(&requested_peer_ip) && ! ipAddrEqualsExact(&requested_peer_ip, &expected_peer_ip))
        {
            /* RFC 1928 permits a hint, not a client-selected foreign relay identity. */
            return false;
        }
        expected_source_port = udp_peer_hint->port;
    }
    else if (udp_peer_hint != NULL)
    {
        expected_source_port = udp_peer_hint->port;
    }

    socks5server_lstate_t *ls = lineGetState(l, t);
    if (ls->dynamic_handle.generation != 0)
    {
        return false;
    }

    udplistener_dynamic_endpoint_open_request_t req = {
        .owner                = t,
        .on_retire            = providerRetired,
        .expected_peer_ip     = expected_peer_ip,
        .expected_source_port = expected_source_port,
    };
    udplistener_dynamic_endpoint_open_result_t res;

    if (! ts->no_auth && ! authenticationclientUserCanStartSession(ts->auth_client_tunnel, user_handle))
    {
        return false;
    }

    if (! ts->dynamic_provider.open(ts->dynamic_provider.instance, wid, &req, &res))
    {
        return false;
    }

    if (! udplistenerDynamicEndpointHandleIsValid(res.handle) || res.handle.owner_wid != wid ||
        res.bound_local_port == 0 || sockaddrPort(&res.bound_local_addr) != res.bound_local_port)
    {
        if (res.handle.owner_wid == wid)
        {
            ts->dynamic_provider.close(ts->dynamic_provider.instance, res.handle);
        }
        return false;
    }

    const char *src_username = lineGetAuthenticatedUsername(l);
    const char *src_password = lineGetAuthenticatedPassword(l);

    socks5server_assoc_entry_t entry = {
        .assigned_port = res.bound_local_port,
        .user_handle   = *user_handle,
        .auth_username = src_username != NULL ? stringDuplicate(src_username) : NULL,
        .auth_password = src_password != NULL ? stringDuplicate(src_password) : NULL,
        .control       = l,
    };

    socks5server_assoc_map_t *map = &ts->worker_associations[wid];
    if (! socks5server_assoc_map_t_insert(map, res.handle.generation, entry).inserted)
    {
        socks5serverAssocEntryFreeCreds(&entry);
        ts->dynamic_provider.close(ts->dynamic_provider.instance, res.handle);
        return false;
    }

    /* Publish both ends before activation can admit input. Do not retain
     * an iterator across the call into the provider. */
    ls->dynamic_handle = res.handle;
    if (! ts->dynamic_provider.activate(ts->dynamic_provider.instance, res.handle))
    {
        discard socks5serverDetachUdpAssociation(t, ls);
        ts->dynamic_provider.close(ts->dynamic_provider.instance, res.handle);
        return false;
    }

    *assigned_port_out = res.bound_local_port;
    return true;
}

udplistener_dynamic_endpoint_handle_t socks5serverDetachUdpAssociation(tunnel_t *t, socks5server_lstate_t *ls)
{
    if (ls->dynamic_handle.generation == 0)
    {
        return ls->dynamic_handle;
    }

    socks5server_tstate_t                *ts     = tunnelGetState(t);
    udplistener_dynamic_endpoint_handle_t handle = ls->dynamic_handle;
    ls->dynamic_handle                           = (udplistener_dynamic_endpoint_handle_t) {0};

    if (handle.owner_wid >= ts->workers_count || ! currentThreadOwnsWorker(handle.owner_wid))
    {
        LOGF("Socks5Server: control association handle has an invalid owner worker");
        abortProgramNow(1);
    }

    socks5server_assoc_map_t     *map = &ts->worker_associations[handle.owner_wid];
    socks5server_assoc_map_t_iter it  = socks5server_assoc_map_t_find(map, handle.generation);
    if (it.ref != socks5server_assoc_map_t_end(map).ref)
    {
        socks5serverAssocEntryFreeCreds(&it.ref->second);
        socks5server_assoc_map_t_erase_at(map, it);
    }

    return handle;
}
