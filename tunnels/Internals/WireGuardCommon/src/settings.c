#include "WireGuardCommon/engine.h"

#include "loggers/network_logger.h"

static bool decodeKey(const cJSON *value, uint8_t key[32])
{
    return cJSON_IsString(value) && value->valuestring != NULL &&
           strlen(value->valuestring) == BASE64_ENCODE_OUT_SIZE(32) &&
           wwBase64DecodeCanonical(value->valuestring, (unsigned int) strlen(value->valuestring), key, 32) == 32;
}

bool wireguardCommonInit(wireguard_device_t *device, const char *private_key, void *context,
                         wireguard_callbacks_t callbacks)
{
    uint8_t    key[32] = {0};
    const bool valid =
        private_key != NULL && strlen(private_key) == BASE64_ENCODE_OUT_SIZE(32) &&
        wwBase64DecodeCanonical(private_key, (unsigned int) strlen(private_key), key, sizeof(key)) == 32 &&
        wireguardInit() == kWCryptoOk && wireguardDeviceInit(device, key);
    wCryptoZero(key, sizeof(key));
    if (valid)
    {
        device->context   = context;
        device->callbacks = callbacks;
    }
    else
    {
        *device = (wireguard_device_t) {0};
    }
    return valid;
}

bool wireguardCommonConfigureMtu(wireguard_device_t *device, const cJSON *settings)
{
    int64_t                   mtu    = min(CORE_DEFAULT_MTU, WIREGUARDIF_MTU);
    const json_value_status_t status = jsonGetObjectIntegerInRange(settings, "mtu", 68, UINT16_MAX, &mtu);
    if (status == kJsonValueInvalid || mtu < 68)
    {
        LOGF("WireGuard: settings.mtu must be an integer between 68 and 65535%s",
             status == kJsonValueMissing ? "; inherited core misc.mtu is too small; set an explicit node mtu" : "");
        return false;
    }
    device->padding_mtu = (uint16_t) mtu;
    return true;
}

/* Split a private copy and allow whitespace only around complete CIDRs. */
static bool addAllowedRanges(wireguard_device_t *device, size_t index, char *cursor)
{
    for (unsigned count = 0; cursor != NULL; ++count)
    {
        char *range     = cursor + strspn(cursor, " \t\r\n\v\f");
        char *end       = range + strcspn(range, ", \t\r\n\v\f");
        char *separator = end + strspn(end, " \t\r\n\v\f");
        if (count == WIREGUARD_MAX_SRC_IPS || range == end || (*separator != ',' && *separator != '\0'))
            return false;
        cursor = *separator == ',' ? separator + 1 : NULL;
        *end   = '\0';

        ip_addr_t ip, mask;
        if (parseIPWithSubnetMask(range, &ip, &mask) == ERR_ARG ||
            wireguardifAddAllowedIp(device, index, &ip, &mask) != ERR_OK)
            return false;
    }
    return true;
}

bool wireguardCommonAddConfiguredPeer(wireguard_device_t *device, const cJSON *settings, size_t *index)
{
    int64_t keepalive = 0;
    if (jsonGetObjectIntegerInRange(settings, "persistentkeepalive", 0, UINT16_MAX, &keepalive) == kJsonValueInvalid)
    {
        LOGF("WireGuard: persistentkeepalive must be an integer between 0 and 65535");
        return false;
    }

    const cJSON *allowed = cJSON_GetObjectItemCaseSensitive(settings, "allowedips");
    if (! jsonObjectFieldStringsAreExact(settings, "allowedips") || ! cJSON_IsString(allowed) ||
        allowed->valuestring == NULL || allowed->valuestring[0] == '\0')
    {
        LOGF("WireGuard: allowedips must be a nonempty string");
        return false;
    }

    const cJSON      *public_key = cJSON_GetObjectItemCaseSensitive(settings, "publickey");
    const cJSON      *psk        = cJSON_GetObjectItemCaseSensitive(settings, "presharedkey");
    uint8_t           key[32] = {0}, preshared[32] = {0};
    wireguard_peer_t *peer = NULL;
    if (! jsonObjectFieldStringsAreExact(settings, "publickey") || ! decodeKey(public_key, key))
        LOGF("WireGuard: invalid publickey");
    else if (! jsonObjectFieldStringsAreExact(settings, "presharedkey") || (psk != NULL && ! decodeKey(psk, preshared)))
        LOGF("WireGuard: invalid presharedkey");
    else
    {
        peer = wireguardPeerCreate(device, key, psk != NULL ? preshared : NULL);
        if (peer == NULL)
            LOGF("WireGuard: invalid or duplicate peer publickey");
    }
    wCryptoZero(key, sizeof(key));
    wCryptoZero(preshared, sizeof(preshared));
    if (peer == NULL)
        return false;

    char      *ranges = stringDuplicate(allowed->valuestring);
    const bool valid  = addAllowedRanges(device, peer->id, ranges);
    memoryFree(ranges);
    if (! valid)
    {
        discard wireguardifRemovePeer(device, peer->id);
        LOGF("WireGuard: allowedips must contain 1 to %d comma-separated CIDRs", WIREGUARD_MAX_SRC_IPS);
        return false;
    }
    peer->keepalive_interval = (uint16_t) keepalive;
    *index                   = peer->id;
    return true;
}
