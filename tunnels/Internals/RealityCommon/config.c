#include "RealityCommon/reality_v2.h"

#include "loggers/network_logger.h"

enum
{
    kRealityV2DefaultKdfIterations = 12000,
};

bool realityV2ReadCount(const cJSON *item, uint32_t default_value, uint32_t minimum, uint32_t maximum, uint32_t *value)
{
    if (item == NULL)
    {
        *value = default_value;
        return true;
    }

    /* Both endpoints accept whole-valued JSON numbers, including 1.0 or 1e1. */
    if (! cJSON_IsNumber(item) || item->valuedouble != (double) item->valueint || item->valuedouble < minimum ||
        item->valuedouble > maximum)
    {
        return false;
    }

    *value = (uint32_t) item->valueint;
    return true;
}

static bool realityV2ParseAlgorithm(const cJSON *settings, const char *node_type, uint32_t *algorithm)
{
    const char         *key    = "algorithm";
    const char         *name   = NULL;
    json_value_status_t status = jsonGetObjectNonEmptyString(settings, key, &name);
    if (status == kJsonValueMissing)
    {
        key    = "method";
        status = jsonGetObjectNonEmptyString(settings, key, &name);
    }
    if (status == kJsonValueInvalid)
    {
        LOGF("%s: '%s' must be a supported non-empty string", node_type, key);
        return false;
    }
    if (status == kJsonValueMissing || stricmp(name, "chacha20poly1305") == 0 ||
        stricmp(name, "chacha20-poly1305") == 0)
    {
        *algorithm = kRealityV2AlgorithmChaCha20Poly1305;
        return true;
    }
    if (stricmp(name, "aes256gcm") == 0 || stricmp(name, "aes-256-gcm") == 0 || stricmp(name, "aes-gcm") == 0)
    {
        *algorithm = kRealityV2AlgorithmAes256Gcm;
        return true;
    }

    LOGF("%s: '%s' is unsupported. Use chacha20-poly1305 or aes-gcm", node_type, key);
    return false;
}

bool realityV2Configure(const cJSON *settings, const char *node_type, uint32_t *algorithm,
                        uint8_t root_key[kRealityV2KeySize])
{
    if (cJSON_GetObjectItemCaseSensitive(settings, "max-frame-size") != NULL)
    {
        LOGF("%s: 'max-frame-size' is obsolete; Reality v2 selects native TLS record sizing automatically", node_type);
        return false;
    }

    if (! realityV2ParseAlgorithm(settings, node_type, algorithm))
        return false;

    const char *password = NULL;
    if (jsonGetObjectNonEmptyString(settings, "password", &password) != kJsonValuePresent ||
        stringLength(password) > kRealityV2MaxPasswordByteLength)
    {
        LOGF("%s: 'password' must contain 1..32 bytes", node_type);
        return false;
    }

    const char *salt = "waterwall-reality";
    if (jsonGetObjectNonEmptyString(settings, "salt", &salt) == kJsonValueInvalid ||
        stringLength(salt) > kRealityV2MaxSaltByteLength)
    {
        LOGF("%s: 'salt' must contain 1..32 bytes", node_type);
        return false;
    }

    uint32_t iterations;
    if (! realityV2ReadCount(cJSON_GetObjectItemCaseSensitive(settings, "kdf-iterations"),
                             kRealityV2DefaultKdfIterations,
                             kRealityV2MinKdfIterations,
                             kRealityV2MaxKdfIterations,
                             &iterations))
    {
        LOGF("%s: 'kdf-iterations' must be an integer in range [1, 1000000]", node_type);
        return false;
    }

    if (*algorithm == kRealityV2AlgorithmAes256Gcm && ! wCryptoAes256GcmIsAvailable())
    {
        LOGF("%s: AES-GCM selected but it is unavailable in the active crypto backend", node_type);
        return false;
    }

    const wcrypto_status_t key_status = realityV2DeriveRootKey(password, salt, iterations, root_key);
    if (key_status != kWCryptoOk)
    {
        LOGF("%s: failed to derive root key: %s", node_type, wCryptoStatusString(key_status));
        return false;
    }
    return true;
}
