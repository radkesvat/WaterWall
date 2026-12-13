/*
 * Covers shared Reality settings, default key material and root-key limits.
 * CTest: waterwall.reality_config_unit
 */
#include "RealityCommon/reality_v2.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

#define requireEqual(actual, expected, len, message) TEST_EQUAL_BYTES(TEST_FAILURE_EXIT, actual, expected, len, message)

int main(void)
{
    testCaseSet("reality_config_test");
    static const uint8_t expected_root_key[kRealityV2KeySize] = {
        0xb7, 0xb5, 0x29, 0x5c, 0x02, 0x33, 0x91, 0x5f, 0xf2, 0xb7, 0xfa, 0xac, 0x9f, 0x76, 0xe5, 0x70,
        0x6e, 0x2b, 0x4a, 0x1d, 0x46, 0x8d, 0x8c, 0x52, 0x9c, 0xf7, 0x2a, 0x08, 0xd4, 0x8a, 0xb7, 0x8b,
    };
    static const char max_password[]  = "pppppppppppppppppppppppppppppppp";
    static const char max_salt[]      = "ssssssssssssssssssssssssssssssss";
    static const char long_password[] = "ppppppppppppppppppppppppppppppppp";
    static const char long_salt[]     = "sssssssssssssssssssssssssssssssss";

    _Static_assert(sizeof(max_password) - 1 == kRealityV2MaxPasswordByteLength,
                   "root-key test password boundary drifted");
    _Static_assert(sizeof(max_salt) - 1 == kRealityV2MaxSaltByteLength, "root-key test salt boundary drifted");
    _Static_assert(sizeof(long_password) - 1 == kRealityV2MaxPasswordByteLength + 1,
                   "root-key oversized password fixture drifted");
    _Static_assert(sizeof(long_salt) - 1 == kRealityV2MaxSaltByteLength + 1, "root-key oversized salt fixture drifted");

    uint8_t       root_key[kRealityV2KeySize];
    const uint8_t zero_key[kRealityV2KeySize] = {0};
    memset(root_key, 0xff, sizeof(root_key));
    require(realityV2DeriveRootKey("p", "s", 1, root_key) == kWCryptoInvalidState,
            "Reality root-key derivation lost the crypto failure status");
    requireEqual(root_key, zero_key, sizeof(root_key), "failed Reality derivation left root-key bytes set");

    require(wCryptoGlobalInit() == kWCryptoOk, "crypto global initialization failed");
    require(realityV2DeriveRootKey("p", "s", 1, root_key) == kWCryptoOk, "one-byte Reality credentials were rejected");
    require(realityV2DeriveRootKey(max_password, max_salt, 1, root_key) == kWCryptoOk,
            "maximum Reality credentials were rejected at one iteration");
    require(realityV2DeriveRootKey(max_password, max_salt, 3, root_key) == kWCryptoOk,
            "maximum Reality credentials were rejected at multiple iterations");

    require(realityV2DeriveRootKey("", "s", 1, root_key) == kWCryptoInvalidArgument,
            "empty Reality password was accepted");
    require(realityV2DeriveRootKey("p", "", 1, root_key) == kWCryptoInvalidArgument, "empty Reality salt was accepted");
    require(realityV2DeriveRootKey(long_password, "s", 1, root_key) == kWCryptoInvalidArgument,
            "oversized Reality password was accepted at one iteration");
    require(realityV2DeriveRootKey("p", long_salt, 1, root_key) == kWCryptoInvalidArgument,
            "oversized Reality salt was accepted");
    require(realityV2DeriveRootKey("p", "s", 0, root_key) == kWCryptoInvalidArgument,
            "zero Reality KDF iterations were accepted");
    require(realityV2DeriveRootKey("p", "s", kRealityV2MaxKdfIterations + 1U, root_key) == kWCryptoInvalidArgument,
            "out-of-range Reality KDF iterations were accepted");
    require(realityV2DeriveRootKey(NULL, "s", 1, root_key) == kWCryptoInvalidArgument &&
                realityV2DeriveRootKey("p", NULL, 1, root_key) == kWCryptoInvalidArgument &&
                realityV2DeriveRootKey("p", "s", 1, NULL) == kWCryptoInvalidArgument,
            "null Reality KDF input was accepted");

    require(realityV2DeriveRootKey("reality-root-vector", "waterwall-reality", 12000, root_key) == kWCryptoOk,
            "fixed Reality root-key vector derivation failed");
    requireEqual(root_key,
                 expected_root_key,
                 sizeof(expected_root_key),
                 "Reality root-key derivation changed for a valid configuration");

    uint32_t algorithm;
    cJSON   *settings = cJSON_Parse("{\"password\":\"reality-root-vector\"}");
    require(settings != NULL && realityV2Configure(settings, "RealityClient", &algorithm, root_key),
            "minimal Reality settings were rejected");
    require(algorithm == kRealityV2AlgorithmChaCha20Poly1305, "default Reality algorithm changed");
    requireEqual(root_key, expected_root_key, sizeof(expected_root_key), "default Reality salt or KDF count changed");
    cJSON_Delete(settings);

    settings = cJSON_Parse("{\"password\":\"p\",\"kdf-iterations\":1,\"method\":\"AES-256-GCM\"}");
    require(settings != NULL, "invalid algorithm alias fixture");
    const bool aes_available = wCryptoAes256GcmIsAvailable();
    require(realityV2Configure(settings, "RealityServer", &algorithm, root_key) == aes_available,
            "method alias ignored AES-GCM availability");
    if (aes_available)
        require(algorithm == kRealityV2AlgorithmAes256Gcm, "method alias failed to select AES-GCM");
    cJSON_AddStringToObject(settings, "algorithm", "chacha20poly1305");
    require(realityV2Configure(settings, "RealityServer", &algorithm, root_key) &&
                algorithm == kRealityV2AlgorithmChaCha20Poly1305,
            "algorithm did not take precedence over method");
    cJSON_Delete(settings);

    memset(root_key, 0, sizeof(root_key));
    wCryptoGlobalCleanup();
    return 0;
}
