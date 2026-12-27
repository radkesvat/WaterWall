/*
 * Covers: encryption crypto failure; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Checks: real constructor and Init, failed decryption, Abort without graceful completion, slot and buffer settlement.
 * CTest: waterwall.encryptionclient_crypto_failure_unit; waterwall.encryptionserver_crypto_failure_unit
 */
#if defined(TEST_ENCRYPTION_CLIENT)
#include "EncryptionClient/interface.h"
#define nodeGet           nodeEncryptionClientGet
#define encryptionPayload tunnelDownstreamPayload
#elif defined(TEST_ENCRYPTION_SERVER)
#include "EncryptionServer/interface.h"
#define nodeGet           nodeEncryptionServerGet
#define encryptionPayload tunnelUpstreamPayload
#else
#error "select an Encryption tunnel test role"
#endif

#include "EncryptionCommon/record.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"

static bool decrypt_wrapper_called;

wcrypto_status_t __wrap_wCryptoChaCha20Poly1305Decrypt(unsigned char *dst, size_t dst_capacity,
                                                       const unsigned char *src, size_t src_len,
                                                       const unsigned char *ad, size_t ad_len,
                                                       const unsigned char nonce[WCRYPTO_CHACHA20POLY1305_NONCE_SIZE],
                                                       const unsigned char key[WCRYPTO_CHACHA20POLY1305_KEY_SIZE]);

wcrypto_status_t __wrap_wCryptoChaCha20Poly1305Decrypt(unsigned char *dst, size_t dst_capacity,
                                                       const unsigned char *src, size_t src_len,
                                                       const unsigned char *ad, size_t ad_len,
                                                       const unsigned char nonce[WCRYPTO_CHACHA20POLY1305_NONCE_SIZE],
                                                       const unsigned char key[WCRYPTO_CHACHA20POLY1305_KEY_SIZE])
{
    decrypt_wrapper_called = true;
    discard src;
    discard ad;
    discard ad_len;
    discard nonce;
    discard key;
    if (dst != NULL && src_len >= WCRYPTO_AEAD_TAG_SIZE && dst_capacity >= src_len - WCRYPTO_AEAD_TAG_SIZE)
    {
        memoryZero(dst, src_len - WCRYPTO_AEAD_TAG_SIZE);
    }
    return kWCryptoBackendFailed;
}

int main(void)
{
    twfSetCase("Encryption refuses a failed decrypt before delivering plaintext");
    twfRequire(wCryptoGlobalInit() == kWCryptoOk, "crypto global initialization failed");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 65536, kEncryptionFramePrefixSize);
    node_t descriptor             = nodeGet();
    descriptor.node_settings_json = cJSON_Parse("{\"password\":\"fixture\",\"kdf-iterations\":1}");
    twf_trace_t trace             = {0};
    tunnel_t   *prev              = twfCreatePrevTunnel(&trace);
    tunnel_t   *encryption        = descriptor.createHandle(&descriptor);
    tunnel_t   *next              = twfCreateNextTunnel(&trace);
    twfRequire(encryption != NULL, "failed to create Encryption failure fixture");
    tunnelBind(prev, encryption);
    tunnelBind(encryption, next);
    tunnel_t       *path[] = {prev, encryption, next};
    tunnel_chain_t *chain  = twfChainCreate(path, ARRAY_SIZE(path), false);
    line_t         *line   = twfObservedLine(prev);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(line), kAddressContextTransportTcp);
    tunnelNextUpstreamInit(prev, line);
    twfRequire(trace.next_init == 1, "failed to initialize both neighbors");

    enum
    {
        kBodyLength  = kEncryptionNonceSize + kEncryptionTagSize,
        kFrameLength = kEncryptionTlsHeaderSize + kBodyLength,
    };
    sbuf_t *frame = bufferpoolGetSmallBuffer(env.pool);
    twfRequire(frame != NULL && sbufGetWritableCapacity(frame) >= kFrameLength,
               "failed to allocate Encryption failure frame");
    sbufSetLength(frame, kFrameLength);
    uint8_t *bytes = sbufGetMutablePtr(frame);
    memoryZero(bytes, kFrameLength);
    bytes[0] = kEncryptionTlsApplicationData;
    bytes[1] = kEncryptionTlsVersionMajor;
    bytes[2] = kEncryptionTlsVersionMinor;
    bytes[3] = (uint8_t) (kBodyLength >> 8);
    bytes[4] = (uint8_t) kBodyLength;

    encryptionPayload(encryption, line, frame);

    twfRequire(decrypt_wrapper_called, "Encryption failure shim was not exercised");
    twfRequire(trace.prev_payload == 0 && trace.next_payload == 0,
               "Encryption forwarded plaintext after decrypt failure");
    twfRequire(line->aborting && ! lineIsAlive(line) && trace.next_finish == 0 && trace.prev_finish == 0,
               "Encryption decrypt failure did not abort the affected stream");
    twfReleaseObservedLine(line);
    twfChainDestroy(chain);
    tunnelDestroy(prev);
    encryption->onDestroy(encryption, wwLifecycleProcessShutdown());
    tunnelDestroy(next);
    cJSON_Delete(descriptor.node_settings_json);
    memoryFree(descriptor.type);
    twfRequireNoLeakedBuffers();
    twfWorkerEnvTeardown(&env);
    wCryptoGlobalCleanup();
    return 0;
}
