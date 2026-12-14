#include "openssl_instance.h"
#include "global_state.h"
#include "loggers/internal_logger.h"
#include "managers/memory_manager.h"
#include "utils/cacert.h"
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <stdio.h>

static void *opennsl_dedicated_malloc(size_t num, const char *file, int line)
{
    discard file;
    discard line;
    return memoryDedicatedAllocate(GSTATE.openssl_dedicated_memory, num);
}

static void *opennsl_dedicated_realloc(void *addr, size_t num, const char *file, int line)
{
    discard file;
    discard line;
    return memoryDedicatedReallocate(GSTATE.openssl_dedicated_memory, addr, num);
}

static void opennsl_dedicated_free(void *addr, const char *file, int line)
{
    discard file;
    discard line;
    memoryDedicatedFree(GSTATE.openssl_dedicated_memory, addr);
}

static void opensslRuntimeCleanup(void)
{
#if OPENSSL_VERSION_NUMBER >= 0x10100000L
    OPENSSL_cleanup();
#else
    ERR_free_strings();
    EVP_cleanup();
    CRYPTO_cleanup_all_ex_data();
#endif
}

wcrypto_status_t opensslGlobalInit(void)
{
    if (GSTATE.flag_openssl_initialized != 0)
    {
        return kWCryptoOk;
    }

    GSTATE.openssl_dedicated_memory = memorymanagerCreateDedicatedMemory();
    const int memory_hooks =
        CRYPTO_set_mem_functions(opennsl_dedicated_malloc, opennsl_dedicated_realloc, opennsl_dedicated_free);
    if (memory_hooks == 0)
    {
        fprintf(stderr,
                "OpenSSL: refusing cryptography startup: allocator-hook installation rejected "
                "(CRYPTO_set_mem_functions_result=%d)\n",
                memory_hooks);
        GSTATE.openssl_dedicated_memory = NULL;
        return kWCryptoBackendFailed;
    }

#if OPENSSL_VERSION_NUMBER >= 0x10100000L
    uint64_t init_flags =
        OPENSSL_INIT_SSL_DEFAULT | OPENSSL_INIT_ADD_ALL_CIPHERS | OPENSSL_INIT_ADD_ALL_DIGESTS | OPENSSL_INIT_NO_ATEXIT;
    const int initialized = OPENSSL_init_ssl(init_flags, NULL);
    if (initialized != 1)
    {
        const unsigned long error = ERR_peek_last_error();
        if (error != 0)
            fprintf(stderr,
                    "OpenSSL: refusing cryptography startup: OPENSSL_init_ssl failed "
                    "(result=%d, openssl_error_code=%lu)\n",
                    initialized,
                    error);
        else
            fprintf(
                stderr, "OpenSSL: refusing cryptography startup: OPENSSL_init_ssl failed (result=%d)\n", initialized);
        opensslRuntimeCleanup();
        GSTATE.openssl_dedicated_memory = NULL;
        return kWCryptoBackendFailed;
    }
#else
    const int initialized = SSL_library_init();
    if (initialized != 1)
    {
        const unsigned long error = ERR_peek_last_error();
        if (error != 0)
            fprintf(stderr,
                    "OpenSSL: refusing cryptography startup: SSL_library_init failed "
                    "(result=%d, openssl_error_code=%lu)\n",
                    initialized,
                    error);
        else
            fprintf(
                stderr, "OpenSSL: refusing cryptography startup: SSL_library_init failed (result=%d)\n", initialized);
        opensslRuntimeCleanup();
        GSTATE.openssl_dedicated_memory = NULL;
        return kWCryptoBackendFailed;
    }
    OpenSSL_add_all_algorithms();
    SSL_load_error_strings();
    ERR_load_crypto_strings();
#if OPENSSL_VERSION_MAJOR < 3
    ERR_load_BIO_strings(); // deprecated since OpenSSL 3.0
#endif
#endif
    GSTATE.flag_openssl_initialized = 1;
    return kWCryptoOk;
}

void opensslGlobalCleanup(void)
{
    if (GSTATE.flag_openssl_initialized == 0)
    {
        return;
    }

    opensslRuntimeCleanup();

    GSTATE.flag_openssl_initialized = 0;
    GSTATE.openssl_dedicated_memory = NULL;
}

ssl_ctx_t sslCtxNew(ssl_ctx_opt_t *param)
{
    ssl_ctx_status_t status;
    ssl_ctx_t        ctx = sslCtxNewWithStatus(param, &status);
    /* Keep file diagnostics for callers that do not request a status. */
    if (status == kSslCtxCaFailed)
        LOGE("TLS: could not load CA certificates from the configured file or directory");
    else if (status == kSslCtxCertificateFailed)
        LOGE("TLS: could not load the PEM certificate chain");
    else if (status == kSslCtxPrivateKeyFailed)
        LOGE("TLS: could not load the PEM private key");
    else if (status == kSslCtxKeyMismatch)
        LOGE("TLS: private key does not match the certificate");
    return ctx;
}

ssl_ctx_t sslCtxNewWithStatus(const ssl_ctx_opt_t *param, ssl_ctx_status_t *status)
{
    assert(status != NULL);
    assert(GSTATE.flag_openssl_initialized); // always done, manually checking is datarace

#if OPENSSL_VERSION_NUMBER < 0x10100000L
    SSL_CTX *ctx = SSL_CTX_new(SSLv23_method());
#else
    SSL_CTX *ctx = SSL_CTX_new(TLS_method());
#endif
    if (ctx == NULL)
    {
        *status = kSslCtxCreateFailed;
        return NULL;
    }
    int         mode    = SSL_VERIFY_NONE;
    const char *ca_file = NULL;
    const char *ca_path = NULL;
    if (param)
    {
        if (param->ca_file && *param->ca_file)
        {
            ca_file = param->ca_file;
        }
        if (param->ca_path && *param->ca_path)
        {
            ca_path = param->ca_path;
        }
        if (ca_file || ca_path)
        {
            if (! SSL_CTX_load_verify_locations(ctx, ca_file, ca_path))
            {
                *status = kSslCtxCaFailed;
                goto ssl_ctx_error;
            }
        }

        if (param->crt_file && *param->crt_file)
        {
            if (! SSL_CTX_use_certificate_chain_file(ctx, param->crt_file))
            {
                *status = kSslCtxCertificateFailed;
                goto ssl_ctx_error;
            }
        }

        if (param->key_file && *param->key_file)
        {
            ERR_clear_error();
            if (! SSL_CTX_use_PrivateKey_file(ctx, param->key_file, SSL_FILETYPE_PEM))
            {
                /* OpenSSL can reject a mismatched key during installation, before the explicit check. */
                const unsigned long error    = ERR_peek_last_error();
                const int           reason   = ERR_GET_REASON(error);
                const bool          mismatch = ERR_GET_LIB(error) == ERR_LIB_X509 &&
                                      (reason == X509_R_KEY_VALUES_MISMATCH || reason == X509_R_KEY_TYPE_MISMATCH);
                *status = mismatch ? kSslCtxKeyMismatch : kSslCtxPrivateKeyFailed;
                goto ssl_ctx_error;
            }
            if (! SSL_CTX_check_private_key(ctx))
            {
                *status = kSslCtxKeyMismatch;
                goto ssl_ctx_error;
            }
        }

        if (param->verify_peer)
        {
            mode = SSL_VERIFY_PEER;
            if (param->endpoint == kSslServer)
            {
                mode |= SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
            }
        }
    }
    if (mode == SSL_VERIFY_PEER && ! ca_file && ! ca_path)
    {
        // SSL_CTX_set_default_verify_paths(ctx);
        // alternative: use the boundeled cacert.pem
        BIO *bio = BIO_new(BIO_s_mem());
        int  n   = BIO_write(bio, cacert_bytes, (int) cacert_len);
        assert(n == (int) cacert_len);
        discard n;
        X509   *x = NULL;
        while (true)
        {
            x = PEM_read_bio_X509_AUX(bio, NULL, NULL, NULL);
            if (x == NULL)
            {
                break;
            }
            X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), x);
            X509_free(x);
            x = NULL;
        }

        BIO_free(bio);
    }

#ifdef SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER
    SSL_CTX_set_mode(ctx, (long) SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
#endif

    SSL_CTX_set_verify(ctx, mode, NULL);

    *status = kSslCtxOk;
    return ctx;
ssl_ctx_error:
    SSL_CTX_free(ctx);
    return NULL;
}

void printSSLState(const SSL *ssl) // NOLINT (ssl in unused problem)
{
    const char *current_state = SSL_state_string_long(ssl);
    LOGD("%s", current_state);
}

// if you get compile error at this function , include the propper logger before this file
static void printSSLErrorWithSeverity(bool fatal)
{
    BIO *bio = BIO_new(BIO_s_mem());
    ERR_print_errors(bio);
    char *buf     = NULL;
    long  bio_len = BIO_get_mem_data(bio, &buf);
    if (bio_len > 0)
    {
        int print_len = bio_len > INT_MAX ? INT_MAX : (int) bio_len;
        if (fatal)
        {
            LOGF("%.*s", print_len, buf);
        }
        else
        {
            LOGE("%.*s", print_len, buf);
        }
    }
    BIO_free(bio);
}

void printSSLError(void)
{
    printSSLErrorWithSeverity(false);
}

_Noreturn void printSSLErrorAndAbort(void)
{
    printSSLErrorWithSeverity(true);
    abort();
}
