#pragma once
#include "wcrypto.h"
#include "wlibc.h"

typedef struct ssl_st SSL;

enum ssl_endpoint
{
    kSslServer = 0,
    kSslClient = 1,
};

WCRYPTO_MUST_USE wcrypto_status_t opensslGlobalInit(void);
void                              opensslGlobalCleanup(void);

typedef struct
{
    const char       *crt_file;
    const char       *key_file;
    const char       *ca_file;
    const char       *ca_path;
    short             verify_peer;
    enum ssl_endpoint endpoint;
} ssl_ctx_opt_t;

typedef void *ssl_ctx_t; ///> SSL_CTX

typedef enum
{
    kSslCtxOk,
    kSslCtxCreateFailed,
    kSslCtxCaFailed,
    kSslCtxCertificateFailed,
    kSslCtxPrivateKeyFailed,
    kSslCtxKeyMismatch
} ssl_ctx_status_t;

ssl_ctx_t sslCtxNew(ssl_ctx_opt_t *param);
/* The caller reports the failure and consumes any OpenSSL errors. */
ssl_ctx_t sslCtxNewWithStatus(const ssl_ctx_opt_t *param, ssl_ctx_status_t *status);
void      printSSLState(const SSL *ssl);
void      printSSLError(void);
void      printSSLErrorAndAbort(void);
