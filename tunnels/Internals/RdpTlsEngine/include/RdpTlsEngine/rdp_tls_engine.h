#pragma once

#include "wwapi.h"

#include "TlsBufferBio/buffer_bio.h"

#include <openssl/ssl.h>

/*
 * Thin, provider-neutral TLS adapter used by RdpClient (BoringSSL) and
 * RdpServer (OpenSSL). The single source file is compiled into each node's own
 * library with the provider's headers, exactly as TlsBufferBio is, so SSL, BIO
 * and SSL_CTX objects never cross the library boundary. Only owned bytes and
 * plain values leave this interface.
 *
 * The adapter never calls another tunnel. Every ciphertext buffer produced by
 * the SSL object stays queued in the write BIO until the caller drains it with
 * rdptlsTakeOutput(), after the SSL call returned.
 */

#ifdef OPENSSL_IS_BORINGSSL
#define rdptlsInit       rdptlsBoringInit
#define rdptlsDestroy    rdptlsBoringDestroy
#define rdptlsFeed       rdptlsBoringFeed
#define rdptlsHandshake  rdptlsBoringHandshake
#define rdptlsTakeOutput rdptlsBoringTakeOutput
#define rdptlsRead       rdptlsBoringRead
#define rdptlsWrite      rdptlsBoringWrite
#define rdptlsWriteRecord rdptlsBoringWriteRecord
#define rdptlsShutdown   rdptlsBoringShutdown
#define rdptlsRetained   rdptlsBoringRetained
#define rdptlsBinding    rdptlsBoringBinding
#define rdptlsErrorText  rdptlsBoringErrorText
#endif

typedef struct rdp_tls_s
{
    SSL *ssl;
    bool server;       /* accept side */
    bool flight_taken; /* the first server flight already left (TLS 1.2 record grouping applies once) */
} rdp_tls_t;

typedef enum rdp_tls_handshake_e
{
    kRdpTlsHandshakeWantMore, /* needs ciphertext from the peer (output may be pending) */
    kRdpTlsHandshakeDone,
    kRdpTlsHandshakeFailed
} rdp_tls_handshake_t;

typedef enum rdp_tls_read_e
{
    kRdpTlsReadData,   /* *length bytes were delivered */
    kRdpTlsReadIdle,   /* no complete record available */
    kRdpTlsReadClosed, /* peer close_notify: clean end of stream */
    kRdpTlsReadFailed  /* fatal TLS error */
} rdp_tls_read_t;

typedef enum rdp_tls_binding_e
{
    kRdpTlsBindingOk,
    kRdpTlsBindingNotCompleted,
    kRdpTlsBindingVersion,    /* neither TLS 1.3 nor TLS 1.2 */
    kRdpTlsBindingNoExtMaster, /* TLS 1.2 without Extended Master Secret */
    kRdpTlsBindingResumed,
    kRdpTlsBindingExportFailed
} rdp_tls_binding_t;

/* Creates SSL + both BIOs on ctx. server selects accept versus connect state.
 * On failure nothing is left allocated. */
bool rdptlsInit(rdp_tls_t *tls, SSL_CTX *ctx, buffer_pool_t *pool, bool server);
void rdptlsDestroy(rdp_tls_t *tls);

/* Consumes buf on every result. false: input admission refused (terminal). */
bool rdptlsFeed(rdp_tls_t *tls, sbuf_t *buf);

rdp_tls_handshake_t rdptlsHandshake(rdp_tls_t *tls);

/* Transfers the oldest queued ciphertext buffer; NULL when none. For the accept side of a TLS 1.2 handshake the
 * plaintext handshake records of the first server flight (ServerHello .. ServerHelloDone, all before the first
 * ChangeCipherSpec) that sit in one queued buffer are merged into one record, as common TLS servers emit them.
 * Handshake messages may share a record (RFC 5246 6.2.1) and the Finished transcript covers
 * messages, not record boundaries. TLS 1.3 and every encrypted record are never touched. */
sbuf_t *rdptlsTakeOutput(rdp_tls_t *tls);

rdp_tls_read_t rdptlsRead(rdp_tls_t *tls, uint8_t *out, size_t capacity, size_t *length);

/* Writes the whole range as application data (retrying partial progress).
 * Returns false on any TLS failure. */
bool rdptlsWrite(rdp_tls_t *tls, const uint8_t *data, size_t length);

typedef enum rdp_tls_write_e
{
    kRdpTlsWriteOk,
    kRdpTlsWriteRetry, /* WANT_READ/WANT_WRITE: retry with the SAME pointer and length after draining output */
    kRdpTlsWriteFailed
} rdp_tls_write_t;

/* Submits one retained application-record payload (length <= 16384) as ONE
 * SSL_write, so the provider emits exactly one TLS record for it. Partial
 * writes are not enabled: a write either takes the whole range or reports
 * Retry/Failed. On Retry the caller drains rdptlsTakeOutput() and calls again
 * with the unchanged data and length. */
rdp_tls_write_t rdptlsWriteRecord(rdp_tls_t *tls, const uint8_t *data, size_t length);

/* Bytes currently retained by this connection's input BIO (unread/partial records) plus its
 * queued output BIO. Used for the session aggregate. */
size_t rdptlsRetained(const rdp_tls_t *tls);

/* Queues close_notify; the caller drains the output afterwards. */
void rdptlsShutdown(rdp_tls_t *tls);

/* RFC 9266 tls-exporter after the handshake finished, enforcing: TLS 1.3, or
 * TLS 1.2 with Extended Master Secret; no resumption. The label is
 * "EXPORTER-Channel-Binding" with an explicitly present zero-length context. */
rdp_tls_binding_t rdptlsBinding(rdp_tls_t *tls, uint8_t out[32]);

/* Pops the newest provider error into a static diagnostic (never secrets). */
const char *rdptlsErrorText(void);
