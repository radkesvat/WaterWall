#pragma once

#include "wlibc.h"

typedef enum generic_sniffer_result_e
{
    kGenericSnifferNeedMore = 0,
    kGenericSnifferMissing  = 1,
    kGenericSnifferFound    = 2
} generic_sniffer_result_t;

enum
{
    // Longest supported HTTP/1 method including the separating space.
    kGenericSnifferMethodDecideBytes = sizeof("UNSUBSCRIBE ") - 1U,

    // Keep first-payload protocol sniffing bounded.
    kGenericSnifferMaxWindowBytes = 8192,
};

enum
{
    kGenericSnifferHttp1Host    = 1U << 0U,
    kGenericSnifferHttp1Upgrade = 1U << 1U
};

typedef struct generic_sniffer_http1_s
{
    const uint8_t           *host;
    uint32_t                 host_len;
    generic_sniffer_result_t method;
    generic_sniffer_result_t host_result;
    generic_sniffer_result_t upgrade;
} generic_sniffer_http1_t;

/** The method settles at the separating space. Requested headers share one
 * scan of the complete block. Unrequested fields report Missing. A Found
 * Host borrows the normalized span from payload until the caller releases it. */
generic_sniffer_http1_t  genericsnifferInspectHttp1(const uint8_t *payload, uint32_t payload_len, unsigned headers);
generic_sniffer_result_t genericsnifferSniffHttp1Host(const uint8_t *payload, uint32_t payload_len,
                                                      const uint8_t **host, uint32_t *host_len);
void                     genericsnifferStripHostPortAndDot(const uint8_t **host, uint32_t *host_len);
generic_sniffer_result_t genericsnifferSniffHttp1Request(const uint8_t *payload, uint32_t payload_len);
generic_sniffer_result_t genericsnifferSniffHttp1UpgradeHeader(const uint8_t *payload, uint32_t payload_len);
generic_sniffer_result_t genericsnifferSniffTlsClientHello(const uint8_t *payload, uint32_t payload_len);
/** Found means a valid ClientHello, including one without a usable SNI.
 * Pass both host outputs or neither. On Found, a missing SNI produces NULL
 * and zero. A name borrows payload or, for fragmented input, scratch. */
generic_sniffer_result_t genericsnifferInspectTlsClientHello(const uint8_t *payload, uint32_t payload_len,
                                                             uint8_t         scratch[kGenericSnifferMaxWindowBytes],
                                                             const uint8_t **host, uint32_t *host_len);
/** Found requires a usable SNI. As above, keep payload and scratch alive until
 * the caller has consumed the returned view. */
generic_sniffer_result_t genericsnifferSniffTlsClientHelloSni(const uint8_t *payload, uint32_t payload_len,
                                                              uint8_t         scratch[kGenericSnifferMaxWindowBytes],
                                                              const uint8_t **host, uint32_t *host_len);
generic_sniffer_result_t genericsnifferSniffBittorrentHandshake(const uint8_t *payload, uint32_t payload_len);
