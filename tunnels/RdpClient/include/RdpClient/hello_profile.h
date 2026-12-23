#pragma once

#include "wwapi.h"

#include "RdpCommon/rdp_config.h"

#include <openssl/ssl.h>

/*
 * Applies the ClientHello shaping of a wire profile (rdp_client_hello_t) to the BoringSSL objects of RdpClient.
 * Split in two because BoringSSL keeps some settings per SSL_CTX (groups, signature algorithms, ticket option) and
 * the vendored cipher / extension-order / point-format advertisement per SSL (SSL_set_hello_profile).
 * Neither call changes which cipher suite or protocol version the client accepts from the server.
 */
bool rdpclientApplyContextHello(SSL_CTX *ctx, const rdp_wire_profile_t *profile);
bool rdpclientApplySslHello(SSL *ssl, const rdp_wire_profile_t *profile);
