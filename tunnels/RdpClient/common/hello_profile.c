#include "RdpClient/hello_profile.h"

bool rdpclientApplyContextHello(SSL_CTX *ctx, const rdp_wire_profile_t *profile)
{
    const rdp_client_hello_t *hello = &profile->client;
    if (hello->groups != NULL && SSL_CTX_set1_groups_list(ctx, hello->groups) != 1)
    {
        return false;
    }
    if (hello->sigalg_count > 0 && SSL_CTX_set_verify_algorithm_prefs(ctx, hello->sigalgs, hello->sigalg_count) != 1)
    {
        return false;
    }
    if (! hello->session_ticket)
    {
        SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
    }
    return true;
}

bool rdpclientApplySslHello(SSL *ssl, const rdp_wire_profile_t *profile)
{
    const rdp_client_hello_t *hello = &profile->client;
    SSL_HELLO_PROFILE         wire;
    memoryZero(&wire, sizeof(wire));
    wire.tls13_ciphers         = hello->tls13_ciphers;
    wire.num_tls13_ciphers     = hello->tls13_cipher_count;
    wire.tls12_ciphers         = hello->tls12_ciphers;
    wire.num_tls12_ciphers     = hello->tls12_cipher_count;
    wire.extension_order       = hello->extension_order;
    wire.num_extension_order   = hello->extension_count;
    wire.ec_point_formats      = hello->ec_point_formats;
    wire.num_ec_point_formats  = hello->ec_point_format_count;
    return SSL_set_hello_profile(ssl, &wire) == 1;
}
