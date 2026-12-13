#include "quic_engine_internal.h"

#include <algorithm>
#include <cassert>
#include <cstring>
#include <mutex>
#include <new>
#include <utility>

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include "quiche/quic/core/crypto/certificate_view.h"
#include "quiche/quic/core/crypto/proof_source_x509.h"
#include "quiche/quic/core/crypto/proof_verifier.h"
#include "quiche/quic/core/crypto/quic_random.h"
#include "quiche/quic/platform/api/quic_flags.h"

extern "C"
{
    extern unsigned char cacert_bytes[];
    extern unsigned int  cacert_len;
}

using ww_quic::Allocator;
using ww_quic::Certificates;
using ww_quic::Fatal;
using ww_quic::RepositoryObject;
using ww_quic::SetError;
using ww_quic::String;

namespace
{
constexpr size_t kCredentialLimit = 4 * 1024 * 1024;
constexpr size_t kMaxChain        = 32;
constexpr size_t kMaxRoots        = 4096;

std::vector<std::string> LibraryCertificates(const Certificates &certificates)
{
    std::vector<std::string> result;
    result.reserve(certificates.size());
    for (const auto &cert : certificates)
        result.emplace_back(cert.data(), cert.size());
    return result;
}

bool ReadFile(const char *path, String *output)
{
    FILE *file = std::fopen(path, "rb");
    if (file == nullptr)
        return false;
    char chunk[4096];
    while (size_t size = std::fread(chunk, 1, sizeof(chunk), file))
    {
        if (output->size() > kCredentialLimit - size)
        {
            std::fclose(file);
            return false;
        }
        output->append(chunk, size);
    }
    bool success = ! std::ferror(file);
    std::fclose(file);
    return success;
}

template <typename AddCertificate>
bool LoadCertificates(const ww_quic_settings_t &settings, const String &pem, size_t limit, AddCertificate add)
{
    bssl::UniquePtr<BIO> bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    if (! bio)
        Fatal(settings);
    ERR_clear_error();
    size_t count = 0;
    for (;;)
    {
        bssl::UniquePtr<X509> cert(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr));
        if (! cert)
            break;
        if (++count > limit || ! add(cert.get()))
            return false;
    }
    const uint32_t error = ERR_peek_last_error();
    ERR_clear_error();
    return count != 0 && ERR_GET_LIB(error) == ERR_LIB_PEM && ERR_GET_REASON(error) == PEM_R_NO_START_LINE;
}

bool LoadTrustStore(ww_quic_config &config, const String &pem)
{
    config.trust_store.reset(X509_STORE_new());
    if (! config.trust_store)
        Fatal(config.settings);
    // BoringSSL retains each parsed root. Publish only the completed store.
    return LoadCertificates(config.settings, pem, kMaxRoots, [&](X509 *cert) {
        if (! X509_STORE_add_cert(config.trust_store.get(), cert))
            Fatal(config.settings);
        return true;
    });
}

bool LoadServerChain(ww_quic_config &config, const String &pem)
{
    // QUICHE's server proof source takes the certificate chain in DER format.
    return LoadCertificates(config.settings, pem, kMaxChain, [&](X509 *cert) {
        const int length = i2d_X509(cert, nullptr);
        if (length <= 0)
            return false;
        String encoded(static_cast<size_t>(length), '\0', Allocator<char>(config.settings));
        auto  *data = reinterpret_cast<uint8_t *>(encoded.data());
        if (i2d_X509(cert, &data) != length)
            return false;
        config.certificates.push_back(std::move(encoded));
        return true;
    });
}

class VerifyContext final : public quic::ProofVerifyContext, public RepositoryObject
{
};
class Verifier final : public quic::ProofVerifier, public RepositoryObject
{
  public:
    explicit Verifier(const ww_quic_config &config) : config_(config) {}
    quic::QuicAsyncStatus VerifyProof(const std::string &, uint16_t, const std::string &, quic::QuicTransportVersion,
                                      absl::string_view, const std::vector<std::string> &, const std::string &,
                                      const std::string &, const quic::ProofVerifyContext *, std::string *error,
                                      std::unique_ptr<quic::ProofVerifyDetails> *,
                                      std::unique_ptr<quic::ProofVerifierCallback>) override
    {
        *error = "Legacy QUIC crypto is disabled; QUIC v1 requires TLS 1.3";
        return quic::QUIC_FAILURE;
    }
    quic::QuicAsyncStatus VerifyCertChain(const std::string                    &hostname, uint16_t,
                                          const std::vector<absl::string_view> &certs, const std::string &,
                                          const std::string &, const quic::ProofVerifyContext *, std::string *error,
                                          std::unique_ptr<quic::ProofVerifyDetails> *, uint8_t *alert,
                                          std::unique_ptr<quic::ProofVerifierCallback>) override
    {
        if (! config_.settings.verify)
            return quic::QUIC_SUCCESS;
        *alert = SSL_AD_BAD_CERTIFICATE;
        if (certs.empty() || certs.size() > kMaxChain)
        {
            *error = "Missing or oversized peer certificate chain";
            return quic::QUIC_FAILURE;
        }
        bssl::UniquePtr<STACK_OF(X509)> chain(sk_X509_new_null());
        bssl::UniquePtr<X509_STORE_CTX> context(X509_STORE_CTX_new());
        if (! chain || ! context)
            Fatal(config_.settings);
        for (auto encoded : certs)
        {
            const auto           *p = reinterpret_cast<const uint8_t *>(encoded.data());
            bssl::UniquePtr<X509> cert(d2i_X509(nullptr, &p, static_cast<long>(encoded.size())));
            if (! cert || p != reinterpret_cast<const uint8_t *>(encoded.data()) + encoded.size())
            {
                *error = "Malformed peer certificate";
                return quic::QUIC_FAILURE;
            }
            if (! sk_X509_push(chain.get(), cert.get()))
                Fatal(config_.settings);
            cert.release();
        }
        if (! X509_STORE_CTX_init(context.get(), config_.trust_store.get(), sk_X509_value(chain.get(), 0), chain.get()))
            Fatal(config_.settings);
        X509_VERIFY_PARAM *parameters = X509_STORE_CTX_get0_param(context.get());
        X509_VERIFY_PARAM_set_hostflags(parameters, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
        if (! X509_VERIFY_PARAM_set1_host(parameters, hostname.data(), hostname.size()) ||
            ! X509_STORE_CTX_set_purpose(context.get(), X509_PURPOSE_SSL_SERVER))
            Fatal(config_.settings);
        if (X509_verify_cert(context.get()) != 1)
        {
            *error = X509_verify_cert_error_string(X509_STORE_CTX_get_error(context.get()));
            return quic::QUIC_FAILURE;
        }
        return quic::QUIC_SUCCESS;
    }
    std::unique_ptr<quic::ProofVerifyContext> CreateDefaultContext() override
    {
        return std::unique_ptr<VerifyContext>(new (config_.settings) VerifyContext);
    }

  private:
    // The configuration outlives every engine. Hostname and purpose belong
    // to the current X509_STORE_CTX, so workers can verify independently.
    const ww_quic_config &config_;
};
} // namespace

std::unique_ptr<quic::QuicCryptoClientConfig> ww_quic_config::CreateClientCrypto() const
{
    auto verifier = std::unique_ptr<Verifier>(new (settings) Verifier(*this));
    auto crypto   = std::make_unique<quic::QuicCryptoClientConfig>(std::move(verifier));
    SSL_CTX_set_early_data_enabled(crypto->ssl_ctx(), 0);
    return crypto;
}

std::unique_ptr<quic::QuicCryptoServerConfig> ww_quic_config::CreateServerCrypto() const
{
    EVP_PKEY_up_ref(key.get());
    auto proof = quic::ProofSourceX509::Create(quiche::QuicheReferenceCountedPointer<quic::ProofSource::Chain>(
                                                   new quic::ProofSource::Chain(LibraryCertificates(certificates))),
                                               quic::CertificatePrivateKey(bssl::UniquePtr<EVP_PKEY>(key.get())));
    if (! proof)
        Fatal(settings);
    char secret[32];
    quic::QuicRandom::GetInstance()->RandBytes(secret, sizeof(secret));
    auto server_crypto = std::make_unique<quic::QuicCryptoServerConfig>(absl::string_view(secret, sizeof(secret)),
                                                                        quic::QuicRandom::GetInstance(),
                                                                        std::move(proof),
                                                                        quic::KeyExchangeSource::Default());
    SSL_CTX_set_early_data_enabled(server_crypto->ssl_ctx(), 0);
    SSL_CTX_set_num_tickets(server_crypto->ssl_ctx(), 0);
    return server_crypto;
}

extern "C" ww_quic_config_t *ww_quic_config_create(const ww_quic_settings_t *settings, char *error, size_t error_size)
try
{
    assert(settings && settings->allocate && settings->deallocate);
    static std::once_flag flags_once;
    std::call_once(flags_once, [] {
        SetQuicFlag(quic_bounded_crypto_send_buffer, true);
        SetQuicFlag(quic_enforce_strict_amplification_factor, true);
    });
    const auto &s = *settings;
    if (! s.protocol || std::strlen(s.protocol) < 1 || std::strlen(s.protocol) > 255 ||
        ! std::all_of(
            s.protocol, s.protocol + std::strlen(s.protocol), [](unsigned char c) { return c >= 32 && c <= 126; }))
    {
        SetError(error, error_size, "protocol must contain 1..255 printable ASCII bytes");
        return nullptr;
    }
    if (s.handshake_timeout_ms == 0 || s.handshake_timeout_ms > WW_QUIC_MAX_TIMEOUT_MS || s.idle_timeout_ms == 0 ||
        s.idle_timeout_ms > WW_QUIC_MAX_TIMEOUT_MS || s.close_drain_timeout_ms == 0 ||
        s.close_drain_timeout_ms > WW_QUIC_MAX_TIMEOUT_MS || s.max_packet_size < 1200 || s.max_packet_size > 1452 ||
        s.max_buffered_bytes < s.max_packet_size || s.max_buffered_bytes > WW_QUIC_MAX_BUFFERED_BYTES ||
        s.max_buffered_buffers == 0 || s.max_buffered_buffers > WW_QUIC_MAX_BUFFERED_BUFFERS ||
        s.receive_window_bytes < 16384 || s.receive_window_bytes > s.max_buffered_bytes ||
        s.receive_window_bytes > WW_QUIC_MAX_RECEIVE_WINDOW)
    {
        SetError(error,
                 error_size,
                 "invalid QUIC timeout, max-packet-size (1200..1452), queue, or receive-window-bytes geometry");
        return nullptr;
    }
    if ((size_t(s.max_buffered_buffers) + 1) * WW_QUIC_EVENT_DESCRIPTOR_CHARGE > s.max_buffered_bytes)
    {
        SetError(error, error_size, "max-buffered-buffers descriptor storage exceeds max-buffered-bytes");
        return nullptr;
    }
    if (s.is_client)
    {
        if (! s.sni || std::strlen(s.sni) == 0 || std::strlen(s.sni) > 253)
        {
            SetError(error, error_size, "sni must be an ASCII DNS name of 1..253 bytes");
            return nullptr;
        }
        size_t label = 0;
        for (const char *p = s.sni; *p; ++p)
        {
            unsigned char c = static_cast<unsigned char>(*p);
            if (c == '.')
            {
                if (label == 0 || label > 63 || p[-1] == '-')
                {
                    SetError(error, error_size, "sni contains an invalid DNS label");
                    return nullptr;
                }
                label = 0;
            }
            else if (((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') &&
                     ! (label == 0 && c == '-'))
                ++label;
            else
            {
                SetError(error, error_size, "sni must use ASCII DNS labels or A-label/punycode");
                return nullptr;
            }
        }
        if (label == 0 || label > 63 || s.sni[std::strlen(s.sni) - 1] == '-')
        {
            SetError(error, error_size, "sni contains an invalid final DNS label");
            return nullptr;
        }
    }
    void *memory = s.allocate(sizeof(ww_quic_config));
    if (! memory)
        Fatal(*settings);
    auto deleter = [&s](ww_quic_config *p) {
        p->~ww_quic_config();
        s.deallocate(p);
    };
    std::unique_ptr<ww_quic_config, decltype(deleter)> config(new (memory) ww_quic_config(s), deleter);
    std::snprintf(config->protocol, sizeof(config->protocol), "%s", s.protocol);
    std::snprintf(config->sni, sizeof(config->sni), "%s", s.sni ? s.sni : "");
    if (s.is_client && s.verify)
    {
        String pem(Allocator<char>(config->settings));
        if (s.ca_file && ! ReadFile(s.ca_file, &pem))
        {
            SetError(error, error_size, "cannot read ca-file (maximum 4 MiB)");
            return nullptr;
        }
        if (! s.ca_file)
            pem.assign(reinterpret_cast<const char *>(cacert_bytes), cacert_len);
        if (! LoadTrustStore(*config, pem))
        {
            SetError(error, error_size, "ca-file: malformed or empty CA certificate bundle");
            return nullptr;
        }
    }
    if (! s.is_client)
    {
        String cert(Allocator<char>(config->settings)), key(Allocator<char>(config->settings));
        if (! s.cert_file || ! s.key_file || ! ReadFile(s.cert_file, &cert) || ! ReadFile(s.key_file, &key))
        {
            SetError(error, error_size, "cannot read cert-file/key-file (maximum 4 MiB each)");
            return nullptr;
        }
        if (! LoadServerChain(*config, cert))
        {
            SetError(error, error_size, "cert-file: malformed certificate chain (maximum 32 certificates)");
            return nullptr;
        }
        bssl::UniquePtr<BIO> bio(BIO_new_mem_buf(key.data(), static_cast<int>(key.size())));
        if (! bio)
            Fatal(*settings);
        config->key.reset(
            PEM_read_bio_PrivateKey(bio.get(), nullptr, +[](char *, int, int, void *) { return 0; }, nullptr));
        auto leaf = quic::CertificateView::ParseSingleCertificate(
            absl::string_view(config->certificates.front().data(), config->certificates.front().size()));
        if (! config->key || ! leaf)
        {
            SetError(error, error_size, "key-file/cert-file: malformed QUIC server key or leaf certificate");
            return nullptr;
        }
        EVP_PKEY_up_ref(config->key.get());
        quic::CertificatePrivateKey candidate(bssl::UniquePtr<EVP_PKEY>(config->key.get()));
        if (! candidate.MatchesPublicKey(*leaf))
        {
            SetError(error, error_size, "key-file: QUIC server private key does not match cert-file leaf certificate");
            return nullptr;
        }
        auto proof =
            quic::ProofSourceX509::Create(quiche::QuicheReferenceCountedPointer<quic::ProofSource::Chain>(
                                              new quic::ProofSource::Chain(LibraryCertificates(config->certificates))),
                                          std::move(candidate));
        if (! proof)
        {
            SetError(error, error_size, "cert-file: QUIC server certificate is unsupported by the X509 proof source");
            return nullptr;
        }
    }
    return config.release();
}
catch (...)
{
    Fatal(*settings);
}

extern "C" void ww_quic_config_destroy(ww_quic_config_t *config)
{
    if (! config)
        return;
    auto release = config->settings.deallocate;
    config->~ww_quic_config();
    release(config);
}
