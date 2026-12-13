#pragma once

// Private C++ support for the QUICHE bridge. Only quic_engine.h crosses the C ABI.
#include "quic_engine.h"

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <vector>

#include <openssl/evp.h>

#include "quiche/quic/core/crypto/quic_crypto_client_config.h"
#include "quiche/quic/core/crypto/quic_crypto_server_config.h"

namespace ww_quic
{
[[noreturn]] inline void Fatal(const ww_quic_settings_t &settings)
{
    if (settings.fatal)
        settings.fatal();
    std::abort();
}

template <typename T> class Allocator
{
  public:
    using value_type = T;
    explicit Allocator(const ww_quic_settings_t &settings) : settings_(&settings) {}
    template <typename U> Allocator(const Allocator<U> &other) : settings_(&other.settings()) {}
    T *allocate(size_t count)
    {
        if (count > SIZE_MAX / sizeof(T))
            Fatal(*settings_);
        void *value = settings_->allocate(count * sizeof(T));
        if (! value)
            Fatal(*settings_);
        return static_cast<T *>(value);
    }
    void                       deallocate(T *value, size_t) { settings_->deallocate(value); }
    const ww_quic_settings_t  &settings() const { return *settings_; }
    template <typename U> bool operator==(const Allocator<U> &other) const { return settings_ == &other.settings(); }
    template <typename U> bool operator!=(const Allocator<U> &other) const { return ! (*this == other); }

  private:
    const ww_quic_settings_t *settings_;
};

using String       = std::basic_string<char, std::char_traits<char>, Allocator<char>>;
using Certificates = std::vector<String, Allocator<String>>;

// A private allocation header preserves the configured allocator pair for
// library-owned polymorphic bridge adapters, independently of global new/delete.
class RepositoryObject
{
    struct alignas(std::max_align_t) Header
    {
        void (*deallocate)(void *);
    };

  public:
    static void *operator new(size_t size, const ww_quic_settings_t &settings)
    {
        if (size > SIZE_MAX - sizeof(Header))
            Fatal(settings);
        auto *header = static_cast<Header *>(settings.allocate(sizeof(Header) + size));
        if (! header)
            Fatal(settings);
        header->deallocate = settings.deallocate;
        return header + 1;
    }
    static void operator delete(void *value) noexcept
    {
        auto *header = static_cast<Header *>(value) - 1;
        header->deallocate(header);
    }
    static void operator delete(void *value, const ww_quic_settings_t &) noexcept { operator delete(value); }
};

inline void SetError(char *buffer, size_t size, const char *message)
{
    if (buffer != nullptr && size != 0)
        std::snprintf(buffer, size, "%s", message);
}
} // namespace ww_quic

// Sessions borrow this immutable configuration until their last callback has settled.
struct ww_quic_config
{
    explicit ww_quic_config(const ww_quic_settings_t &s)
        : settings(s), roots(ww_quic::Allocator<ww_quic::String>(settings)),
          certificates(ww_quic::Allocator<ww_quic::String>(settings))
    {
    }
    std::unique_ptr<quic::QuicCryptoClientConfig> CreateClientCrypto() const;
    std::unique_ptr<quic::QuicCryptoServerConfig> CreateServerCrypto() const;

    ww_quic_settings_t        settings;
    char                      protocol[256]{};
    char                      sni[254]{};
    ww_quic::Certificates     roots;
    ww_quic::Certificates     certificates;
    bssl::UniquePtr<EVP_PKEY> key;
};
