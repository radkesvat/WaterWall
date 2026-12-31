#include "quic_engine_internal.h"

#include <algorithm>
#include <cassert>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <memory>
#include <new>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "quiche/common/simple_buffer_allocator.h"
#include "quiche/quic/core/crypto/crypto_handshake_message.h"
#include "quiche/quic/core/crypto/proof_verifier.h"
#include "quiche/quic/core/crypto/quic_compressed_certs_cache.h"
#include "quiche/quic/core/crypto/quic_random.h"
#include "quiche/quic/core/deterministic_connection_id_generator.h"
#include "quiche/quic/core/quic_alarm_factory.h"
#include "quiche/quic/core/quic_clock.h"
#include "quiche/quic/core/quic_constants.h"
#include "quiche/quic/core/quic_crypto_server_stream.h"
#include "quiche/quic/core/quic_framer.h"
#include "quiche/quic/core/quic_generic_session.h"
#include "quiche/quic/core/quic_utils.h"

using ww_quic::Allocator;
using ww_quic::Fatal;
using ww_quic::RepositoryObject;
using ww_quic::SetError;

namespace
{
constexpr size_t  kAlarmWork          = 32;
constexpr uint8_t kConnectionIdLength = 8;
static_assert(WW_QUIC_MAX_DATAGRAM == quic::kMaxIncomingPacketSize);

template <typename T> class Ring
{
  public:
    Ring(size_t capacity, const ww_quic_settings_t &settings) : items_(Allocator<T>(settings))
    {
        items_.resize(capacity);
    }
    bool   empty() const { return count_ == 0; }
    size_t capacity() const { return items_.size(); }
    T     &front()
    {
        assert(count_);
        return items_[head_];
    }
    const T &front() const
    {
        assert(count_);
        return items_[head_];
    }
    void push_back(T value)
    {
        assert(count_ < items_.size());
        items_[(head_ + count_) % items_.size()] = value;
        ++count_;
    }
    void pop_front()
    {
        assert(count_);
        head_ = (head_ + 1) % items_.size();
        --count_;
    }
    void Release()
    {
        std::vector<T, Allocator<T>> empty(items_.get_allocator());
        items_.swap(empty);
        head_ = count_ = 0;
    }

  private:
    std::vector<T, Allocator<T>> items_;
    size_t                       head_ = 0, count_ = 0;
};

class Clock final : public quic::QuicClock
{
  public:
    quic::QuicTime     Now() const override { return CreateTimeFromMicroseconds(ww_quic_now_us()); }
    quic::QuicTime     ApproximateNow() const override { return Now(); }
    quic::QuicWallTime WallNow() const override
    {
        auto us =
            std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::system_clock::now().time_since_epoch())
                .count();
        return quic::QuicWallTime::FromUNIXMicroseconds(static_cast<uint64_t>(us));
    }
};

class AlarmFactory;
class Alarm final : public quic::QuicAlarm, public RepositoryObject
{
  public:
    Alarm(AlarmFactory *factory, quic::QuicArenaScopedPtr<Delegate> delegate);
    ~Alarm() override;
    void Run() { Fire(); }

  private:
    void          SetImpl() override {}
    void          CancelImpl() override {}
    AlarmFactory *factory_;
};

class AlarmFactory final : public quic::QuicAlarmFactory
{
  public:
    quic::QuicAlarm *CreateAlarm(quic::QuicAlarm::Delegate *delegate) override
    {
        return new (alarms.get_allocator().settings())
            Alarm(this, quic::QuicArenaScopedPtr<quic::QuicAlarm::Delegate>(delegate));
    }
    quic::QuicArenaScopedPtr<quic::QuicAlarm> CreateAlarm(quic::QuicArenaScopedPtr<quic::QuicAlarm::Delegate> delegate,
                                                          quic::QuicConnectionArena *) override
    {
        // Heap placement is supported by the arena API; ownership remains with QUICHE.
        return quic::QuicArenaScopedPtr<quic::QuicAlarm>(new (alarms.get_allocator().settings())
                                                             Alarm(this, std::move(delegate)));
    }
    Alarm *Next() const
    {
        Alarm *next = nullptr;
        for (auto *alarm : alarms)
            if (alarm->IsSet() && (next == nullptr || alarm->deadline() < next->deadline()))
                next = alarm;
        return next;
    }
    explicit AlarmFactory(const ww_quic_settings_t &settings) : alarms(Allocator<Alarm *>(settings)) {}
    std::vector<Alarm *, Allocator<Alarm *>> alarms;
};
Alarm::Alarm(AlarmFactory *factory, quic::QuicArenaScopedPtr<Delegate> delegate)
    : QuicAlarm(std::move(delegate)), factory_(factory)
{
    factory_->alarms.push_back(this);
}
Alarm::~Alarm()
{
    std::erase(factory_->alarms, this);
}

class Helper final : public quic::QuicConnectionHelperInterface
{
  public:
    const quic::QuicClock         *GetClock() const override { return &clock; }
    quic::QuicRandom              *GetRandomGenerator() override { return quic::QuicRandom::GetInstance(); }
    quiche::QuicheBufferAllocator *GetStreamSendBufferAllocator() override
    {
        return quiche::SimpleBufferAllocator::Get();
    }
    Clock clock;
};

class ProofHandler final : public quic::QuicCryptoClientStream::ProofHandler
{
    void OnProofValid(const quic::QuicCryptoClientConfig::CachedState &) override {}
    void OnProofVerifyDetailsAvailable(const quic::ProofVerifyDetails &) override {}
    bool OnCertificateRequested(const std::vector<std::string> &) override { return false; }
};
class ServerCryptoHelper final : public quic::QuicCryptoServerStreamBase::Helper
{
    bool CanAcceptClientHello(const quic::CryptoHandshakeMessage &, const quic::QuicSocketAddress &,
                              const quic::QuicSocketAddress &, const quic::QuicSocketAddress &,
                              std::string *) const override
    {
        return true;
    }
};

// The destination view borrows the packet and is used only during this feed.
struct PublicHeader
{
    quic::ParsedQuicVersion  version = quic::ParsedQuicVersion::Unsupported();
    quic::QuicLongHeaderType type{};
    bool                     version_present = false;
    absl::string_view        destination;
};

std::optional<PublicHeader> ParsePublicHeader(const quic::QuicEncryptedPacket &packet, uint8_t id_length)
{
    PublicHeader                     header;
    quic::PacketHeaderFormat         format;
    quic::QuicVersionLabel           label;
    bool                             length_prefix;
    absl::string_view                source;
    std::optional<absl::string_view> token;
    std::string                      diagnostic;
    const auto                       result = quic::QuicFramer::ParsePublicHeaderDispatcher(packet,
                                                                      id_length,
                                                                      &format,
                                                                      &header.type,
                                                                      &header.version_present,
                                                                      &length_prefix,
                                                                      &label,
                                                                      &header.version,
                                                                      &header.destination,
                                                                      &source,
                                                                      &token,
                                                                      &diagnostic);
    if (result != quic::QUIC_NO_ERROR)
        return std::nullopt;
    return header;
}

bool MatchesDestination(const quic::QuicEncryptedPacket &packet, const quic::QuicConnectionId &id)
{
    // Short headers omit the length. Use the actual candidate, including rotations.
    const auto header = ParsePublicHeader(packet, id.length());
    return header && header->destination == absl::string_view(id.data(), id.length());
}

// The pinned QuicConnection::SetNetworkTimeouts subtracts a second from
// client idle intervals above one second. Compensate only its local input.
quic::QuicTime::Delta ClientIdleInterval(quic::QuicTime::Delta timeout)
{
    const auto margin = quic::QuicTime::Delta::FromSeconds(1);
    return timeout > margin ? timeout + margin : timeout;
}

// Uses the upstream generic stream/session implementation, while enforcing the
// sole application stream before generic session queues can retain extra IDs.
class Session final : public quic::QuicGenericSessionBase, public RepositoryObject
{
  public:
    Session(quic::QuicConnection *connection, const quic::QuicConfig &config, const std::string &alpn,
            const std::string &sni, webtransport::SessionVisitor *visitor, quic::QuicCryptoClientConfig *client_config,
            const quic::QuicCryptoServerConfig *server_config, quic::QuicCompressedCertsCache *cache)
        : QuicGenericSessionBase(connection, true, nullptr, config, alpn, visitor, false, nullptr),
          is_client_(client_config != nullptr)
    {
        InstallFixedReceiveWindow(config.GetInitialSessionFlowControlWindowToSend());
        if (is_client_)
            crypto_ =
                std::make_unique<quic::QuicCryptoClientStream>(quic::QuicServerId(sni, 443),
                                                               this,
                                                               client_config->proof_verifier()->CreateDefaultContext(),
                                                               client_config,
                                                               &proof_handler_,
                                                               false);
        else
            crypto_ = quic::CreateCryptoServerStream(server_config, cache, this, &server_helper_);
    }
    quic::QuicCryptoStream       *GetMutableCryptoStream() override { return crypto_.get(); }
    const quic::QuicCryptoStream *GetCryptoStream() const override { return crypto_.get(); }
    void Connect() { static_cast<quic::QuicCryptoClientStream *>(crypto_.get())->CryptoConnect(); }
    void OnConnectionClosed(const quic::QuicConnectionCloseFrame &frame, quic::ConnectionCloseSource source) override
    {
        close_error  = frame.quic_error_code;
        close_source = source;
        QuicGenericSessionBase::OnConnectionClosed(frame, source);
    }
    quic::QuicErrorCode         close_error  = quic::QUIC_NO_ERROR;
    quic::ConnectionCloseSource close_source = quic::ConnectionCloseSource::FROM_SELF;
    void OnConfigNegotiated() override
    {
        // Google-specific tuning options can alter receive-window geometry.
        // This private raw protocol does not negotiate those extensions.
        if (config()->HasReceivedConnectionOptions() && ! config()->ReceivedConnectionOptions().empty())
        {
            connection()->CloseConnection(quic::QUIC_INVALID_NEGOTIATED_VALUE,
                                          "Google QUIC tuning options are unsupported",
                                          quic::ConnectionCloseBehavior::SEND_CONNECTION_CLOSE_PACKET);
            return;
        }
        QuicGenericSessionBase::OnConfigNegotiated();
        // The base call installs the smaller of the two advertised limits.
        // Keep both transport parameters intact and adjust only the client alarm.
        if (is_client_ && connection()->connected())
            connection()->SetNetworkTimeouts(quic::QuicTime::Delta::Infinite(),
                                             ClientIdleInterval(config()->IdleNetworkTimeout()));
        connection()->DisableMtuDiscovery();
    }
    quic::QuicStream *CreateIncomingStream(quic::QuicStreamId id) override
    {
        if (is_client_ || id != 0 || incoming_created_)
        {
            connection()->CloseConnection(quic::QUIC_INVALID_STREAM_ID,
                                          "Only client bidirectional stream 0 is supported",
                                          quic::ConnectionCloseBehavior::SEND_CONNECTION_CLOSE_PACKET);
            return nullptr;
        }
        incoming_created_ = true;
        return QuicGenericSessionBase::CreateIncomingStream(id);
    }

  private:
    void InstallFixedReceiveWindow(quic::QuicByteCount window)
    {
        // Generic sessions enable server auto-tuning. The pinned QUICHE has no
        // setter, so replace the unused controller before Initialize or stream
        // creation. Each stream inherits its auto-tuning policy from this one.
        auto      *controller = flow_controller();
        const auto id         = quic::QuicUtils::GetInvalidStreamId(connection()->transport_version());
        controller->~QuicFlowController();
        new (controller) quic::QuicFlowController(this, id, true, 0, window, window, false, nullptr);
    }

    bool                                    is_client_;
    bool                                    incoming_created_ = false;
    ProofHandler                            proof_handler_;
    ServerCryptoHelper                      server_helper_;
    std::unique_ptr<quic::QuicCryptoStream> crypto_;
};
} // namespace

struct ww_quic_engine final : webtransport::SessionVisitor
{
    struct Event
    {
        ww_quic_event_type_t type;
        uint8_t             *bytes;
        size_t               length;
    };
    struct Ledger
    {
        uint64_t offset;
        size_t   length;
    };
    static_assert(sizeof(Event) <= WW_QUIC_EVENT_DESCRIPTOR_CHARGE);
    static_assert(sizeof(Ledger) <= WW_QUIC_SEND_DESCRIPTOR_CHARGE);
    class Writer final : public quic::QuicPacketWriter
    {
      public:
        explicit Writer(ww_quic_engine *owner) : owner_(owner) {}
        quic::WriteResult WritePacket(const char *data, size_t length, const quic::QuicIpAddress &,
                                      const quic::QuicSocketAddress &, quic::PerPacketOptions *,
                                      const quic::QuicPacketWriterParams &) override
        {
            if (length > owner_->config->settings.max_packet_size)
                return quic::WriteResult(quic::WRITE_STATUS_MSG_TOO_BIG, EMSGSIZE);
            if (! owner_->StagePacket(data, length))
                return quic::WriteResult(quic::WRITE_STATUS_ERROR, ENOBUFS);
            return quic::WriteResult(quic::WRITE_STATUS_OK, static_cast<int>(length));
        }
        bool                IsWriteBlocked() const override { return false; }
        void                SetWritable() override {}
        std::optional<int>  MessageTooBigErrorCode() const override { return EMSGSIZE; }
        quic::QuicByteCount GetMaxPacketSize(const quic::QuicSocketAddress &) const override
        {
            return owner_->config->settings.max_packet_size;
        }
        bool                   SupportsReleaseTime() const override { return false; }
        bool                   IsBatchMode() const override { return false; }
        bool                   SupportsEcn() const override { return false; }
        quic::QuicPacketBuffer GetNextWriteLocation(const quic::QuicIpAddress &,
                                                    const quic::QuicSocketAddress &) override
        {
            return {nullptr, nullptr};
        }
        quic::WriteResult Flush() override { return quic::WriteResult(quic::WRITE_STATUS_OK, 0); }

      private:
        ww_quic_engine *owner_;
    };
    class StreamVisitor final : public webtransport::StreamVisitor, public RepositoryObject
    {
      public:
        explicit StreamVisitor(ww_quic_engine *owner) : owner_(owner) {}
        void OnCanRead() override { owner_->ReadOpening(); }
        void OnCanWrite() override {}
        void OnResetStreamReceived(webtransport::StreamErrorCode) override { owner_->Fail("Application stream reset"); }
        void OnStopSendingReceived(webtransport::StreamErrorCode) override
        {
            owner_->Fail("Application stream stopped");
        }
        void OnWriteSideInDataRecvdState() override { owner_->fin_acked = true; }

      private:
        ww_quic_engine *owner_;
    };

    explicit ww_quic_engine(const ww_quic_config *configuration)
        : config(configuration), alarms(configuration->settings), writer(this), generator(kConnectionIdLength),
          cache(16), events(size_t(configuration->settings.max_buffered_buffers) + 2, configuration->settings),
          ledger(configuration->settings.max_buffered_buffers, configuration->settings), created_us(ww_quic_now_us())
    {
        // Synthetic identities are stable for the borrowed carrier association.
        // They route no traffic and never modify WaterWall's routing metadata.
        auto client             = quic::QuicSocketAddress(quic::QuicIpAddress::Loopback4(), 42424);
        auto server             = quic::QuicSocketAddress(quic::QuicIpAddress::Loopback4(), 443);
        self                    = config->settings.is_client ? client : server;
        peer                    = config->settings.is_client ? server : client;
        storage.send_allocation = ledger.capacity() * WW_QUIC_SEND_DESCRIPTOR_CHARGE;
        wire_allocation         = (size_t(config->settings.max_buffered_buffers) + 1) * WW_QUIC_EVENT_DESCRIPTOR_CHARGE;
    }
    ~ww_quic_engine() override { Retire(); }

    bool StagePacket(const char *data, size_t length)
    {
        const size_t limit = config->settings.max_buffered_bytes;
        if (length > limit - storage.wire_bytes || storage.wire_entries == config->settings.max_buffered_buffers ||
            length > 2 * limit - wire_allocation)
        {
            char reason[256];
            std::snprintf(
                reason,
                sizeof(reason),
                "QUIC ciphertext staging budget exceeded (retained_bytes=%zu, incoming_bytes=%zu, byte_limit=%zu, "
                "retained_entries=%zu, entry_limit=%u, allocation_bytes=%zu, allocation_limit_bytes=%zu)",
                storage.wire_bytes,
                length,
                limit,
                storage.wire_entries,
                config->settings.max_buffered_buffers,
                wire_allocation,
                2 * limit);
            Fail(reason);
            return false;
        }
        auto *copy = static_cast<uint8_t *>(config->settings.allocate(length));
        if (copy == nullptr)
            Fatal(config->settings);
        std::memcpy(copy, data, length);
        events.push_back({WW_QUIC_EVENT_DATAGRAM, copy, length});
        storage.wire_bytes += length;
        wire_allocation += length;
        ++storage.wire_entries;
        return true;
    }
    void Fail(absl::string_view reason)
    {
        if (closed)
            return;
        closed = true;
        std::snprintf(
            error, sizeof(error), "%.*s", static_cast<int>(std::min(reason.size(), sizeof(error) - 1)), reason.data());
        events.push_back({WW_QUIC_EVENT_CLOSED, nullptr, 0});
    }
    uint64_t OpeningDeadline() const { return created_us + uint64_t(config->settings.handshake_timeout_ms) * 1000; }
    bool     CheckOpeningDeadline()
    {
        if (ready)
            return true;
        const uint64_t now = ww_quic_now_us();
        if (now < OpeningDeadline())
            return true;
        char reason[192];
        std::snprintf(reason,
                      sizeof(reason),
                      "QUIC handshake/stream-opening deadline exceeded "
                      "(elapsed_ms=%llu, handshake-timeout-ms=%u)",
                      static_cast<unsigned long long>((now - created_us) / 1000),
                      config->settings.handshake_timeout_ms);
        Fail(reason);
        return false;
    }
    bool MarkReady()
    {
        // Stream callbacks can run inside QUICHE between two timer checks.
        assert(! ready);
        if (closed || ! CheckOpeningDeadline())
            return false;
        ready = true;
        events.push_back({WW_QUIC_EVENT_READY, nullptr, 0});
        return true;
    }
    void OnSessionReady() override { handshake_ready = true; }
    void OnSessionClosed(webtransport::SessionErrorCode, const std::string &message) override
    {
        if (closed || closing)
            return;
        if (session->close_source != quic::ConnectionCloseSource::FROM_PEER)
        {
            Fail(message.empty() ? "QUIC connection closed" : message);
            return;
        }
        StartClosing(false);
        if (session->close_error != quic::QUIC_NO_ERROR)
            SetError(error, sizeof(error), message.empty() ? "QUIC peer closed with an error" : message.c_str());
        else if (! peer_fin || ! fin_acked)
            SetError(error, sizeof(error), "QUIC peer closed before both stream directions were acknowledged");
        else
            SetError(error, sizeof(error), WW_QUIC_CLOSE_FINISHED);
    }
    void OnIncomingBidirectionalStreamAvailable() override
    {
        auto *stream = session->AcceptIncomingBidirectionalStream();
        if (stream == nullptr || stream->GetStreamId() != 0 || stream_open)
        {
            Fail("Invalid application stream");
            return;
        }
        stream_open = true;
        stream->SetVisitor(std::unique_ptr<StreamVisitor>(new (config->settings) StreamVisitor(this)));
        ReadOpening();
    }
    void OnIncomingUnidirectionalStreamAvailable() override { Fail("Unidirectional application stream refused"); }
    void OnDatagramReceived(absl::string_view) override { Fail("Application datagrams are not supported"); }
    void OnCanCreateNewOutgoingBidirectionalStream() override {}
    void OnCanCreateNewOutgoingUnidirectionalStream() override {}

    webtransport::Stream *Stream() const { return session ? session->GetStreamById(0) : nullptr; }
    // Before the service exists only the opening byte can be consumed.
    // Leave all application data in QUICHE until the reader accepts it.
    void ReadOpening()
    {
        if (ready || closed || closing || ! handshake_ready || config->settings.is_client)
            return;
        auto *stream = Stream();
        if (! stream)
            return;
        char       marker;
        const auto result = stream->Read(absl::MakeSpan(&marker, 1));
        if (! result.bytes_read)
        {
            if (result.fin)
                Fail("Missing QUIC application stream opening byte");
            return;
        }
        if (marker != 0)
        {
            Fail("Invalid QUIC application stream opening byte");
            return;
        }
        if (MarkReady() && result.fin)
            peer_fin = pending_fin = true;
    }
    quic::QuicConfig Parameters() const
    {
        quic::QuicConfig result;
        result.SetIdleNetworkTimeout(quic::QuicTime::Delta::FromMilliseconds(config->settings.idle_timeout_ms));
        auto setup = quic::QuicTime::Delta::FromMilliseconds(config->settings.handshake_timeout_ms);
        if (config->settings.is_client)
            setup = ClientIdleInterval(setup);
        // QUICHE requires idle <= total. WaterWall enforces the original
        // absolute deadline independently through the opening byte.
        result.set_max_time_before_crypto_handshake(setup);
        result.set_max_idle_time_before_crypto_handshake(setup);
        result.SetMaxBidirectionalStreamsToSend(config->settings.is_client ? 0 : 1);
        result.SetMaxUnidirectionalStreamsToSend(0);
        result.SetMaxDatagramFrameSizeToSend(0);
        result.SetMaxPacketSizeToSend(WW_QUIC_MAX_DATAGRAM);
        result.SetInitialStreamFlowControlWindowToSend(config->settings.receive_window_bytes);
        result.SetInitialSessionFlowControlWindowToSend(config->settings.receive_window_bytes);
        result.set_max_undecryptable_packets(8);
        result.SetDisableConnectionMigration();
        result.SetActiveConnectionIdLimitToSend(2);
        return result;
    }
    void Create(quic::QuicConnectionId id)
    {
        auto *connection = new quic::QuicConnection(id,
                                                    self,
                                                    peer,
                                                    &helper,
                                                    &alarms,
                                                    &writer,
                                                    false,
                                                    config->settings.is_client ? quic::Perspective::IS_CLIENT
                                                                               : quic::Perspective::IS_SERVER,
                                                    quic::GetQuicVersionsForGenericSession(),
                                                    generator);
        connection->SetMaxPacketLength(config->settings.max_packet_size);
        // Select the local sender before either role emits its first packet.
        connection->sent_packet_manager().SetSendAlgorithm(quic::kBBRv2);
        if (config->settings.is_client)
            client_crypto = config->CreateClientCrypto();
        else
            server_crypto = config->CreateServerCrypto();

        session.reset(new (config->settings) Session(connection,
                                                     Parameters(),
                                                     config->protocol,
                                                     config->sni,
                                                     this,
                                                     client_crypto.get(),
                                                     server_crypto.get(),
                                                     &cache));
        session->Initialize();
        connection->DisableMtuDiscovery();
    }
    bool Bootstrap(const uint8_t *bytes, size_t length)
    {
        quic::QuicEncryptedPacket packet(reinterpret_cast<const char *>(bytes), length);
        const auto                header = ParsePublicHeader(packet, kConnectionIdLength);
        if (! header || ! header->version_present || header->version != quic::ParsedQuicVersion::RFCv1() ||
            header->type != quic::INITIAL || length < 1200 || header->destination.size() < 8 ||
            header->destination.size() > 20)
            return false; // Drop irrelevant traffic without creating session state.

        // QUICHE derives the Initial keys from the peer's original destination CID.
        Create(quic::QuicConnectionId(header->destination.data(), header->destination.size()));
        return true;
    }
    bool AcceptServerDestination(const uint8_t *bytes, size_t length) const
    {
        quic::QuicEncryptedPacket packet(reinterpret_cast<const char *>(bytes), length);
        auto *connection = session->connection();
        // A dispatcher normally filters foreign CIDs before the server connection;
        // QUICHE assumes that contract and asserts on an unexpected server CID.
        // Keep the current CID path allocation-free, and accept unretired rotations
        // and the original destination CID through the public connection registry.
        if (MatchesDestination(packet, connection->connection_id()))
            return true;
        for (const auto &id : connection->GetActiveServerConnectionIds())
            if (id != connection->connection_id() && MatchesDestination(packet, id))
                return true;
        return false;
    }
    void StartClosing(bool send_response)
    {
        assert(session && ! closing && ! closed);
        auto          *connection = session->connection();
        const uint64_t pto        = static_cast<uint64_t>(
            std::max<int64_t>(1000, connection->sent_packet_manager().GetPtoDelay().ToMicroseconds()));
        const uint64_t cap         = uint64_t(config->settings.close_drain_timeout_ms) * 1000;
        const uint64_t duration    = pto > cap / 3 ? cap : 3 * pto;
        closing                    = true;
        closing_respond            = send_response;
        closing_deadline_us        = ww_quic_now_us() + duration;
        close_response_interval_us = pto;
        close_response_after_us    = ww_quic_now_us() + pto;
        if (send_response)
        {
            if (config->settings.is_client)
                closing_destination_ids.push_back(connection->client_connection_id());
            else
            {
                closing_destination_ids = connection->GetActiveServerConnectionIds();
                closing_destination_ids.push_back(connection->connection_id());
            }
        }
    }
    bool MatchesClosingDestination(const uint8_t *bytes, size_t length) const
    {
        quic::QuicEncryptedPacket packet(reinterpret_cast<const char *>(bytes), length);
        for (const auto &id : closing_destination_ids)
            if (MatchesDestination(packet, id))
                return true;
        return false;
    }
    void ClosingInput(const uint8_t *bytes, size_t length)
    {
        const uint64_t now = ww_quic_now_us();
        if (! closing_respond || now >= closing_deadline_us || ! MatchesClosingDestination(bytes, length))
            return;
        // CID matching attributes traffic but does not authenticate it after
        // connection retirement. Bound unauthenticated replies to three times
        // received bytes, with credit capped at one retained closing flight.
        close_response_credit = std::min(close_response_bytes, close_response_credit + 3 * length);
        if (now < close_response_after_us || close_response_credit < close_response_bytes)
            return;
        close_response_credit -= close_response_bytes;
        // Replay the original protected close packets. QUICHE has retired its
        // connection, so its ordinary loss alarms cannot do this for us.
        close_response_after_us = now + close_response_interval_us;
        for (const auto &packet : termination_packets)
            if (! StagePacket(packet->data(), packet->length()))
                return;
    }
    void Reap()
    {
        if (ledger.empty() || closed || closing || ! session)
            return;
        auto *stream = session->GetActiveStream(0);
        if (stream == nullptr && ! fin_acked)
        {
            Fail("Application stream disappeared with retained send data");
            return;
        }
        while (! ledger.empty())
        {
            const auto &entry = ledger.front();
            if (! fin_acked && stream->IsStreamFrameOutstanding(entry.offset, entry.length, false))
                break;
            storage.send_bytes -= entry.length;
            storage.send_allocation -= entry.length;
            --storage.send_entries;
            ledger.pop_front();
        }
    }
    bool Write(const uint8_t *bytes, size_t length)
    {
        auto *stream = Stream();
        if (! stream || ! stream->CanWrite() || closed)
            return false;
        size_t             limit                 = config->settings.max_buffered_bytes;
        constexpr uint64_t maximum_stream_offset = (UINT64_C(1) << 62) - 1;
        if (length > maximum_stream_offset - send_offset)
        {
            char reason[192];
            std::snprintf(reason,
                          sizeof(reason),
                          "QUIC application stream offset exhausted "
                          "(offset_bytes=%llu, incoming_bytes=%zu, protocol_limit_bytes=%llu)",
                          static_cast<unsigned long long>(send_offset),
                          length,
                          static_cast<unsigned long long>(maximum_stream_offset));
            Fail(reason);
            return false;
        }
        if (length > limit - storage.send_bytes || storage.send_entries == config->settings.max_buffered_buffers ||
            length > 2 * limit - storage.send_allocation)
            return false;
        auto *copy = static_cast<char *>(config->settings.allocate(length));
        if (! copy)
            Fatal(config->settings);
        std::memcpy(copy, bytes, length);
        auto                   release = config->settings.deallocate;
        quiche::QuicheMemSlice slice(
            copy, length, [release](absl::string_view value) { release(const_cast<char *>(value.data())); });
        absl::Status status = stream->Writev(absl::MakeSpan(&slice, 1), {});
        if (! status.ok())
        {
            if (status.code() != absl::StatusCode::kUnavailable)
                Fail(status.message());
            return false;
        }
        ledger.push_back({send_offset, length});
        send_offset += length;
        storage.send_bytes += length;
        storage.send_allocation += length;
        ++storage.send_entries;
        return true;
    }
    void OpenClientStream()
    {
        if (! stream_open)
        {
            if (! session->CanOpenNextOutgoingBidirectionalStream())
                return;
            auto *stream = session->OpenOutgoingBidirectionalStream();
            if (stream == nullptr || stream->GetStreamId() != 0)
            {
                Fail("Cannot open sole QUIC application stream");
                return;
            }
            stream_open = true;
            stream->SetVisitor(std::unique_ptr<StreamVisitor>(new (config->settings) StreamVisitor(this)));
        }

        // If the stream is blocked, the next drive retries only the marker.
        const uint8_t marker = 0;
        if (CheckOpeningDeadline() && Write(&marker, 1))
            MarkReady();
    }
    bool AfterDrive()
    {
        if (closing)
        {
            if (! closed && ww_quic_now_us() >= closing_deadline_us)
            {
                closed = true;
                events.push_back({WW_QUIC_EVENT_CLOSED, nullptr, 0});
            }
            return ! closed;
        }
        if (closed || ! CheckOpeningDeadline())
            return false;
        if (handshake_ready && config->settings.is_client && ! ready)
            OpenClientStream();
        if (! ready && stream_open)
            ReadOpening();
        Reap();
        return ! closed;
    }
    void Retire()
    {
        // session destruction cancels all its alarms before their registry dies.
        session.reset();
        decltype(termination_packets){}.swap(termination_packets);
        decltype(closing_destination_ids){}.swap(closing_destination_ids);
        client_crypto.reset();
        server_crypto.reset();
        while (! events.empty())
        {
            if (events.front().bytes)
                config->settings.deallocate(events.front().bytes);
            events.pop_front();
        }
        events.Release();
        ledger.Release();
        storage         = {};
        wire_allocation                        = 0;
        closed                                 = true;
    }

    const ww_quic_config                         *config;
    Helper                                        helper;
    AlarmFactory                                  alarms;
    Writer                                        writer;
    quic::DeterministicConnectionIdGenerator      generator;
    quic::QuicCompressedCertsCache                cache;
    quic::QuicSocketAddress                       self, peer;
    std::unique_ptr<quic::QuicCryptoClientConfig> client_crypto;
    std::unique_ptr<quic::QuicCryptoServerConfig> server_crypto;
    std::unique_ptr<Session>                      session;
    std::vector<std::unique_ptr<quic::QuicEncryptedPacket>> termination_packets;
    std::vector<quic::QuicConnectionId>                     closing_destination_ids;
    Ring<Event>                                   events;
    Ring<Ledger>                                  ledger;
    ww_quic_storage_t                             storage{};
    size_t                                                  wire_allocation = 0;
    uint64_t                                      created_us;
    uint64_t                                      send_offset = 0;
    uint64_t                                                closing_deadline_us        = 0;
    uint64_t                                                close_response_interval_us = 0;
    uint64_t                                                close_response_after_us    = 0;
    size_t                                                  close_response_bytes       = 0;
    size_t                                                  close_response_credit      = 0;
    char                                          error[512]{};
    bool                                          started         = false;
    bool                                          handshake_ready = false;
    bool                                          stream_open     = false;
    bool                                          ready           = false;
    bool                                          closed          = false;
    bool                                                    peer_fin        = false;
    bool                                                    pending_fin     = false;
    bool                                                    fin_sent        = false;
    bool                                                    fin_acked       = false;
    bool                                                    closing         = false;
    bool                                                    closing_respond = false;
};

extern "C" uint64_t ww_quic_now_us(void)
{
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now().time_since_epoch())
            .count());
}

extern "C" ww_quic_engine_t *ww_quic_engine_create(const ww_quic_config_t *config)
try
{
    assert(config);
    void *memory = config->settings.allocate(sizeof(ww_quic_engine));
    if (! memory)
        Fatal(config->settings);
    return new (memory) ww_quic_engine(config);
}
catch (...)
{
    Fatal(config->settings);
}
extern "C" void ww_quic_engine_destroy(ww_quic_engine_t *engine)
{
    if (! engine)
        return;
    auto release = engine->config->settings.deallocate;
    engine->~ww_quic_engine();
    release(engine);
}
extern "C" bool ww_quic_engine_start(ww_quic_engine_t *engine)
try
{
    assert(engine);
    if (! engine->started && ! engine->closed)
    {
        engine->started = true;
        if (engine->config->settings.is_client)
        {
            char id[kConnectionIdLength];
            quic::QuicRandom::GetInstance()->RandBytes(id, sizeof(id));
            engine->Create(quic::QuicConnectionId(id, sizeof(id)));
            engine->session->Connect();
        }
    }
    return engine->AfterDrive();
}
catch (...)
{
    Fatal(engine->config->settings);
}
extern "C" bool ww_quic_engine_feed(ww_quic_engine_t *engine, const uint8_t *datagram, size_t length)
try
{
    assert(engine && (datagram || length == 0));
    if (engine->closed)
        return false;
    if (length == 0 || length > WW_QUIC_MAX_DATAGRAM)
        return engine->AfterDrive(); // invalid UDP traffic is dropped, without unchecked allocation
    if (engine->closing)
    {
        engine->ClosingInput(datagram, length);
        return engine->AfterDrive();
    }
    if (! engine->session && ! engine->config->settings.is_client && ! engine->Bootstrap(datagram, length))
        return engine->AfterDrive();
    if (! engine->session)
        return engine->AfterDrive();
    if (! engine->config->settings.is_client && ! engine->AcceptServerDestination(datagram, length))
        return engine->AfterDrive();
    quic::QuicReceivedPacket packet(reinterpret_cast<const char *>(datagram), length, engine->helper.clock.Now());
    engine->session->connection()->ProcessUdpPacket(engine->self, engine->peer, packet);
    return engine->AfterDrive();
}
catch (...)
{
    Fatal(engine->config->settings);
}
extern "C" bool ww_quic_engine_write(ww_quic_engine_t *engine, const uint8_t *data, size_t length)
try
{
    assert(engine && (data || length == 0) && length <= WW_QUIC_WRITE_CHUNK);
    if (! engine->ready || engine->closed || engine->closing || engine->fin_sent)
        return false;
    if (length == 0)
        return true;
    bool result = engine->Write(data, length);
    engine->AfterDrive();
    return result;
}
catch (...)
{
    Fatal(engine->config->settings);
}
extern "C" bool ww_quic_engine_tick(ww_quic_engine_t *engine)
try
{
    assert(engine);
    if (engine->closed)
        return false;
    if (engine->closing)
        return engine->AfterDrive();
    for (size_t work = 0; work < kAlarmWork; ++work)
    {
        Alarm *alarm = engine->alarms.Next();
        if (! alarm || alarm->deadline() > engine->helper.clock.Now())
            break;
        alarm->Run();
        if (engine->closed)
            break;
    }
    return engine->AfterDrive();
}
catch (...)
{
    Fatal(engine->config->settings);
}
extern "C" bool ww_quic_engine_flush(ww_quic_engine_t *engine)
try
{
    assert(engine);
    if (engine->closed)
        return false;
    if (engine->session && ! engine->closing)
        engine->session->connection()->OnCanWrite();
    return engine->AfterDrive();
}
catch (...)
{
    Fatal(engine->config->settings);
}
extern "C" uint64_t ww_quic_engine_deadline(const ww_quic_engine_t *engine)
{
    assert(engine);
    if (engine->closed)
        return UINT64_MAX;
    if (engine->closing)
        return engine->closing_deadline_us;
    uint64_t deadline = engine->ready ? UINT64_MAX : engine->OpeningDeadline();
    if (Alarm *alarm = engine->alarms.Next())
        deadline = std::min(deadline, static_cast<uint64_t>(alarm->deadline().ToDebuggingValue()));
    return deadline;
}
extern "C" bool ww_quic_engine_peek(const ww_quic_engine_t *engine, ww_quic_event_t *event)
{
    assert(engine && event);
    // Always drain wire and control first. A parked stream read must never
    // sit ahead of ACKs, window updates or packets from the opposite write.
    if (! engine->events.empty())
    {
        const auto &front = engine->events.front();
        *event            = {front.type, front.bytes, front.length};
        return true;
    }
    if (! ww_quic_engine_ready(engine))
        return false;
    if (engine->peer_fin)
    {
        if (! engine->pending_fin)
            return false;
        *event = {WW_QUIC_EVENT_PEER_FIN, nullptr, 0};
        return true;
    }
    auto *stream = engine->Stream();
    if (! stream)
        return false;
    const auto region = stream->PeekNextReadableRegion();
    if (! region.has_data())
        return false;
    if (region.fin_next)
        *event = {WW_QUIC_EVENT_PEER_FIN, nullptr, 0};
    else
        *event = {WW_QUIC_EVENT_PLAINTEXT,
                  reinterpret_cast<const uint8_t *>(region.peeked_data.data()),
                  std::min<size_t>(region.peeked_data.size(), WW_QUIC_WRITE_CHUNK)};
    return true;
}
extern "C" void ww_quic_engine_consume(ww_quic_engine_t *engine, const ww_quic_event_t *event)
try
{
    assert(engine && event);
    if (event->type == WW_QUIC_EVENT_PLAINTEXT || event->type == WW_QUIC_EVENT_PEER_FIN)
    {
        // SkipBytes returns receive credit and may stage a window update.
        // Reading the last bytes can also consume FIN. Publish it separately
        // so the last application handoff can settle before Finish.
        if (! engine->peer_fin)
            engine->peer_fin = engine->Stream()->SkipBytes(event->length);
        engine->pending_fin = engine->peer_fin && event->type == WW_QUIC_EVENT_PLAINTEXT;
        return;
    }
    const auto &front = engine->events.front();
    assert(front.type == event->type);
    if (front.bytes)
    {
        engine->storage.wire_bytes -= front.length;
        --engine->storage.wire_entries;
        engine->wire_allocation -= front.length;
        engine->config->settings.deallocate(front.bytes);
    }
    engine->events.pop_front();
}
catch (...)
{
    Fatal(engine->config->settings);
}
extern "C" void ww_quic_engine_storage(const ww_quic_engine_t *engine, ww_quic_storage_t *storage)
{
    assert(engine && storage);
    *storage = engine->storage;
}
extern "C" bool ww_quic_engine_ready(const ww_quic_engine_t *engine)
{
    return engine->ready && ! engine->closed && ! engine->closing;
}
extern "C" bool ww_quic_engine_closed(const ww_quic_engine_t *engine)
{
    return engine->closed;
}
extern "C" const char *ww_quic_engine_error(const ww_quic_engine_t *engine)
{
    return engine->error;
}
extern "C" bool ww_quic_engine_finish(ww_quic_engine_t *engine)
try
{
    assert(engine);
    if (engine->fin_sent)
        return true;
    auto *stream = engine->Stream();
    if (! engine->ready || engine->closed || engine->closing || stream == nullptr)
        return false;
    webtransport::StreamWriteOptions options;
    options.set_send_fin(true);
    if (! stream->CanWrite() || ! stream->Writev({}, options).ok())
        return false;
    engine->fin_sent = true;
    engine->AfterDrive();
    return true;
}
catch (...)
{
    Fatal(engine->config->settings);
}
extern "C" uint64_t ww_quic_engine_unread(const ww_quic_engine_t *engine)
{
    if (! ww_quic_engine_ready(engine) || engine->peer_fin)
        return 0;
    auto *stream = engine->session->GetActiveStream(0);
    return stream ? stream->highest_received_byte_offset() - stream->NumBytesConsumed() : 0;
}
extern "C" bool ww_quic_engine_receive_pending(const ww_quic_engine_t *engine)
{
    if (ww_quic_engine_unread(engine))
        return true;
    // A standalone FIN can prove a suffix is missing without advancing
    // QUICHE's highest received data offset.
    auto *stream = ww_quic_engine_ready(engine) ? engine->session->GetActiveStream(0) : nullptr;
    return stream && stream->fin_received() && ! ww_quic_engine_peer_finished(engine);
}
extern "C" bool ww_quic_engine_peer_finished(const ww_quic_engine_t *engine)
{
    if (engine->peer_fin)
        return true;
    auto *stream = ww_quic_engine_ready(engine) ? engine->Stream() : nullptr;
    return stream && stream->PeekNextReadableRegion().all_data_received;
}
extern "C" bool ww_quic_engine_finish_acked(const ww_quic_engine_t *engine)
{
    return engine->fin_acked;
}
extern "C" bool ww_quic_engine_closing(const ww_quic_engine_t *engine)
{
    return engine->closing && ! engine->closed;
}
extern "C" void ww_quic_engine_begin_close(ww_quic_engine_t *engine)
try
{
    assert(engine);
    if (engine->closed || engine->closing)
        return;
    assert(engine->peer_fin && engine->fin_acked && engine->session);
    engine->StartClosing(true);
    SetError(engine->error, sizeof(engine->error), WW_QUIC_CLOSE_FINISHED);
    engine->session->connection()->CloseConnection(
        quic::QUIC_NO_ERROR, WW_QUIC_CLOSE_FINISHED, quic::ConnectionCloseBehavior::SEND_CONNECTION_CLOSE_PACKET);
    engine->termination_packets = engine->session->connection()->ConsumeTerminationPackets();
    // At most one close packet per encryption level; these small library-owned
    // copies live only for the fixed closing interval, independently of events.
    assert(engine->termination_packets.size() <= quic::NUM_ENCRYPTION_LEVELS);
    for (const auto &packet : engine->termination_packets)
    {
        assert(packet->length() <= engine->config->settings.max_packet_size);
        engine->close_response_bytes += packet->length();
    }
}
catch (...)
{
    Fatal(engine->config->settings);
}
extern "C" void ww_quic_engine_close(ww_quic_engine_t *engine)
{
    engine->Retire();
}
