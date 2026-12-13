#pragma once
#include "wireguard_constants.h"
#include "wwapi.h"

/** Note that from this to end of the macro all sturcts are packed */
#ifdef COMPILER_MSVC

#pragma pack(push, 1)

#define ATTR_PACKED

#else

#define ATTR_PACKED __attribute__((__packed__))

#endif

// 5.4.2 First Message: Initiator to Responder
struct message_handshake_initiation_s
{
    uint8_t  type;
    uint8_t  reserved[3];
    uint32_t sender;
    uint8_t  ephemeral[32];
    uint8_t  enc_static[32 + WIREGUARD_AUTHTAG_LEN];
    uint8_t  enc_timestamp[WIREGUARD_TAI64N_LEN + WIREGUARD_AUTHTAG_LEN];
    uint8_t  mac1[WIREGUARD_COOKIE_LEN];
    uint8_t  mac2[WIREGUARD_COOKIE_LEN];
} ATTR_PACKED;
typedef struct message_handshake_initiation_s message_handshake_initiation_t;

// 5.4.3 Second Message: Responder to Initiator
struct message_handshake_response_s
{
    uint8_t  type;
    uint8_t  reserved[3];
    uint32_t sender;
    uint32_t receiver;
    uint8_t  ephemeral[32];
    uint8_t  enc_empty[0 + WIREGUARD_AUTHTAG_LEN];
    uint8_t  mac1[WIREGUARD_COOKIE_LEN];
    uint8_t  mac2[WIREGUARD_COOKIE_LEN];
} ATTR_PACKED;
typedef struct message_handshake_response_s message_handshake_response_t;

// 5.4.7 Under Load: Cookie Reply Message
struct message_cookie_reply_s
{
    uint8_t  type;
    uint8_t  reserved[3];
    uint32_t receiver;
    uint8_t  nonce[COOKIE_NONCE_LEN];
    uint8_t  enc_cookie[WIREGUARD_COOKIE_LEN + WIREGUARD_AUTHTAG_LEN];
} ATTR_PACKED;
typedef struct message_cookie_reply_s message_cookie_reply_t;

typedef struct wireguard_pending_handshake_s
{
    bool     valid;
    uint8_t  message_type;
    uint32_t sender;
    uint8_t  mac1[WIREGUARD_COOKIE_LEN];
} wireguard_pending_handshake_t;

// 5.4.6 Subsequent Messages: Transport Data Messages
struct message_transport_data_s
{
    uint8_t  type;
    uint8_t  reserved[3];
    uint32_t receiver;
    uint8_t  counter[8];
    // Followed by encrypted data
    uint8_t enc_packet[];
} ATTR_PACKED;
typedef struct message_transport_data_s message_transport_data_t;

#ifdef COMPILER_MSVC
#pragma pack(pop) // Restore previous packing setting
#endif

typedef struct wireguard_device_init_data_s
{
    // Required: the private key of this WireGuard network interface
    const uint8_t *private_key;
    // Required: What UDP port to listen on
    // uint16 listen_port;
    // Optional: restrict send/receive of encapsulated WireGuard traffic to this network interface only (NULL to use
    // routing table)
    // struct netif *bind_netif;
} wireguard_device_init_data_t;

typedef struct wireguard_peer_init_data_s
{
    const uint8_t *public_key;
    // Optional pre-shared key (32 bytes) - make sure this is NULL if not to be used
    const uint8_t *preshared_key;
    // tai64n of largest timestamp we have seen during handshake to avoid replays
    uint8_t greatest_timestamp[12];

    // Allowed ip/netmask (can add additional later but at least one is required)
    ip_addr_t allowed_ip;
    ip_addr_t allowed_mask;

    // End-point details (may be blank)
    ip_addr_t endpoint_ip;
    uint16_t  endpoint_port;
    uint16_t  keep_alive;
} wireguard_peer_init_data_t;

struct wireguard_keypair_s
{
    bool     valid : 1;
    bool     initiator : 1; // Did we send the handshake initiation?
    bool     sending_valid : 1;
    bool     receiving_valid : 1;
    bool     age_rekey_requested : 1;
    uint32_t keypair_millis;

    uint8_t  sending_key[WIREGUARD_SESSION_KEY_LEN];
    uint64_t sending_counter;

    uint8_t receiving_key[WIREGUARD_SESSION_KEY_LEN];

    uint32_t replay_bitmap;
    uint64_t replay_counter;

    uint32_t local_index;  // This is the index we generated for our end
    uint32_t remote_index; // This is the index on the other end
};
typedef struct wireguard_keypair_s wireguard_keypair_t;

struct wireguard_handshake_s
{
    bool     valid;
    bool     initiator;
    uint32_t local_index;
    uint32_t remote_index;
    uint8_t  ephemeral_private[WIREGUARD_PRIVATE_KEY_LEN];
    uint8_t  remote_ephemeral[WIREGUARD_PUBLIC_KEY_LEN];
    uint8_t  hash[WIREGUARD_HASH_LEN];
    uint8_t  chaining_key[WIREGUARD_HASH_LEN];
};
typedef struct wireguard_handshake_s wireguard_handshake_t;

typedef struct wireguard_allowed_ip_s
{
    bool      valid;
    ip_addr_t ip;
    ip_addr_t mask;
} wireguard_allowed_ip_t;

struct wireguard_peer_s
{
    struct wireguard_device_s *device;
    struct wireguard_peer_s   *next, *previous;
    size_t                     id;
    void                      *context;              /* Optional wrapper-owned binding. */
    uint32_t                   indexed_receivers[5]; /* Handshake, pending cookie, three transport keys. */

    bool valid : 1;  // Is this peer initialised?
    bool active : 1; // Should we be actively trying to connect?
    bool session_erase_armed : 1;
    // We set this flag on RX/TX of packets if we think that we should initiate a new handshake
    bool send_handshake : 1;
    bool retry_handshake : 1;
    bool passive_keepalive : 1;
    bool cookie_valid : 1;

    // This is the configured IP of the peer (endpoint)
    ip_addr_t connect_ip;
    uint16_t  connect_port;
    // This is the latest received IP/port
    ip_addr_t ip;
    uint16_t  port;
    // keep-alive interval in seconds, 0 is disable
    uint16_t keepalive_interval;

    wireguard_allowed_ip_t allowed_source_ips[WIREGUARD_MAX_SRC_IPS];

    uint8_t public_key[WIREGUARD_PUBLIC_KEY_LEN];
    uint8_t preshared_key[WIREGUARD_SESSION_KEY_LEN];

    // Precomputed DH(Sprivi,Spubr) with device private key, and peer public key
    uint8_t public_key_dh[WIREGUARD_PUBLIC_KEY_LEN];

    // Session keypairs
    struct wireguard_keypair_s curr_keypair;
    struct wireguard_keypair_s prev_keypair;
    struct wireguard_keypair_s next_keypair;

    // Independent of slot validity: retries do not extend secret retention.
    uint32_t session_erase_millis;

    // 5.1 Silence is a Virtue: The responder keeps track of the greatest timestamp received per peer
    uint8_t greatest_timestamp[WIREGUARD_TAI64N_LEN];

    // The active handshake that is happening
    struct wireguard_handshake_s handshake;

    // Cookie cached for the next outbound handshake message.
    uint32_t cookie_millis;
    uint8_t  cookie[WIREGUARD_COOKIE_LEN];

    // The latest outbound initiation or response that may receive a cookie reply.
    wireguard_pending_handshake_t pending_handshake;

    // Precomputed keys for use in mac validation
    uint8_t label_cookie_key[WIREGUARD_SESSION_KEY_LEN];
    uint8_t label_mac1_key[WIREGUARD_SESSION_KEY_LEN];

    // The last time we received a valid initiation message
    uint32_t last_initiation_rx;
    // The last time we sent an initiation message to this peer
    uint32_t last_initiation_tx;

    // A zero interval disarms the timer. Tick zero is a valid start time.
    uint16_t initiation_interval_ms;
    uint16_t unanswered_interval_ms;
    uint32_t handshake_attempt_millis;
    uint32_t unanswered_millis;
    uint32_t passive_keepalive_millis;

    // Detect synchronous authenticated activity inside output, including at the same clock tick.
    uint32_t authenticated_receives;
    uint32_t authenticated_sends;

    // Cached monotonic milliseconds of the last transport send, for persistent keepalive.
    uint32_t last_tx;
};
typedef struct wireguard_peer_s wireguard_peer_t;

struct wireguard_device_s;
/* Every callback runs on the engine owner worker. Output and inner consume the
 * buffer on every result. Candidate lookup is provisional, never proof of identity. */
typedef struct wireguard_callbacks_s
{
    bool (*output)(void *context, sbuf_t *packet, wireguard_peer_t *peer, const ip_addr_t *address, uint16_t port);
    void (*inner)(void *context, sbuf_t *packet, wireguard_peer_t *peer);
    wireguard_peer_t *(*candidate)(void *context, const uint8_t public_key[32]);
    bool (*authenticated)(void *context, wireguard_peer_t *peer);
    /* Temporary pressure defers timer output without canceling the pending attempt. */
    bool (*can_transmit)(void *context, wireguard_peer_t *peer);
    /* Optional: reject background/demand initiations without a live authorized carrier. */
    bool (*can_initiate)(void *context, wireguard_peer_t *peer);
    /* Optional: consumes a routed inner datagram when no transport key can send it. */
    void (*key_unavailable)(void *context, sbuf_t *packet, wireguard_peer_t *peer);
} wireguard_callbacks_t;

struct wireguard_device_s
{
    void                 *context;
    wireguard_callbacks_t callbacks;
    bool                  status_connected : 1;
    bool                  valid : 1;
    uint16_t              padding_mtu; /* Inner IP byte ceiling for optional transport padding. */

    uint8_t public_key[WIREGUARD_PUBLIC_KEY_LEN];
    uint8_t private_key[WIREGUARD_PRIVATE_KEY_LEN];

    uint8_t  cookie_secret[WIREGUARD_HASH_LEN];
    uint32_t cookie_secret_millis;

    // Precalculated
    uint8_t label_cookie_key[WIREGUARD_SESSION_KEY_LEN];
    uint8_t label_mac1_key[WIREGUARD_SESSION_KEY_LEN];

    struct wireguard_peer_store_s *store;
    wireguard_peer_t              *first_peer, *retired_peers;
    wireguard_peer_t              *next_timer_peer; /* First deferred peer to service on the next tick. */
    size_t                         peer_count, next_peer_id;
    unsigned                       processing_depth; /* Removed allocations survive reentrant owner callbacks. */
};
typedef struct wireguard_device_s wireguard_device_t;
