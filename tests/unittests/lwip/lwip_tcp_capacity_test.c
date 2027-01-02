/*
 * Covers: the production TCP send cap, scaled receive window and credit accounting.
 * Setup: the existing isolated owner-engine runtime, production lwIP pools, real IPv4/TCP
 * handshakes, and a recording netif. No sockets, worker loops or wall-clock timers are used.
 * Checks: 2 MiB COPY queue across 16-bit writes, refusal at capacity, byte-exact output,
 * cumulative ACK credit across 16-bit callbacks, 4 MiB receive exhaustion/reopening, and
 * the unscaled peer's 65535-byte fallback. Simultaneous pacing retries span two owner turns.
 * Resource accounting is empty after each case.
 * Limits: this proves stack capacity and protocol behavior, not application throughput.
 * CTest: waterwall.lwip_tcp_capacity_unit (Debug and Release).
 */
#include "capacity_internal.h"
#include "fixtures/lwip/lwip_engine_test_runtime.h"
#include "lwip/ip.h"
#include "lwip/netif.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/stats.h"

typedef struct
{
    ww_lwip_engine_t *engine, *previous;
    struct netif      netif;
    struct tcp_pcb   *pcb;
    uint32_t          peer_next, output_next, sent, acknowledged, received, last_ack;
    uint16_t          last_window;
    uint8_t           offered_scale;
    unsigned          sent_callbacks;
    bool              recovery_test, recovery_output, callback_refused_data, refuse_output;
} fixture_t;

static uint8_t valueAt(uint32_t offset)
{
    return (uint8_t) ((offset * 19U) ^ (offset >> 8U));
}

static void put16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t) (value >> 8);
    p[1] = (uint8_t) value;
}

static void put32(uint8_t *p, uint32_t value)
{
    put16(p, (uint16_t) (value >> 16));
    put16(p + 2, (uint16_t) value);
}

static uint16_t get16(const uint8_t *p)
{
    return (uint16_t) (((unsigned) p[0] << 8) | p[1]);
}

static uint32_t get32(const uint8_t *p)
{
    return ((uint32_t) get16(p) << 16) | get16(p + 2);
}

static err_t output(struct netif *netif, struct pbuf *packet, const ip4_addr_t *destination)
{
    (void) destination;
    fixture_t *f = netif->state;
    uint8_t    bytes[1500];
    CHECK(wwLwipEngineCurrent() == f->engine && packet->tot_len <= sizeof(bytes));
    CHECK(pbuf_copy_partial(packet, bytes, packet->tot_len, 0) == packet->tot_len);
    CHECK(bytes[0] == 0x45 && bytes[9] == 6 && get16(bytes + 2) == packet->tot_len);
    const uint16_t header = (uint16_t) (20 + (bytes[32] >> 4) * 4);
    CHECK(header >= 40 && header <= packet->tot_len);
    f->last_ack    = get32(bytes + 28);
    f->last_window = get16(bytes + 34);
    if (bytes[33] & TCP_SYN)
    {
        CHECK(f->last_window == UINT16_MAX);
        for (unsigned i = 40; i < header && bytes[i] != 0;)
        {
            if (bytes[i] == 1)
            {
                ++i;
                continue;
            }
            CHECK(i + 1 < header && bytes[i + 1] >= 2 && i + bytes[i + 1] <= header);
            if (bytes[i] == 3)
            {
                CHECK(bytes[i + 1] == 3);
                f->offered_scale = bytes[i + 2];
            }
            i += bytes[i + 1];
        }
        f->output_next = get32(bytes + 24) + 1;
    }
    const uint16_t payload = (uint16_t) (packet->tot_len - header);
    if (f->recovery_test && payload == 0)
    {
        ww_lwip_capacity_snapshot_t snapshot;
        wwLwipCapacitySnapshot(&snapshot, NULL, 0);
        CHECK(! wwLwipCapacityRecoveryActive());
        f->recovery_output |= snapshot.recovery_bytes != 0;
    }
    if (payload != 0)
    {
        if (f->refuse_output)
        {
            f->refuse_output = false;
            return ERR_MEM;
        }
        CHECK(payload <= TCP_MSS && get32(bytes + 24) == f->output_next);
        for (unsigned i = 0; i < payload; ++i)
            CHECK(bytes[header + i] == valueAt(f->sent + i));
        f->output_next += payload;
        f->sent += payload;
    }
    return ERR_OK;
}

static err_t initNetif(struct netif *netif)
{
    netif->name[0] = 'c';
    netif->name[1] = 'p';
    netif->mtu     = 1500;
    netif->output  = output;
    return ERR_OK;
}

static err_t receive(void *argument, struct tcp_pcb *pcb, struct pbuf *packet, err_t error)
{
    fixture_t *f = argument;
    CHECK(pcb == f->pcb && error == ERR_OK && packet != NULL);
    uint8_t bytes[TCP_MSS];
    CHECK(packet->tot_len <= sizeof(bytes));
    CHECK(pbuf_copy_partial(packet, bytes, packet->tot_len, 0) == packet->tot_len);
    for (unsigned i = 0; i < packet->tot_len; ++i)
        CHECK(bytes[i] == valueAt(f->received + i));
    f->received += packet->tot_len;
    pbuf_free(packet);
    return ERR_OK;
}

static err_t sent(void *argument, struct tcp_pcb *pcb, u16_t length)
{
    fixture_t *f = argument;
    CHECK(pcb == f->pcb && length != 0);
    f->acknowledged += length;
    ++f->sent_callbacks;
    if (f->recovery_test)
    {
        /* An ACK invokes tcp_sent synchronously. A whole-stack recovery scope
         * would incorrectly admit this application write from the reserve. */
        uint8_t bytes[16 * TCP_MSS] = {0};
        CHECK(length < sizeof(bytes) && sizeof(bytes) < wwLwipCapacityRecoveryHeadroom());
        ww_lwip_capacity_snapshot_t before, after;
        wwLwipCapacitySnapshot(&before, NULL, 0);
        CHECK(! wwLwipCapacityRecoveryActive());
        CHECK(tcp_write(pcb, bytes, sizeof(bytes), TCP_WRITE_FLAG_COPY) == ERR_MEM);
        wwLwipCapacitySnapshot(&after, NULL, 0);
        CHECK(after.recovery_bytes == before.recovery_bytes);
        f->callback_refused_data = true;
    }
    return ERR_OK;
}

typedef struct
{
    struct pbuf_custom pbuf;
    _Alignas(MEM_ALIGNMENT) uint8_t bytes[40];
} recovery_packet_t;

static void freeRecoveryPacket(struct pbuf *packet)
{
    memoryFree(packet);
    wwLwipCapacityReleaseExternalRecovery(sizeof(recovery_packet_t));
}

static void inject(fixture_t *f, uint8_t flags, uint16_t payload, bool scale)
{
    CHECK(payload <= TCP_MSS && (! scale || flags == (TCP_SYN | TCP_ACK)));
    const uint16_t options             = scale ? 8 : 0;
    const uint16_t length              = (uint16_t) (40 + options + payload);
    uint8_t        bytes[48 + TCP_MSS] = {0x45}, pseudo[40 + TCP_MSS] = {0};
    put16(bytes + 2, length);
    bytes[8]  = 64;
    bytes[9]  = 6;
    bytes[12] = 10;
    bytes[15] = 2;
    bytes[16] = 10;
    bytes[19] = 1;
    put16(bytes + 20, 80);
    put16(bytes + 22, f->pcb->local_port);
    put32(bytes + 24, f->peer_next);
    put32(bytes + 28, f->pcb->snd_nxt);
    bytes[32] = (uint8_t) ((5 + options / 4) << 4);
    bytes[33] = flags;
    put16(bytes + 34, UINT16_MAX);
    if (scale)
    {
        const uint8_t opts[] = {2, 4, TCP_MSS >> 8, TCP_MSS & 255, 3, 3, 7, 0};
        memcpy(bytes + 40, opts, sizeof(opts));
    }
    for (unsigned i = 0; i < payload; ++i)
        bytes[40 + options + i] = valueAt(f->received + i);
    memcpy(pseudo, bytes + 12, 8);
    pseudo[9] = 6;
    put16(pseudo + 10, (uint16_t) (length - 20));
    memcpy(pseudo + 12, bytes + 20, length - 20);
    uint16_t checksum = (uint16_t) ~wwLwipChecksum(pseudo, length - 8);
    memcpy(bytes + 36, &checksum, sizeof(checksum));
    checksum = (uint16_t) ~wwLwipChecksum(bytes, 20);
    memcpy(bytes + 10, &checksum, sizeof(checksum));
    struct pbuf *packet;
    if (f->recovery_test)
    {
        CHECK(flags == TCP_ACK && payload == 0 && length == 40);
        CHECK(! wwLwipCapacityTryReserveExternal(sizeof(recovery_packet_t)));
        CHECK(wwLwipCapacityTryReserveExternalRecovery(sizeof(recovery_packet_t)));
        recovery_packet_t *input         = memoryAllocateZero(sizeof(*input));
        input->pbuf.custom_free_function = freeRecoveryPacket;
        memcpy(input->bytes, bytes, length);
        packet = pbuf_alloced_custom(PBUF_RAW, length, PBUF_REF, &input->pbuf, input->bytes, sizeof(input->bytes));
        CHECK(packet != NULL);
    }
    else
    {
        packet = pbuf_alloc(PBUF_RAW, length, PBUF_RAM);
        CHECK(packet != NULL && pbuf_take(packet, bytes, length) == ERR_OK);
    }
    CHECK(wwLwipEngineInput(f->engine, packet, &f->netif) == ERR_OK);
}

static void attachPeer(fixture_t *f, bool scale, uint16_t port)
{
    f->offered_scale = UINT8_MAX;
    ip4_addr_t address, mask, gateway;
    IP4_ADDR(&address, 10, 0, 0, 1);
    IP4_ADDR(&mask, 255, 255, 255, 0);
    ip4_addr_set_zero(&gateway);
    CHECK(netif_add(&f->netif, &address, &mask, &gateway, f, initNetif, ip_input) != NULL);
    netif_set_up(&f->netif);
    netif_set_link_up(&f->netif);
    f->pcb = tcp_new();
    CHECK(f->pcb != NULL && tcp_bind_netif_checked(f->pcb, &f->netif) == ERR_OK);
    CHECK(tcp_bind(f->pcb, IP_ADDR_ANY, port) == ERR_OK);
    tcp_arg(f->pcb, f);
    tcp_recv(f->pcb, receive);
    tcp_sent(f->pcb, sent);
    ip_addr_t peer;
    IP_ADDR4(&peer, 10, 0, 0, 2);
    CHECK(tcp_connect(f->pcb, &peer, 80, NULL) == ERR_OK);
    CHECK(f->offered_scale == 7);
    f->peer_next = 100;
    inject(f, TCP_SYN | TCP_ACK, 0, scale);
    ++f->peer_next;
    CHECK(f->pcb->state == ESTABLISHED && f->last_ack == f->peer_next);
    CHECK(f->pcb->rcv_wnd == (scale ? 4U * 1024U * 1024U : UINT16_MAX));
    CHECK(f->last_window == (scale ? 32768 : UINT16_MAX));
}

static void start(fixture_t *f, bool scale)
{
    memset(f, 0, sizeof(*f));
    owner      = 0;
    owner_loop = (struct wloop_s *) &f->netif;
    f->engine  = wwLwipEngineCreate(0, (struct wloop_s *) owner_loop);
    CHECK(f->engine != NULL && wwLwipEngineEnter(f->engine, &f->previous));
    attachPeer(f, scale, 1234);
}

static void stop(fixture_t *f)
{
    tcp_abort(f->pcb);
    wwLwipEngineLeave(f->engine, f->previous);
    wwLwipEngineDestroy(f->engine);
    CHECK(wwLwipEngineCurrent() == NULL);
    CHECK(lwip_instance_shared_stats()->memp[MEMP_TCP_SEG]->used == 0 && lwip_instance_shared_stats()->mem.used == 0);
}

static void sendCapacity(void)
{
    testCaseSet("production send capacity and ACK credit");
    fixture_t f;
    start(&f, true);
    /* Exercise a cumulative ACK wider than 16 bits without advancing the pacing clock. */
    CHECK(tcp_set_congestion_control(f.pcb, TCP_CC_CLASSIC) == ERR_OK);
    const uint32_t capacity = 2U * 1024U * 1024U;
    CHECK(f.pcb->snd_buf == capacity && tcp_sndbuf(f.pcb) == UINT16_MAX);
    uint8_t bytes[UINT16_MAX];
    for (uint32_t offset = 0; offset < capacity;)
    {
        const uint16_t length = (uint16_t) LWIP_MIN(capacity - offset, UINT16_MAX);
        for (unsigned i = 0; i < length; ++i)
            bytes[i] = valueAt(offset + i);
        CHECK(tcp_write(f.pcb, bytes, length, TCP_WRITE_FLAG_COPY) == ERR_OK);
        offset += length;
        CHECK(f.pcb->snd_buf == capacity - offset);
    }
    CHECK(tcp_write(f.pcb, bytes, 1, TCP_WRITE_FLAG_COPY) == ERR_MEM);
    CHECK(tcp_output(f.pcb) == ERR_OK && f.sent != 0);
    bool wide_ack = false;
    while (f.acknowledged < capacity)
    {
        const uint32_t outstanding = f.sent - f.acknowledged;
        const unsigned callbacks   = f.sent_callbacks;
        CHECK(outstanding != 0);
        wide_ack |= outstanding > UINT16_MAX;
        inject(&f, TCP_ACK, 0, false);
        CHECK(f.sent_callbacks - callbacks == (outstanding + UINT16_MAX - 1) / UINT16_MAX);
        CHECK(f.pcb->snd_buf == f.acknowledged);
    }
    CHECK(wide_ack && f.sent == capacity && f.acknowledged == capacity);
    CHECK(f.pcb->unsent == NULL && f.pcb->unacked == NULL && f.pcb->snd_queuelen == 0);
    bytes[0] = valueAt(capacity);
    CHECK(tcp_write(f.pcb, bytes, 1, TCP_WRITE_FLAG_COPY) == ERR_OK && tcp_output(f.pcb) == ERR_OK);
    inject(&f, TCP_ACK, 0, false);
    CHECK(f.sent == capacity + 1 && f.acknowledged == capacity + 1 && f.pcb->snd_buf == capacity);
    stop(&f);
}

static void receiveCapacity(bool scale)
{
    testCaseSet(scale ? "scaled receive capacity and credit" : "unscaled receive fallback");
    fixture_t f;
    start(&f, scale);
    const uint32_t capacity = scale ? 4U * 1024U * 1024U : UINT16_MAX;
    while (f.received < capacity)
    {
        const uint16_t length = (uint16_t) LWIP_MIN(capacity - f.received, TCP_MSS);
        inject(&f, TCP_ACK, length, false);
        f.peer_next += length;
    }
    tcp_fasttmr();
    CHECK(f.received == capacity && f.pcb->rcv_wnd == 0);
    CHECK(f.last_ack == f.peer_next && f.last_window == 0);
    inject(&f, TCP_ACK, 1, false);
    CHECK(f.received == capacity && f.last_ack == f.peer_next && f.last_window == 0);
    for (uint32_t credited = 0; credited < capacity;)
    {
        const uint16_t length = (uint16_t) LWIP_MIN(capacity - credited, 32768);
        tcp_recved(f.pcb, length);
        credited += length;
        CHECK(f.pcb->rcv_wnd == credited && f.last_window != 0);
    }
    /* The final 32 KiB credit is coalesced while the scaled peer still has
     * ample advertised space. Internal capacity is already fully restored. */
    CHECK(f.pcb->rcv_wnd == capacity);
    CHECK(f.last_window == (scale ? (capacity - 32768U) >> 7 : UINT16_MAX));
    inject(&f, TCP_ACK, TCP_MSS, false);
    f.peer_next += TCP_MSS;
    CHECK(f.received == capacity + TCP_MSS && f.pcb->rcv_wnd == capacity - TCP_MSS);
    tcp_fasttmr();
    CHECK(f.last_ack == f.peer_next && f.last_window == (uint16_t) ((capacity - TCP_MSS) >> (scale ? 7 : 0)));
    stop(&f);
}

/* Keep one sender pending after the first poll, even on small-capacity builds. */
enum
{
    kPacedFlows = MEMP_NUM_SYS_TIMEOUT + 1
};

static void simultaneousRetries(void)
{
    testCaseSet("paced retries beyond one owner poll budget resume without new input");
    fixture_t flows[kPacedFlows] = {0};
    start(&flows[0], true);
    ww_lwip_engine_t *engine = flows[0].engine;
    for (unsigned i = 0; i < LWIP_ARRAYSIZE(flows); ++i)
    {
        fixture_t *f = &flows[i];
        if (i != 0)
        {
            f->engine = engine;
            attachPeer(f, true, (uint16_t) (1234 + i));
        }
        CHECK(tcp_get_congestion_control(f->pcb) == TCP_CC_BBR3);
        if (i % 2)
            CHECK(tcp_set_congestion_control(f->pcb, TCP_CC_BBR) == ERR_OK);
        const uint8_t byte = valueAt(0);
        CHECK(tcp_write(f->pcb, &byte, 1, TCP_WRITE_FLAG_COPY) == ERR_OK);
        f->refuse_output = true;
        CHECK(tcp_output(f->pcb) == ERR_MEM && ! f->refuse_output);
    }
    wwLwipEngineLeave(engine, flows[0].previous);
    CHECK(wwLwipEngineNextTimeout(engine) == 1);
    atomic_fetch_add(&clock_ms, 1);
    wwLwipEngineCheckTimeouts(engine);
    unsigned sent_bytes = 0;
    for (unsigned i = 0; i < LWIP_ARRAYSIZE(flows); ++i)
        sent_bytes += flows[i].sent;
    CHECK(sent_bytes == MEMP_NUM_SYS_TIMEOUT && wwLwipEngineNextTimeout(engine) == 0);
    wwLwipEngineCheckTimeouts(engine);
    CHECK(wwLwipEngineNextTimeout(engine) != 0);
    CHECK(wwLwipEngineEnter(engine, &flows[0].previous));
    for (unsigned i = 0; i < LWIP_ARRAYSIZE(flows); ++i)
    {
        CHECK(flows[i].sent == 1);
        inject(&flows[i], TCP_ACK, 0, false);
        CHECK(flows[i].acknowledged == 1);
        if (i != 0)
            tcp_abort(flows[i].pcb);
    }
    stop(&flows[0]);
}

static void recoveryCapacity(void)
{
    testCaseSet("real TCP ACK recovery at ordinary memory admission limit");
    ww_lwip_capacity_config_t config = {WW_LWIP_MIN_MEMORY_BUDGET, 32, 32, 8, 65536, 256};
    wwLwipCapacityConfigure(&config);
    wwLwipEngineSharedInit();
    fixture_t f;
    start(&f, true);
    uint8_t  bytes[TCP_MSS];
    uint32_t queued = 0;
    for (;;)
    {
        for (unsigned i = 0; i < sizeof(bytes); ++i)
            bytes[i] = valueAt(queued + i);
        const err_t result = tcp_write(f.pcb, bytes, sizeof(bytes), TCP_WRITE_FLAG_COPY);
        if (result == ERR_MEM)
            break;
        CHECK(result == ERR_OK);
        queued += sizeof(bytes);
        CHECK(queued < TCP_SND_BUF);
    }
    CHECK(queued > TCP_MSS && tcp_output(f.pcb) == ERR_OK && f.sent != 0);

    /* Keep unrelated admitted storage pinned throughout the recovery. Only
     * processing the peer's real ACK can return the TCP send queue's slots. */
    void  *held[8192];
    size_t count = 0;
    while (count < LWIP_ARRAYSIZE(held) && (held[count] = mem_malloc(200)) != NULL)
        ++count;
    CHECK(count < LWIP_ARRAYSIZE(held));
    ww_lwip_capacity_snapshot_t snapshot;
    wwLwipCapacitySnapshot(&snapshot, NULL, 0);
    const size_t external = (size_t) (config.memory_budget - snapshot.recovery_headroom - snapshot.reserved_bytes);
    CHECK(wwLwipCapacityTryReserveExternal(external));
    CHECK(tcp_write(f.pcb, bytes, sizeof(bytes), TCP_WRITE_FLAG_COPY) == ERR_MEM);
    f.recovery_test = true;
    CHECK(tcp_send_empty_ack(f.pcb) == ERR_OK && f.recovery_output);
    const uint32_t before = f.pcb->snd_buf;
    inject(&f, TCP_ACK, 0, false);
    CHECK(f.acknowledged != 0 && f.pcb->snd_buf > before && f.callback_refused_data);
    wwLwipCapacitySnapshot(&snapshot, NULL, 0);
    CHECK(snapshot.recovery_bytes == 0 && snapshot.reserved_bytes <= config.memory_budget);
    CHECK(snapshot.reserved_bytes <= config.memory_budget - snapshot.recovery_headroom);
    for (unsigned i = 0; i < sizeof(bytes); ++i)
        bytes[i] = valueAt(queued + i);
    CHECK(tcp_write(f.pcb, bytes, sizeof(bytes), TCP_WRITE_FLAG_COPY) == ERR_OK);

    f.recovery_test = false;
    wwLwipCapacityReleaseExternal(external);
    for (size_t i = 0; i < count; ++i)
        mem_free(held[i]);
    stop(&f);
    wwLwipEngineSharedCleanup();
}

int main(void)
{
    const ww_lwip_capacity_config_t config = {
        .memory_budget = WW_LWIP_DEFAULT_MEMORY_BUDGET,
        .tcp_flows     = kPacedFlows,
        .udp_flows     = WW_LWIP_DEFAULT_UDP_FLOWS,
        .tcp_listeners = WW_LWIP_DEFAULT_TCP_LISTENERS,
        .tcp_segments  = WW_LWIP_DEFAULT_TCP_SEGMENTS,
        .rx_wrappers   = WW_LWIP_DEFAULT_RX_WRAPPERS,
    };
    wwLwipCapacityConfigure(&config);
    wwLwipEngineSharedInit();
    sendCapacity();
    receiveCapacity(true);
    receiveCapacity(false);
    simultaneousRetries();
    wwLwipEngineSharedCleanup();
    recoveryCapacity();
    puts("production TCP send/receive capacity, scaling and ACK credit passed");
    return 0;
}
