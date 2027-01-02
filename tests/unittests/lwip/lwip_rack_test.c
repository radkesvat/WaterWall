/*
 * Covers: sender-side RACK loss detection for SACK peers (SYNapse src/core/tcp_rack.c).
 * Setup: a private raw engine, a real passive IPv4/TCP handshake negotiating SACK and timestamps,
 *        a recording MTU-1500 netif and the shared test clock.
 * Checks: reordering inside the reordering window is not retransmitted even after three SACKed
 *         segments; two holes get one cwnd reduction; the timer retransmits a hole once its window
 *         expired; a spurious recovery is undone by the timestamp echo; reneging resends the head;
 *         recovery retransmits within the sending allowance and the peer's advertised window,
 *         preserving credit on output refusal;
 *         probe timing, fresh RTT gating, and congestion response to a probe that repairs a loss;
 *         delayed first ACKs, RTT updates during reordering, and clock wrap and idle boundaries;
 *         RTO fallback, rejected ACKs, invalid SACK, and the classic non-SACK fast retransmit path.
 *         An owner wake retries refused paced output through the final FIN under BBRv1 and BBRv3.
 * Limits: single connection, no throughput or real-time scheduling claims.
 * CTest: waterwall.lwip_rack_unit (Debug and Release).
 */
#include "fixtures/lwip/lwip_engine_test_runtime.h"
#include "lwip/ip.h"
#include "lwip/netif.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/priv/tcp_rack.h"

enum
{
    record_limit = 256,
    segments     = 12,
    rtt_ms       = 100
};

typedef struct
{
    uint32_t seq, tsval;
    uint16_t len;
    uint8_t  flags;
} record_t;

typedef struct
{
    ww_lwip_engine_t *engine, *previous;
    struct netif      netif;
    struct tcp_pcb   *pcb;
    uint32_t          peer_next, peer_ts, seglen;
    uint32_t          refused_seq;
    uint16_t          peer_window;
    bool              refuse_next_output;
    record_t          sent[record_limit];
    unsigned          outputs;
} fixture_t;

static fixture_t fixture;
static const struct tcp_sack_blocks no_sacks = {0};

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

static void setClock(uint32_t now)
{
    atomic_store(&clock_ms, now);
}

static err_t output(struct netif *netif, struct pbuf *packet, const ip4_addr_t *destination)
{
    (void) destination;
    fixture_t *f = netif->state;
    uint8_t    bytes[1600];
    CHECK(f == &fixture && packet->tot_len >= 40 && packet->tot_len <= sizeof(bytes));
    CHECK(pbuf_copy_partial(packet, bytes, packet->tot_len, 0) == packet->tot_len);
    CHECK(bytes[0] == 0x45 && bytes[9] == 6);
    if (f->refuse_next_output)
    {
        f->refuse_next_output = false;
        f->refused_seq        = get32(bytes + 24);
        return ERR_MEM;
    }
    const unsigned header = 20U + (bytes[32] >> 4) * 4U;
    CHECK(f->outputs < record_limit);
    record_t *r = &f->sent[f->outputs++];
    r->seq      = get32(bytes + 24);
    r->flags    = bytes[33];
    r->len      = (uint16_t) (packet->tot_len - header);
    r->tsval    = 0;
    for (unsigned i = 40; i < header && bytes[i] != 0;)
    {
        if (bytes[i] == 1)
        {
            ++i;
            continue;
        }
        CHECK(i + 1 < header && bytes[i + 1] >= 2);
        if (bytes[i] == 8)
        {
            r->tsval = get32(bytes + i + 2);
        }
        i += bytes[i + 1];
    }
    return ERR_OK;
}

static err_t initNetif(struct netif *netif)
{
    netif->name[0] = 'r';
    netif->name[1] = 'k';
    netif->mtu     = 1500;
    netif->output  = output;
    return ERR_OK;
}

static err_t accepted(void *argument, struct tcp_pcb *pcb, err_t error)
{
    (void) argument;
    (void) pcb;
    (void) error;
    return ERR_OK;
}

/* One segment from the peer. sack: pairs of absolute (left, right); count <= 3. A non-zero
   bad_sack_length writes a malformed SACK option of that length instead. */
static void injectFull(fixture_t *f, uint8_t flags, uint32_t ack, uint32_t tsecr, const uint32_t *sack, unsigned count,
                       bool permit_sack, bool timestamps, uint8_t bad_sack_length)
{
    CHECK(count <= 3);
    uint8_t  options[40] = {0};
    unsigned o           = 0;
    if (timestamps)
    {
        options[o++] = 1;
        options[o++] = 1;
        options[o++] = 8;
        options[o++] = 10;
        put32(options + o, ++f->peer_ts);
        put32(options + o + 4, tsecr);
        o += 8;
    }
    if (permit_sack)
    {
        options[o++] = 1;
        options[o++] = 1;
        options[o++] = 4;
        options[o++] = 2;
    }
    if (bad_sack_length != 0)
    {
        options[o++] = 1;
        options[o++] = 1;
        options[o++] = 5;
        options[o++] = bad_sack_length;
        o += 8; /* bytes the bad option would claim to cover */
    }
    else if (count != 0)
    {
        options[o++] = 1;
        options[o++] = 1;
        options[o++] = 5;
        options[o++] = (uint8_t) (2 + 8 * count);
        for (unsigned i = 0; i < count; ++i)
        {
            put32(options + o, sack[2 * i]);
            put32(options + o + 4, sack[2 * i + 1]);
            o += 8;
        }
    }
    CHECK(o % 4 == 0 && o <= 40);
    const uint16_t length     = (uint16_t) (40 + o);
    uint8_t        bytes[80]  = {0x45};
    uint8_t        pseudo[72] = {0};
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
    put32(bytes + 28, ack);
    bytes[32] = (uint8_t) ((5 + o / 4) << 4);
    bytes[33] = flags;
    put16(bytes + 34, f->peer_window);
    memcpy(bytes + 40, options, o);
    memcpy(pseudo, bytes + 12, 8);
    pseudo[9] = 6;
    put16(pseudo + 10, (uint16_t) (length - 20));
    memcpy(pseudo + 12, bytes + 20, length - 20);
    uint16_t sum = (uint16_t) ~wwLwipChecksum(pseudo, length - 8);
    memcpy(bytes + 36, &sum, sizeof(sum));
    sum = (uint16_t) ~wwLwipChecksum(bytes, 20);
    memcpy(bytes + 10, &sum, sizeof(sum));
    struct pbuf *packet = pbuf_alloc(PBUF_RAW, length, PBUF_RAM);
    CHECK(packet != NULL && pbuf_take(packet, bytes, length) == ERR_OK);
    CHECK(wwLwipEngineInput(f->engine, packet, &f->netif) == ERR_OK);
}

static void ack(fixture_t *f, uint32_t ackno, uint32_t tsecr, const uint32_t *sack, unsigned count)
{
    injectFull(f, TCP_ACK, ackno, tsecr, sack, count, false, (f->pcb->flags & TF_TIMESTAMP) != 0, 0);
}

static fixture_t *startWithOptions(bool sack, bool timestamps, uint32_t path_rtt, uint8_t algorithm)
{
    fixture_t *f = &fixture;
    memset(f, 0, sizeof(*f));
    f->peer_window = UINT16_MAX;
    owner          = 0;
    owner_loop     = (struct wloop_s *) &f->netif;
    /* The handshake takes one path RTT and ends at 1000, where data starts. */
    setClock(1000 - path_rtt);
    f->engine = wwLwipEngineCreate((uint8_t) owner, (struct wloop_s *) owner_loop);
    CHECK(f->engine != NULL && wwLwipEngineEnter(f->engine, &f->previous));
    ip4_addr_t address, mask, gateway;
    IP4_ADDR(&address, 10, 0, 0, 1);
    IP4_ADDR(&mask, 255, 255, 255, 0);
    ip4_addr_set_zero(&gateway);
    CHECK(netif_add(&f->netif, &address, &mask, &gateway, f, initNetif, ip_input) != NULL);
    netif_set_up(&f->netif);
    netif_set_link_up(&f->netif);
    struct tcp_pcb *pcb = tcp_new();
    CHECK(pcb != NULL && tcp_bind_netif_checked(pcb, &f->netif) == ERR_OK);
    CHECK(tcp_set_congestion_control(pcb, algorithm) == ERR_OK);
    CHECK(tcp_bind(pcb, IP_ADDR_ANY, 1234) == ERR_OK);
    struct tcp_pcb *listener = tcp_listen(pcb);
    CHECK(listener != NULL);
    tcp_accept(listener, accepted);
    f->pcb       = listener;
    f->peer_next = 5000;
    injectFull(f, TCP_SYN, 0, 0, NULL, 0, sack, timestamps, 0);
    f->pcb = tcp_active_pcbs;
    CHECK(f->pcb != NULL && f->pcb->state == SYN_RCVD);
    f->peer_next += 1;
    setClock(1000);
    ack(f, f->pcb->snd_nxt, f->sent[f->outputs - 1].tsval, NULL, 0);
    CHECK(f->pcb->state == ESTABLISHED);
    CHECK(((f->pcb->flags & TF_SACK) != 0) == sack && tcp_rack_active(f->pcb) == (int) sack);
    CHECK(((f->pcb->flags & TF_TIMESTAMP) != 0) == timestamps);
    CHECK(tcp_close(listener) == ERR_OK);
    /* Segments are mss minus the timestamp option; Nagle would hold the last one. */
    tcp_nagle_disable(f->pcb);
    f->outputs = 0;
    return f;
}

static fixture_t *start(bool sack)
{
    /* These loss cases check classic PRR credit and unpaced bursts. */
    return startWithOptions(sack, true, rtt_ms, TCP_CC_CLASSIC);
}

static void stop(fixture_t *f)
{
    tcp_abort(f->pcb);
    f->pcb = NULL;
    wwLwipEngineLeave(f->engine, f->previous);
    wwLwipEngineDestroy(f->engine);
    CHECK(wwLwipEngineCurrent() == NULL);
}

/* Sends full segments at the current clock and verifies the newly recorded output. */
static uint32_t sendSegments(fixture_t *f, unsigned count)
{
    static uint8_t data[segments * TCP_MSS];
    /* Timestamps occupy option space in every data segment. */
    f->seglen          = f->pcb->mss - ((f->pcb->flags & TF_TIMESTAMP) ? 12U : 0U);
    const uint32_t seq = f->pcb->snd_nxt;
    const unsigned first_output = f->outputs;
    CHECK(count <= segments);
    CHECK(tcp_write(f->pcb, data, (u16_t) (count * f->seglen), TCP_WRITE_FLAG_COPY) == ERR_OK);
    CHECK(tcp_output(f->pcb) == ERR_OK);
    CHECK(f->outputs == first_output + count);
    for (unsigned i = 0; i < count; ++i)
    {
        const record_t *sent = &f->sent[first_output + i];
        CHECK(sent->len == f->seglen && sent->seq == seq + i * f->seglen);
    }
    return seq;
}

static uint32_t sendBurst(fixture_t *f)
{
    f->pcb->cwnd       = (tcpwnd_size_t) (64U * f->pcb->mss);
    f->outputs         = 0;
    const uint32_t seq = sendSegments(f, segments);
    f->outputs = 0;
    return seq;
}

static uint32_t segStart(const fixture_t *f, uint32_t base, unsigned index)
{
    return base + index * f->seglen;
}

static unsigned dataRetransmissions(const fixture_t *f, uint32_t seq)
{
    unsigned n = 0;
    for (unsigned i = 0; i < f->outputs; ++i)
    {
        n += f->sent[i].len != 0 && f->sent[i].seq == seq;
    }
    return n;
}

/* First ACK: one RTT sample establishes min_rtt and srtt. */
static void firstSample(fixture_t *f, uint32_t base, uint32_t tsval)
{
    setClock(1000 + rtt_ms);
    ack(f, segStart(f, base, 1), tsval, NULL, 0);
    CHECK(f->pcb->rack_min_rtt_ms == rtt_ms && f->pcb->rack_srtt_ms == rtt_ms);
}

static void sackRange(fixture_t *f, uint32_t base, unsigned hole, unsigned from, unsigned to, uint32_t tsval)
{
    const uint32_t block[2] = {segStart(f, base, from), segStart(f, base, to)};
    ack(f, segStart(f, base, hole), tsval, block, 1);
}

static void firstDelayedAckDoesNotLearnReordering(void)
{
    fixture_t *f = start(true);
    /* Model a data flight without a forward ACK marker, as after an active open. */
    f->pcb->rack_state &= (u16_t) ~TCP_RACK_FACK_VALID;
    f->pcb->rack_fack = 0;
    f->pcb->lastack = f->pcb->snd_nxt = f->pcb->snd_lbb = f->pcb->snd_wl2 = 0x90000000U;
    const uint32_t base                                                   = sendSegments(f, 3);
    setClock(1000 + rtt_ms);
    ack(f, segStart(f, base, 2), 1000, NULL, 0);
    CHECK((f->pcb->rack_state & (TCP_RACK_FACK_VALID | TCP_RACK_REORDERED)) == TCP_RACK_FACK_VALID);
    CHECK(f->pcb->rack_fack == segStart(f, base, 2));
    stop(f);
}

static void olderSendCanUpdateDeliveryRtt(void)
{
    fixture_t     *f    = start(true);
    const uint32_t base = sendSegments(f, 3);
    setClock(1010);
    CHECK(sendSegments(f, 1) == segStart(f, base, 3));
    f->outputs = 0;

    /* Of these two SACK blocks, the first has the newer transmission. */
    const uint32_t blocks[] = {segStart(f, base, 3), segStart(f, base, 4), segStart(f, base, 1), segStart(f, base, 2)};
    setClock(1110);
    ack(f, base, 0, blocks, 2);
    CHECK(f->pcb->rack_rtt_ms == 100 && f->pcb->rack_xmit_ms == 1010);
    CHECK(f->outputs == 0);

    /* The older delivery raises RTT to 125 ms without changing the send-order marker.
       The first packet therefore gets until 1000 + 125 + 25 ms to arrive. */
    setClock(1125);
    sackRange(f, base, 0, 1, 4, 0);
    CHECK(f->pcb->rack_rtt_ms == 125 && f->pcb->rack_xmit_ms == 1010);
    CHECK(f->pcb->rack_end_seq == segStart(f, base, 4) && f->outputs == 0);
    setClock(1149);
    tcp_fasttmr();
    CHECK(f->outputs == 0);
    setClock(1150);
    tcp_fasttmr();
    CHECK(dataRetransmissions(f, base) == 1);
    stop(f);
}

/* Reordering is learned, after which a later hole with three SACKed segments above it waits for
   the reordering window instead of being fast retransmitted. */
static void reorderingIsNotLoss(void)
{
    fixture_t     *f     = start(true);
    const uint32_t base  = sendBurst(f);
    const uint32_t tsval = 0;
    firstSample(f, base, tsval);
    /* Segment 1 is late: 2 is SACKed, then 1 arrives and both are cumulatively ACKed. */
    setClock(1000 + rtt_ms + 1);
    sackRange(f, base, 1, 2, 3, tsval);
    setClock(1000 + rtt_ms + 3);
    ack(f, segStart(f, base, 3), tsval, NULL, 0);
    CHECK((f->pcb->rack_state & TCP_RACK_REORDERED) != 0);
    CHECK(f->outputs == 0 || dataRetransmissions(f, segStart(f, base, 1)) == 0);
    const tcpwnd_size_t cwnd = f->pcb->cwnd;
    /* Segment 3 is late; 4..6 are SACKed. Classic lwIP retransmits on the third duplicate. */
    f->outputs = 0;
    for (unsigned top = 5; top <= 7; ++top)
    {
        setClock(1000 + rtt_ms + top);
        sackRange(f, base, 3, 4, top, tsval);
    }
    CHECK(f->pcb->rack_sacked_out == 3 && dataRetransmissions(f, segStart(f, base, 3)) == 0);
    CHECK((f->pcb->rack_state & TCP_RACK_RECOVERY) == 0 && f->pcb->cwnd >= cwnd);
    /* The late segment arrives inside the window: no retransmission, no reduction. */
    setClock(1000 + rtt_ms + 10);
    ack(f, segStart(f, base, 7), tsval, NULL, 0);
    CHECK(dataRetransmissions(f, segStart(f, base, 3)) == 0 && f->pcb->rack_sacked_out == 0);
    stop(f);
}

/* Without reordering evidence and with three or more SACKed segments the reordering window is
   zero (RFC 8985 6.2): both holes are lost on the ACK that SACKs past them, and the episode
   keeps a single reduction through the partial ACK that repairs the first hole. */
static void twoHolesOneReduction(void)
{
    fixture_t     *f    = start(true);
    const uint32_t base = sendBurst(f);
    firstSample(f, base, 0);
    const tcpwnd_size_t before = f->pcb->cwnd;
    const uint32_t blocks[4] = {segStart(f, base, 2), segStart(f, base, 5), segStart(f, base, 6), segStart(f, base, 9)};
    setClock(1000 + rtt_ms + 2);
    f->outputs = 0;
    ack(f, segStart(f, base, 1), 0, blocks, 2);
    CHECK(f->pcb->rack_sacked_out == 6);
    CHECK(dataRetransmissions(f, segStart(f, base, 1)) == 1 && dataRetransmissions(f, segStart(f, base, 5)) == 1);
    CHECK(dataRetransmissions(f, segStart(f, base, 9)) == 0 && (f->pcb->rack_state & TCP_RACK_RECOVERY));
    CHECK((f->pcb->rack_state & TCP_RACK_UNDO_PENDING) == 0);
    const tcpwnd_size_t ssthresh = f->pcb->ssthresh;
    CHECK(ssthresh == LWIP_MAX(LWIP_MIN(before, f->pcb->snd_wnd) / 2, 2U * f->pcb->mss));
    const uint32_t retransmitted_ts = f->sent[0].tsval;
    setClock(1000 + 2 * rtt_ms + 3);
    ack(f, segStart(f, base, 5), retransmitted_ts, blocks + 2, 1);
    CHECK(f->pcb->ssthresh == ssthresh && (f->pcb->rack_state & TCP_RACK_RECOVERY) != 0);
    setClock(1000 + 2 * rtt_ms + 4);
    ack(f, segStart(f, base, segments), retransmitted_ts, NULL, 0);
    CHECK((f->pcb->rack_state & TCP_RACK_RECOVERY) == 0 && f->pcb->ssthresh == ssthresh);
    stop(f);
}

static void recoverySpendsAllowanceOnRetransmissions(void)
{
    fixture_t     *f    = start(true);
    const uint32_t base = sendBurst(f);
    firstSample(f, base, 0);
    f->pcb->cwnd = (tcpwnd_size_t) (segments * f->seglen);

    /* Three losses and three SACKed segments leave five in flight. Recovery halves the
       window to six segments, so only the earliest retry can go out on this ACK. */
    const uint32_t first_retry_seq = segStart(f, base, 1);
    f->refuse_next_output          = true;
    setClock(1000 + rtt_ms + 1);
    sackRange(f, base, 1, 4, 7, 0);
    CHECK(! f->refuse_next_output && f->refused_seq == first_retry_seq && f->outputs == 0);
    CHECK(tcp_output(f->pcb) == ERR_OK);
    CHECK(f->outputs == 1 && dataRetransmissions(f, first_retry_seq) == 1);
    CHECK(tcp_output(f->pcb) == ERR_OK && f->outputs == 1);

    /* Repeating the SACK and running a fast tick cannot replenish the spent credit. */
    const uint32_t retransmitted_ts = f->sent[0].tsval;
    sackRange(f, base, 1, 4, 7, retransmitted_ts);
    CHECK(f->outputs == 1);
    setClock(retransmitted_ts + TCP_TMR_INTERVAL);
    tcp_fasttmr();
    CHECK(f->outputs == 1);

    /* The first retry's ACK also reveals older sends above its sequence, freeing
       flight space for four retries within the accumulated delivery credit. */
    f->outputs = 0;
    setClock(retransmitted_ts + TCP_TMR_INTERVAL + rtt_ms);
    ack(f, segStart(f, base, 2), retransmitted_ts, NULL, 0);
    const unsigned expected[] = {2, 3, 7, 8};
    CHECK(f->outputs == LWIP_ARRAYSIZE(expected));
    for (unsigned i = 0; i < LWIP_ARRAYSIZE(expected); ++i)
    {
        CHECK(f->sent[i].seq == segStart(f, base, expected[i]) && f->sent[i].len == f->seglen);
    }
    CHECK(f->pcb->rack_prr_credit == f->pcb->mss - f->seglen);

    /* If ACKs stop, RTO requeues the first outstanding sequence ahead of later data. */
    f->outputs  = 0;
    f->pcb->rto = 1;
    tcp_slowtmr();
    CHECK(f->pcb->nrtx == 1 && f->outputs == 1);
    CHECK(dataRetransmissions(f, segStart(f, base, 2)) == 1);
    stop(f);
}

static void recoveryWaitsForPeerWindow(void)
{
    fixture_t     *f    = start(true);
    const uint32_t base = sendBurst(f);
    firstSample(f, base, 0);

    /* Advance the cumulative ACK so lwIP accepts the window shrink. Six losses and
       three SACKed segments leave one segment in flight, with send credit available. */
    f->peer_window = 0;
    setClock(1000 + rtt_ms + 1);
    sackRange(f, base, 2, 8, 11, 0);
    CHECK(f->pcb->snd_wnd == 0 && f->outputs == 0);

    /* A fast tick after the tail probe deadline still cannot send ordinary data. */
    setClock(1000 + 3 * rtt_ms + 2);
    tcp_fasttmr();
    CHECK(f->outputs == 0);

    f->peer_window = UINT16_MAX;
    sackRange(f, base, 2, 8, 11, 0);
    CHECK(f->pcb->snd_wnd != 0 && dataRetransmissions(f, segStart(f, base, 2)) == 1);
    stop(f);
}

/* One SACKed segment keeps a reordering window of min_rtt / 4: the ACK path waits and the
   timer marks the hole once that window has expired. */
static void timerMarksExpiredHole(void)
{
    fixture_t     *f    = start(true);
    const uint32_t base = sendBurst(f);
    firstSample(f, base, 0);
    /* The timer must allow the first retry even with pipe above the recovery threshold. */
    f->pcb->cwnd = (tcpwnd_size_t) ((segments - 1) * f->seglen);
    setClock(1000 + rtt_ms + 1);
    f->outputs = 0;
    sackRange(f, base, 1, 2, 3, 0);
    CHECK(f->outputs == 0 || dataRetransmissions(f, segStart(f, base, 1)) == 0);
    /* Deadline: transmit 1000 + RACK RTT 101 + window 25. */
    setClock(1000 + rtt_ms + 1 + rtt_ms / 4 - 1);
    f->outputs = 0;
    tcp_fasttmr();
    CHECK(dataRetransmissions(f, segStart(f, base, 1)) == 0);
    setClock(1000 + rtt_ms + 1 + rtt_ms / 4);
    tcp_fasttmr();
    CHECK(dataRetransmissions(f, segStart(f, base, 1)) == 1 && (f->pcb->rack_state & TCP_RACK_RECOVERY));
    stop(f);
}

static void lossScanUsesLatestSendTime(void)
{
    /* A retry ends at sequence zero. Its following segments are still outstanding. */
    const uint32_t retry_start  = UINT32_MAX - 99U;
    struct tcp_hdr retry_header = {.seqno = lwip_htonl(retry_start)};
    struct tcp_hdr next_header  = {.seqno = lwip_htonl(0)};
    struct tcp_hdr older_header = {.seqno = lwip_htonl(100)};
    struct tcp_hdr fresh_header = {.seqno = lwip_htonl(200)};

    struct tcp_seg fresh = {.tcphdr = &fresh_header, .len = 100};
    struct tcp_seg older = {.tcphdr = &older_header, .len = 100, .rack_xmit_ms = 190, .rack_flags = TCP_SEG_SENT};
    struct tcp_seg next  = {
         .next = &older, .tcphdr = &next_header, .len = 100, .rack_xmit_ms = 190, .rack_flags = TCP_SEG_SENT};
    struct tcp_seg retry = {
        .next = &next, .tcphdr = &retry_header, .len = 100, .rack_xmit_ms = 190, .rack_flags = TCP_SEG_SENT};
    struct tcp_pcb pcb = {.flags           = TF_SACK,
                          .lastack         = retry_start,
                          .snd_nxt         = 200,
                          .cwnd            = 400,
                          .mss             = 100,
                          .snd_wnd         = 400,
                          .unacked         = &retry,
                          .rack_min_rtt_ms = 20,
                          .rack_srtt_ms    = 25};

    tcp_rack_on_transmit(&pcb, &retry, 200);
    tcp_rack_on_transmit(&pcb, &next, 210);
    tcp_rack_on_transmit(&pcb, &fresh, 211);
    older.next  = &fresh;
    pcb.snd_nxt = 300;
    CHECK((pcb.rack_state & TCP_RACK_RETRANS_BOUND_VALID) != 0);
    CHECK(pcb.rack_retransmit_high_seq == 200);

    /* Removing the delivered retry must leave the scan able to reach the older
       transmission, even though the next queue entry was retransmitted later. */
    setClock(225);
    tcp_rack_on_ack(&pcb, 0, &no_sacks);
    pcb.lastack = 0;
    pcb.unacked = &next;
    tcp_rack_after_ack(&pcb, 0, &no_sacks);
    CHECK((older.rack_flags & TCP_SEG_LOST) != 0 && pcb.rack_lost_bytes == older.len);
    CHECK(((next.rack_flags | fresh.rack_flags) & TCP_SEG_LOST) == 0);
    CHECK((pcb.rack_state & TCP_RACK_RECOVERY) != 0);

    setClock(250);
    tcp_rack_on_ack(&pcb, 200, &no_sacks);
    pcb.lastack = 200;
    pcb.unacked = &fresh;
    tcp_rack_after_ack(&pcb, 0, &no_sacks);
    CHECK((pcb.rack_state & TCP_RACK_RETRANS_BOUND_VALID) == 0);
    CHECK(pcb.rack_lost_bytes == 0 && (fresh.rack_flags & TCP_SEG_LOST) == 0);
}

static void ackOfRetryConsumesUndoDecision(void)
{
    const uint32_t first  = UINT32_MAX - 49U;
    struct tcp_hdr header = {.seqno = lwip_htonl(first)};
    struct tcp_seg retry  = {
         .tcphdr = &header, .len = 100, .flags = TF_SEG_OPTS_TS, .rack_xmit_ms = 100, .rack_flags = TCP_SEG_SENT};
    struct tcp_pcb pcb = {.flags      = TF_SACK | TF_TIMESTAMP,
                          .lastack    = first,
                          .snd_nxt    = first + retry.len,
                          .unacked    = &retry,
                          .rack_state = TCP_RACK_RECOVERY};

    tcp_rack_on_transmit(&pcb, &retry, 200);
    CHECK((pcb.rack_state & TCP_RACK_UNDO_PENDING) != 0 && pcb.rack_undo_end_seq == pcb.snd_nxt);
    pcb.rack_ts_ecr = 200;
    pcb.rack_state |= TCP_RACK_ECR_VALID;
    setClock(300);
    tcp_rack_on_ack(&pcb, first + retry.len / 2U, &no_sacks);
    CHECK((pcb.rack_state & TCP_RACK_UNDO_PENDING) != 0);
    pcb.lastack = first + retry.len / 2U;
    tcp_rack_on_ack(&pcb, pcb.snd_nxt, &no_sacks);
    CHECK((pcb.rack_state & TCP_RACK_UNDO_PENDING) == 0);
    CHECK((pcb.rack_state & (TCP_RACK_RECOVERY | TCP_RACK_STAMPED)) == (TCP_RACK_RECOVERY | TCP_RACK_STAMPED));
}

/* The original of a retransmitted segment arrives: the echo predates the retransmission. */
static void spuriousRecoveryIsUndone(void)
{
    fixture_t     *f    = start(true);
    const uint32_t base = sendBurst(f);
    firstSample(f, base, 0);
    setClock(1000 + rtt_ms + 1);
    sackRange(f, base, 1, 2, 3, 0);
    setClock(1000 + rtt_ms + 2);
    ack(f, segStart(f, base, 3), 1000, NULL, 0);
    CHECK((f->pcb->rack_state & TCP_RACK_REORDERED) != 0);

    const tcpwnd_size_t cwnd     = f->pcb->cwnd;
    const tcpwnd_size_t ssthresh = f->pcb->ssthresh;
    const uint32_t      sack_time = 1000 + rtt_ms + 3;
    setClock(sack_time);
    f->outputs = 0;
    sackRange(f, base, 3, 4, 7, 0);
    CHECK(f->outputs == 0);
    setClock(sack_time + rtt_ms / 4);
    tcp_fasttmr();
    CHECK(dataRetransmissions(f, segStart(f, base, 3)) == 1 && (f->pcb->rack_state & TCP_RACK_RECOVERY));
    const uint32_t retransmitted_ts = f->sent[0].tsval;
    CHECK(retransmitted_ts == sack_time + rtt_ms / 4);
    CHECK((f->pcb->rack_state & TCP_RACK_UNDO_PENDING) != 0 && f->pcb->rack_retrans_stamp == retransmitted_ts);
    /* The late original fills the hole; the receiver echoes the original's older value. */
    setClock(retransmitted_ts + 1);
    ack(f, segStart(f, base, 7), 1000, NULL, 0);
    CHECK((f->pcb->rack_state & (TCP_RACK_RECOVERY | TCP_RACK_REORDERED)) == TCP_RACK_REORDERED);
    CHECK(f->pcb->cwnd >= cwnd && f->pcb->ssthresh == ssthresh);

    /* The first undo widens the original 25 ms window to 50 ms. */
    const uint32_t later_sack = retransmitted_ts + 2;
    setClock(later_sack);
    f->outputs = 0;
    sackRange(f, base, 7, 8, 11, 0);
    setClock(later_sack + rtt_ms / 4);
    tcp_fasttmr();
    CHECK(f->outputs == 0);
    setClock(later_sack + rtt_ms / 2);
    tcp_fasttmr();
    CHECK(dataRetransmissions(f, segStart(f, base, 7)) == 1);
    stop(f);
}

static void timestampUndoWidensShortReorderingWindow(void)
{
    fixture_t     *f    = startWithOptions(true, true, 2, TCP_CC_CLASSIC);
    const uint32_t base = sendBurst(f);
    setClock(1002);
    ack(f, segStart(f, base, 1), 1000, NULL, 0);
    CHECK(f->pcb->rack_min_rtt_ms == 2);

    sackRange(f, base, 1, 2, 3, 0);
    CHECK(dataRetransmissions(f, segStart(f, base, 1)) == 1);
    CHECK((f->pcb->rack_state & TCP_RACK_UNDO_PENDING) != 0);
    setClock(1003);
    ack(f, segStart(f, base, 3), 1000, NULL, 0);
    CHECK((f->pcb->rack_state & (TCP_RACK_RECOVERY | TCP_RACK_REORDERED)) == TCP_RACK_REORDERED);
    CHECK(f->pcb->rack_min_rtt_ms == 2 && f->pcb->rack_reo_steps == 2);

    /* A 4 ms delivery sample plus (2 ms * 2) / 4 gives a 5 ms loss deadline. */
    setClock(1004);
    f->outputs = 0;
    sackRange(f, base, 3, 4, 5, 0);
    CHECK(dataRetransmissions(f, segStart(f, base, 3)) == 0);
    setClock(1005);
    tcp_fasttmr();
    CHECK(dataRetransmissions(f, segStart(f, base, 3)) == 1);
    stop(f);
}

/* A SACK for the segment at snd_una without a cumulative ACK means the receiver dropped data it
   reported: resend the head instead of waiting for the retransmission timeout. */
static void renegingResendsTheHead(void)
{
    fixture_t     *f    = start(true);
    const uint32_t base = sendBurst(f);
    firstSample(f, base, 0);
    setClock(1000 + rtt_ms + 1);
    f->outputs = 0;
    sackRange(f, base, 1, 1, 4, 0);
    CHECK(dataRetransmissions(f, segStart(f, base, 1)) == 1);
    CHECK(f->pcb->rack_sacked_out == 0 && f->pcb->rack_sacked_bytes == 0);
    stop(f);
}

static void recordNextWake(ww_lwip_engine_t *engine, void *argument)
{
    uint32_t *delay = argument;
    CHECK(wwLwipEngineCurrent() == NULL);
    *delay = wwLwipEngineNextTimeout(engine);
}

/* Use the worker's wake callback and timeout entry point. Calling tcp_fasttmr()
 * directly would hide a probe delayed until the 250 ms TCP maintenance tick. */
static void engineWakesForTailProbe(uint8_t algorithm)
{
    fixture_t     *f     = startWithOptions(true, true, 10, algorithm);
    const uint32_t base  = sendSegments(f, 2);
    uint32_t       delay = 0;
    setClock(1010);
    ack(f, segStart(f, base, 1), 1000, NULL, 0);
    f->outputs = 0;
    wwLwipEngineSetWake(f->engine, recordNextWake, &delay);
    wwLwipEngineLeave(f->engine, f->previous);
    CHECK(delay == 20);
    setClock(1029);
    wwLwipEngineCheckTimeouts(f->engine);
    CHECK(f->outputs == 0 && delay == 1);
    setClock(1030);
    wwLwipEngineCheckTimeouts(f->engine);
    CHECK(f->outputs == 1 && dataRetransmissions(f, segStart(f, base, 1)) == 1);
    CHECK(delay > 1);
    wwLwipEngineSetWake(f->engine, NULL, NULL);
    CHECK(wwLwipEngineEnter(f->engine, &f->previous));
    stop(f);
}

static void engineWakesForPacedFin(uint8_t algorithm)
{
    const uint32_t     path_rtt = 20;
    fixture_t         *f        = startWithOptions(true, true, path_rtt, algorithm);
    struct tcp_cc_info info;
    CHECK(tcp_get_congestion_info(f->pcb, &info) == ERR_OK && info.algorithm == algorithm);

    /* Spend the initial burst, then queue one more segment and FIN at the same tick. */
    const unsigned burst = info.send_quantum / tcp_mss(f->pcb);
    CHECK(burst > 0);
    const uint32_t       base          = sendSegments(f, burst);
    const uint32_t       tail          = segStart(f, base, burst);
    static const uint8_t data[TCP_MSS] = {0};
    CHECK(tcp_write(f->pcb, data, (u16_t) f->seglen, TCP_WRITE_FLAG_COPY) == ERR_OK);
    CHECK(tcp_shutdown(f->pcb, 0, 1) == ERR_OK && f->outputs == burst);

    /* No intervening ACK or write can drive the paced send or its local retry. */
    uint32_t delay = 0;
    wwLwipEngineSetWake(f->engine, recordNextWake, &delay);
    wwLwipEngineLeave(f->engine, f->previous);
    CHECK(delay > 0 && delay < path_rtt);
    const uint32_t due    = 1000 + delay;
    delay                 = 0;
    f->refuse_next_output = true;
    setClock(due);
    wwLwipEngineCheckTimeouts(f->engine);
    CHECK(f->refused_seq == tail && f->outputs == burst && delay == 1);
    setClock(due + 1);
    wwLwipEngineCheckTimeouts(f->engine);
    CHECK(f->outputs == burst + 1 && f->sent[burst].seq == tail);
    CHECK(f->sent[burst].len == f->seglen && (f->sent[burst].flags & TCP_FIN));

    wwLwipEngineSetWake(f->engine, NULL, NULL);
    CHECK(wwLwipEngineEnter(f->engine, &f->previous));
    setClock(due + 1 + path_rtt);
    ack(f, tail + f->seglen + 1, f->sent[burst].tsval, NULL, 0);
    CHECK(f->pcb->state == FIN_WAIT_2 && tcp_get_congestion_info(f->pcb, &info) == ERR_OK);
    CHECK(info.delivered == (burst + 1) * f->seglen && info.in_flight == 0);
    stop(f);
}

/* No ACK at all for two smoothed RTTs: one probe of the highest segment, once. */
static void tailLossProbe(void)
{
    fixture_t     *f    = start(true);
    const uint32_t base = sendBurst(f);
    firstSample(f, base, 0);
    /* The remaining flight uses the whole congestion window. */
    f->pcb->cwnd = (tcpwnd_size_t) ((segments - 1) * f->seglen);
    setClock(1000 + rtt_ms + 2 * rtt_ms - 10);
    f->outputs = 0;
    tcp_fasttmr();
    CHECK(f->outputs == 0);
    setClock(1000 + rtt_ms + 2 * rtt_ms + 1);
    tcp_fasttmr();
    CHECK(dataRetransmissions(f, segStart(f, base, segments - 1)) == 1 && f->outputs == 1);
    CHECK(f->pcb->rack_probe_bytes == f->seglen);
    const uint32_t probe_ts = f->sent[0].tsval;
    setClock(probe_ts + rtt_ms);
    ack(f, segStart(f, base, 2), 1000, NULL, 0);
    CHECK((f->pcb->rack_state & TCP_RACK_PROBED) != 0);
    setClock(probe_ts + rtt_ms + 2 * f->pcb->rack_srtt_ms + 1);
    tcp_fasttmr();
    CHECK(f->outputs == 1);
    ack(f, segStart(f, base, segments), probe_ts, NULL, 0);
    CHECK((f->pcb->rack_state & TCP_RACK_PROBED) == 0);
    CHECK(f->pcb->rack_probe_bytes == 0);
    stop(f);
}

static uint32_t probeSingleTail(fixture_t *f, uint32_t base)
{
    firstSample(f, base, 1000);
    f->outputs                = 0;
    const uint32_t probe_time = 1000 + 3 * rtt_ms;
    setClock(probe_time);
    tcp_fasttmr();
    CHECK(f->outputs == 1 && f->sent[0].seq == segStart(f, base, 1));
    CHECK(f->pcb->rack_probe_bytes == f->seglen);
    return probe_time;
}

enum probe_feedback
{
    PROBE_NO_DUPLICATE,
    PROBE_ACK_PAST_END,
    PROBE_WINDOW_CHANGED,
    PROBE_DUPLICATE_ACK_AFTER_WINDOW_CHANGED,
    PROBE_DUPLICATE_ACK,
    PROBE_DUPLICATE_SACK
};

static void tailProbeCongestionResponse(enum probe_feedback feedback)
{
    fixture_t     *f         = start(true);
    const uint32_t base      = sendSegments(f, 2);
    const uint32_t probe_end = segStart(f, base, 2);
    const uint32_t probe_ts  = probeSingleTail(f, base);

    const tcpwnd_size_t threshold = f->pcb->ssthresh;
    if (feedback != PROBE_ACK_PAST_END)
    {
        setClock(probe_ts + rtt_ms);
        ack(f, probe_end, probe_ts, NULL, 0);
        CHECK(f->pcb->lastack == probe_end && f->pcb->rack_probe_bytes == 0);
        CHECK((f->pcb->rack_state & TCP_RACK_PROBE_UNRESOLVED) != 0 && f->pcb->ssthresh == threshold);
    }

    if (feedback == PROBE_WINDOW_CHANGED || feedback == PROBE_DUPLICATE_ACK_AFTER_WINDOW_CHANGED)
    {
        setClock(probe_ts + rtt_ms + 1);
        f->peer_window = 32000;
        ack(f, probe_end, 1000, NULL, 0);
        CHECK(f->pcb->snd_wnd == UINT16_MAX);
        CHECK((f->pcb->rack_state & TCP_RACK_PROBE_UNRESOLVED) != 0);
    }

    const bool duplicate_reported = feedback == PROBE_DUPLICATE_ACK || feedback == PROBE_DUPLICATE_SACK ||
                                    feedback == PROBE_DUPLICATE_ACK_AFTER_WINDOW_CHANGED;
    if (duplicate_reported)
    {
        const uint32_t duplicate[] = {segStart(f, base, 1), probe_end};
        const unsigned blocks      = feedback == PROBE_DUPLICATE_SACK ? 1U : 0U;
        setClock(probe_ts + rtt_ms + 2);
        ack(f, probe_end, 1000, blocks != 0 ? duplicate : NULL, blocks);
        CHECK((f->pcb->rack_state & TCP_RACK_PROBE_UNRESOLVED) == 0);
    }

    const tcpwnd_size_t previous_cwnd = f->pcb->cwnd;
    const uint32_t      later_send    = probe_ts + rtt_ms + 3;
    setClock(later_send);
    CHECK(sendSegments(f, 1) == probe_end);
    setClock(later_send + rtt_ms);
    ack(f, segStart(f, base, 3), later_send, NULL, 0);
    CHECK((f->pcb->rack_state & TCP_RACK_PROBE_UNRESOLVED) == 0);
    CHECK(f->pcb->rack_probe_bytes == 0);
    if (! duplicate_reported)
    {
        CHECK(f->pcb->ssthresh < threshold && f->pcb->cwnd < previous_cwnd);
    }
    else
    {
        CHECK(f->pcb->ssthresh == threshold && f->pcb->cwnd >= previous_cwnd);
    }
    const tcpwnd_size_t settled_threshold = f->pcb->ssthresh;
    setClock(later_send + rtt_ms + 1);
    CHECK(sendSegments(f, 1) == segStart(f, base, 3));
    setClock(later_send + 2 * rtt_ms + 1);
    ack(f, segStart(f, base, 4), later_send + rtt_ms + 1, NULL, 0);
    CHECK(f->pcb->ssthresh == settled_threshold);
    stop(f);
}

static void newDataRestartsProbeDeadline(void)
{
    fixture_t     *f    = start(true);
    const uint32_t base = sendSegments(f, 2);
    firstSample(f, base, 1000);
    const uint32_t new_send_time = 1000 + 3 * rtt_ms - 1;
    setClock(new_send_time);
    const uint32_t tail = sendSegments(f, 1);
    f->outputs          = 0;

    /* The previous ACK's deadline just passed, but the tail was sent 2 ms ago. */
    setClock(new_send_time + 2);
    tcp_fasttmr();
    CHECK(f->outputs == 0);
    setClock(new_send_time + 2 * rtt_ms - 1);
    tcp_fasttmr();
    CHECK(f->outputs == 0);
    setClock(new_send_time + 2 * rtt_ms);
    tcp_fasttmr();
    CHECK(f->outputs == 1 && dataRetransmissions(f, tail) == 1);
    stop(f);
}

static void probeNeedsFreshRttSample(bool timestamps)
{
    fixture_t     *f         = startWithOptions(true, timestamps, rtt_ms, TCP_CC_CLASSIC);
    const uint32_t base      = sendSegments(f, 2);
    const uint32_t probe_ts  = probeSingleTail(f, base);
    const uint32_t probe_end = segStart(f, base, 2);
    /* An old echo rejects the sample. Without timestamps, elapsed time can
       provide RACK timing evidence while leaving the delivered copy unknown. */
    const uint32_t delay = timestamps ? 1 : rtt_ms + 20;
    setClock(probe_ts + delay);
    ack(f, probe_end, 1000, NULL, 0);
    if (! timestamps)
    {
        CHECK(f->pcb->rack_rtt_ms == delay);
    }
    CHECK(f->pcb->rack_min_rtt_ms == rtt_ms && f->pcb->rack_srtt_ms == rtt_ms);
    CHECK((f->pcb->rack_state & TCP_RACK_PROBE_FRESH_RTT) == 0);
    /* Confirm both copies arrived so an unresolved probe cannot block the next test. */
    const uint32_t duplicate[] = {segStart(f, base, 1), probe_end};
    setClock(probe_ts + delay + 1);
    ack(f, probe_end, 1000, duplicate, 1);
    CHECK((f->pcb->rack_state & TCP_RACK_PROBE_UNRESOLVED) == 0);

    const uint32_t send_time = probe_ts + delay + 2;
    setClock(send_time);
    CHECK(sendSegments(f, 1) == probe_end);
    f->outputs = 0;
    setClock(send_time + 3 * rtt_ms);
    tcp_fasttmr();
    CHECK(f->outputs == 0);
    ack(f, segStart(f, base, 3), send_time, NULL, 0);
    CHECK(f->pcb->rack_srtt_ms > rtt_ms);

    /* A new sample makes a subsequent probe eligible. */
    const uint32_t new_send_time = send_time + 3 * rtt_ms + 1;
    setClock(new_send_time);
    const uint32_t tail = sendSegments(f, 1);
    f->outputs          = 0;
    setClock(new_send_time + 2 * f->pcb->rack_srtt_ms);
    tcp_fasttmr();
    CHECK(f->outputs == 1 && dataRetransmissions(f, tail) == 1);
    stop(f);
}

static void singleSegmentProbeFallsBackToRto(void)
{
    fixture_t     *f        = start(true);
    const uint32_t base     = sendBurst(f);
    const uint32_t tail_seq = segStart(f, base, segments - 1);
    const uint32_t ack_time = 1000 + rtt_ms;
    setClock(ack_time);
    ack(f, tail_seq, 1000, NULL, 0);
    CHECK(f->pcb->rack_srtt_ms == rtt_ms);
    CHECK(f->pcb->unacked != NULL && f->pcb->unacked->next == NULL);
    CHECK(f->pcb->unsent == NULL);

    /* Allow multiple fast ticks before the ordinary RTO expires. */
    const unsigned rto_ticks = 3;
    f->pcb->rto              = (s16_t) rto_ticks;
    setClock(ack_time + TCP_TMR_INTERVAL);
    tcp_tmr();
    CHECK(dataRetransmissions(f, tail_seq) == 1 && f->pcb->nrtx == 0);

    setClock(ack_time + 2 * TCP_TMR_INTERVAL);
    tcp_tmr();
    CHECK(dataRetransmissions(f, tail_seq) == 1 && f->pcb->nrtx == 0);

    for (unsigned tick = 3; tick <= 2 * rto_ticks + 1 && f->pcb->nrtx == 0; ++tick)
    {
        setClock(ack_time + tick * TCP_TMR_INTERVAL);
        tcp_tmr();
    }
    CHECK(f->pcb->nrtx == 1 && dataRetransmissions(f, tail_seq) == 2);
    CHECK((f->pcb->rack_state & (TCP_RACK_PROBED | TCP_RACK_PROBE_UNRESOLVED)) == 0);
    stop(f);
}

static void deliveryAtClockBoundary(void)
{
    const struct
    {
        uint32_t sent_at, acked_at, expected_rtt;
    } timings[] = {{0, 0, 1}, {UINT32_MAX - 9U, 0, 10}};
    for (unsigned i = 0; i < LWIP_ARRAYSIZE(timings); ++i)
    {
        fixture_t *f = start(true);
        setClock(timings[i].sent_at);
        const uint32_t base = sendSegments(f, 1);
        CHECK(f->sent[0].tsval == timings[i].sent_at);
        setClock(timings[i].acked_at);
        ack(f, segStart(f, base, 1), timings[i].sent_at, NULL, 0);
        CHECK(f->pcb->unacked == NULL && f->pcb->rack_min_rtt_ms == timings[i].expected_rtt);
        CHECK(f->pcb->rack_rtt_ms == timings[i].expected_rtt);
        stop(f);
    }
}

static void staleDeliveryMarkerDoesNotSurviveLongIdle(void)
{
    fixture_t     *f         = start(true);
    const uint32_t first     = sendSegments(f, 1);
    const uint32_t first_ack = 1000 + rtt_ms;
    firstSample(f, first, 1000);
    CHECK(f->pcb->unacked == NULL);

    const uint32_t later_send = first_ack + (UINT32_MAX / 2U + 1U);
    setClock(later_send);
    const uint32_t later = sendSegments(f, 4);
    f->outputs           = 0;
    setClock(later_send + 150);
    ack(f, segStart(f, later, 1), later_send, NULL, 0);
    CHECK(f->outputs == 0 && f->pcb->rack_lost_bytes == 0);
    CHECK(f->pcb->rack_xmit_ms == later_send && f->pcb->rack_end_seq == segStart(f, later, 1));
    stop(f);
}

/* Malformed options stop parsing; ranges above snd_nxt or below the cumulative ACK mark nothing. */
static void invalidSackIsIgnored(void)
{
    fixture_t     *f    = start(true);
    const uint32_t base = sendBurst(f);
    firstSample(f, base, 0);
    setClock(1000 + rtt_ms + 1);
    injectFull(f, TCP_ACK, segStart(f, base, 1), 0, NULL, 0, false, true, 9);
    injectFull(f, TCP_ACK, segStart(f, base, 1), 0, NULL, 0, false, true, 11);
    CHECK(f->pcb->rack_sacked_out == 0);
    const uint32_t beyond[2] = {f->pcb->snd_nxt, f->pcb->snd_nxt + 4U * f->pcb->mss};
    ack(f, segStart(f, base, 1), 0, beyond, 1);
    const uint32_t below[2] = {base, segStart(f, base, 1)};
    ack(f, segStart(f, base, 1), 0, below, 1);
    CHECK(f->pcb->rack_sacked_out == 0 && f->pcb->rack_sacked_bytes == 0);
    stop(f);
}

static void rejectedAckLeavesRecoveryIntact(void)
{
    fixture_t      *f    = start(true);
    struct tcp_pcb *pcb  = f->pcb;
    const uint32_t  base = sendBurst(f);
    firstSample(f, base, 0);
    pcb->cwnd = (tcpwnd_size_t) (segments * f->seglen);

    setClock(1000 + rtt_ms + 1);
    sackRange(f, base, 1, 4, 7, 0);
    CHECK(f->outputs == 1 && dataRetransmissions(f, segStart(f, base, 1)) == 1);
    CHECK((pcb->rack_state & (TCP_RACK_RECOVERY | TCP_RACK_STAMPED)) == (TCP_RACK_RECOVERY | TCP_RACK_STAMPED));
    CHECK(pcb->rack_sacked_out == 3 && pcb->rack_lost_bytes == 2 * f->seglen);

    const uint32_t       retry_ts = f->sent[0].tsval;
    const struct tcp_pcb before   = *pcb;
    f->outputs                    = 0;
    setClock(retry_ts + 1);
    /* A future cumulative ACK must not supply delivery or trigger timestamp undo. */
    ack(f, before.snd_nxt + 1U, retry_ts - 1U, NULL, 0);
    CHECK(f->outputs == 1 && f->sent[0].len == 0 && (f->sent[0].flags & TCP_ACK));
    CHECK(pcb->lastack == before.lastack && pcb->unacked == before.unacked);
    CHECK(pcb->rack_sacked_out == before.rack_sacked_out);
    CHECK(pcb->rack_sacked_bytes == before.rack_sacked_bytes);
    CHECK(pcb->rack_lost_bytes == before.rack_lost_bytes);
    CHECK(pcb->rack_progress_ms == before.rack_progress_ms && pcb->rack_fack == before.rack_fack);
    CHECK(pcb->rack_xmit_ms == before.rack_xmit_ms && pcb->rack_end_seq == before.rack_end_seq);
    CHECK(pcb->rack_rtt_ms == before.rack_rtt_ms && pcb->rack_srtt_ms == before.rack_srtt_ms);
    CHECK(pcb->rack_delivered == before.rack_delivered && pcb->rack_prr_delivered == before.rack_prr_delivered);
    CHECK(pcb->rack_prr_credit == before.rack_prr_credit && pcb->rack_prr_out == before.rack_prr_out);
    CHECK((pcb->rack_state & ~TCP_RACK_ECR_VALID) == (before.rack_state & ~TCP_RACK_ECR_VALID));
    CHECK(pcb->rack_reo_steps == before.rack_reo_steps);
    CHECK(pcb->cwnd == before.cwnd && pcb->ssthresh == before.ssthresh);
    CHECK(pcb->rtime == before.rtime && pcb->rto == before.rto && pcb->nrtx == before.nrtx);

    /* New SACK information with a stale cumulative ACK cannot change recovery. */
    const uint32_t fresh_sack[2] = {segStart(f, base, 7), segStart(f, base, 8)};
    f->outputs                   = 0;
    setClock(retry_ts + 2);
    ack(f, base, retry_ts, fresh_sack, 1);
    CHECK(f->outputs == 0 && pcb->lastack == before.lastack);
    CHECK(pcb->rack_sacked_out == before.rack_sacked_out);
    CHECK(pcb->rack_progress_ms == before.rack_progress_ms);
    CHECK(pcb->rack_prr_credit == before.rack_prr_credit);

    /* A repeated, in-range cumulative ACK with that same SACK still grants credit. */
    setClock(retry_ts + 3);
    ack(f, before.lastack, retry_ts, fresh_sack, 1);
    CHECK(pcb->lastack == before.lastack && pcb->rack_sacked_out == before.rack_sacked_out + 1);
    CHECK(pcb->rack_prr_delivered == before.rack_prr_delivered + f->seglen);
    CHECK(f->outputs == 1 && dataRetransmissions(f, segStart(f, base, 2)) == 1);
    stop(f);
}

/* Without SACK the classic third duplicate ACK still retransmits the head. */
static void withoutSackKeepsFastRetransmit(void)
{
    fixture_t     *f    = start(false);
    const uint32_t base = sendBurst(f);
    setClock(1000 + rtt_ms);
    ack(f, segStart(f, base, 1), 0, NULL, 0);
    f->outputs = 0;
    for (unsigned i = 0; i < 3; ++i)
    {
        setClock(1000 + rtt_ms + 1 + i);
        ack(f, segStart(f, base, 1), 0, NULL, 0);
    }
    tcp_output(f->pcb);
    CHECK(dataRetransmissions(f, segStart(f, base, 1)) == 1);
    stop(f);
}

int main(void)
{
    CHECK(LWIP_TCP_RACK == 1);
    wwLwipEngineSharedInit();
    testCaseSet("the first in-order delayed ACK establishes the forward ACK marker");
    firstDelayedAckDoesNotLearnReordering();
    testCaseSet("an older send updates the loss deadline when newly delivered");
    olderSendCanUpdateDeliveryRtt();
    testCaseSet("learned reordering is not loss after three SACKed segments");
    reorderingIsNotLoss();
    testCaseSet("two holes, one window reduction per recovery episode");
    twoHolesOneReduction();
    testCaseSet("ordinary recovery retries spend the available send credit");
    recoverySpendsAllowanceOnRetransmissions();
    testCaseSet("ordinary recovery retries wait for the peer window to reopen");
    recoveryWaitsForPeerWindow();
    testCaseSet("the timer marks a hole once the reordering window expired");
    timerMarksExpiredHole();
    testCaseSet("a delivered retry provides loss evidence for higher sequence data");
    lossScanUsesLatestSendTime();
    testCaseSet("a cumulative ACK of the whole retry consumes the undo decision once");
    ackOfRetryConsumesUndoDecision();
    testCaseSet("timestamp undo restores the congestion window and widens the reordering deadline");
    spuriousRecoveryIsUndone();
    testCaseSet("timestamp undo widens the loss deadline on a 2 ms path");
    timestampUndoWidensShortReorderingWindow();
    testCaseSet("reneging resends the head");
    renegingResendsTheHead();
    testCaseSet("the worker wakes for a 20 ms tail probe with classic TCP");
    engineWakesForTailProbe(TCP_CC_CLASSIC);
    testCaseSet("the worker wakes for a 20 ms tail probe with BBRv3");
    engineWakesForTailProbe(TCP_CC_BBR3);
    testCaseSet("the worker retries refused paced data and FIN with BBRv1");
    engineWakesForPacedFin(TCP_CC_BBR);
    testCaseSet("the worker retries refused paced data and FIN with BBRv3");
    engineWakesForPacedFin(TCP_CC_BBR3);
    testCaseSet("a tail loss probe after two smoothed RTTs, once");
    tailLossProbe();
    testCaseSet("an ACK past a repaired tail triggers one congestion response");
    tailProbeCongestionResponse(PROBE_NO_DUPLICATE);
    testCaseSet("the first ACK covering a probe can advance all the way past its endpoint");
    tailProbeCongestionResponse(PROBE_ACK_PAST_END);
    testCaseSet("a changed window keeps the tail probe congestion decision pending");
    tailProbeCongestionResponse(PROBE_WINDOW_CHANGED);
    testCaseSet("a duplicate ACK is identified by the preceding wire window");
    tailProbeCongestionResponse(PROBE_DUPLICATE_ACK_AFTER_WINDOW_CHANGED);
    testCaseSet("a pure duplicate ACK confirms both copies of a tail probe arrived");
    tailProbeCongestionResponse(PROBE_DUPLICATE_ACK);
    testCaseSet("a matching DSACK confirms both copies of a tail probe arrived");
    tailProbeCongestionResponse(PROBE_DUPLICATE_SACK);
    testCaseSet("successful new data output restarts the probe deadline");
    newDataRestartsProbeDeadline();
    testCaseSet("another tail probe requires a fresh RTT sample after the prior probe");
    probeNeedsFreshRttSample(true);
    testCaseSet("a timestamp-less retransmission gives RACK timing without authorizing a new probe");
    probeNeedsFreshRttSample(false);
    testCaseSet("a silent single-segment tail gets one probe before RTO");
    singleSegmentProbeFallsBackToRto();
    testCaseSet("TCP RTT measurements preserve zero and work across clock wrap");
    deliveryAtClockBoundary();
    testCaseSet("a flight after a long idle uses fresh send-order evidence");
    staleDeliveryMarkerDoesNotSurviveLongIdle();
    testCaseSet("malformed and out-of-range SACK blocks are ignored");
    invalidSackIsIgnored();
    testCaseSet("future and stale cumulative ACKs leave RACK recovery intact");
    rejectedAckLeavesRecoveryIntact();
    testCaseSet("peers without SACK keep three-duplicate-ACK fast retransmit");
    withoutSackKeepsFastRetransmit();
    wwLwipEngineSharedCleanup();
    puts("RACK replaces duplicate-ACK loss detection for SACK peers");
    return 0;
}
