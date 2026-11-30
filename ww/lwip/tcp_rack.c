#include "tcp_rack.h"

#if LWIP_TCP && WW_LWIP_TCP_RACK

#include "lwip/def.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/sys.h"

#include <stdint.h>

/* RFC 8985 keeps the classic three-duplicate threshold only for the case where no
   reordering has been seen yet and loss evidence already exceeds it. */
#define WW_TCP_RACK_DUPTHRESH 3U

static inline s32_t rackTimeDiff(u32_t a, u32_t b)
{
    return (s32_t) (a - b);
}

static inline u32_t rackSegEnd(const struct tcp_seg *seg)
{
    return lwip_ntohl(seg->tcphdr->seqno) + TCP_TCPLEN(seg);
}

static inline int rackSentAfter(u32_t time, u32_t end, u32_t prior_time, u32_t prior_end)
{
    return rackTimeDiff(time, prior_time) > 0 || (time == prior_time && TCP_SEQ_GT(end, prior_end));
}

static inline int rackHas(const struct tcp_pcb *pcb, u16_t bit)
{
    return (pcb->ww_rack_state & bit) != 0;
}

static int rackProbePending(const struct tcp_pcb *pcb)
{
    return rackHas(pcb, WW_TCP_RACK_PROBED) && pcb->ww_rack_probe_bytes == 0;
}

static int rackIsPendingProbe(const struct tcp_pcb *pcb, const struct tcp_seg *seg)
{
    return rackProbePending(pcb) && rackSegEnd(seg) == pcb->ww_rack_probe_end_seq;
}

int wwTcpRackActive(const struct tcp_pcb *pcb)
{
    return (pcb->flags & TF_SACK) != 0;
}

int wwTcpRackInRecovery(const struct tcp_pcb *pcb)
{
    return rackHas(pcb, WW_TCP_RACK_RECOVERY);
}

struct rack_ack_delivery
{
    const struct tcp_seg *newest;
    u32_t                 now;
    u32_t                 fack_before;
    int                   fack_valid;
};

/* RFC 8985 6.2 steps 1-3 for one newly delivered (cumulatively ACKed or SACKed) segment. */
static void rackOnDelivered(struct tcp_pcb *pcb, const struct tcp_seg *seg, struct rack_ack_delivery *ack,
                            int cumulative)
{
    const u32_t end = rackSegEnd(seg);

    /* A never-retransmitted segment delivered below the highest delivered sequence was
       reordered, not lost. */
    if (ack->fack_valid && ! (seg->ww_rack_flags & WW_TCP_SEG_RETRANS) && TCP_SEQ_LT(end, ack->fack_before))
    {
        pcb->ww_rack_state |= WW_TCP_RACK_REORDERED;
    }
    if (! rackHas(pcb, WW_TCP_RACK_FACK_VALID) || TCP_SEQ_GT(end, pcb->ww_rack_fack))
    {
        pcb->ww_rack_fack = end;
        pcb->ww_rack_state |= WW_TCP_RACK_FACK_VALID;
    }

    const u32_t rtt = ack->now - seg->ww_rack_xmit_ms;
    if (seg->ww_rack_flags & WW_TCP_SEG_RETRANS)
    {
        /* Ambiguous sample. The timestamp echo identifies the segment that advanced the
           receiver's left edge (RFC 7323), so it only disambiguates a cumulative ACK: an echo
           older than the retransmission acknowledges the original. For a SACKed segment the
           echo belongs to a different segment; like Linux, rely on the minimum-RTT test:
           an RTT below it cannot belong to the retransmission. */
        if (cumulative && rackHas(pcb, WW_TCP_RACK_ECR_VALID) &&
            rackTimeDiff(pcb->ww_rack_ts_ecr, seg->ww_rack_xmit_ms) < 0)
        {
            return;
        }
        if (pcb->ww_rack_min_rtt_ms != 0 && rtt < pcb->ww_rack_min_rtt_ms)
        {
            return;
        }
    }
    else
    {
        /* A retransmission can inform RACK's loss timing without identifying
           which copy arrived. Only first transmissions supply probe RTT samples. */
        const u32_t sample = LWIP_MAX(rtt, 1U);
        if (pcb->ww_rack_min_rtt_ms == 0 || sample < pcb->ww_rack_min_rtt_ms)
        {
            pcb->ww_rack_min_rtt_ms = sample;
        }
        pcb->ww_rack_srtt_ms = pcb->ww_rack_srtt_ms == 0 ? sample : (7U * pcb->ww_rack_srtt_ms + sample) / 8U;
        pcb->ww_rack_state |= WW_TCP_RACK_PROBE_FRESH_RTT;
    }

    if (ack->newest == NULL ||
        rackSentAfter(seg->ww_rack_xmit_ms, end, ack->newest->ww_rack_xmit_ms, rackSegEnd(ack->newest)))
    {
        ack->newest = seg;
    }
}

/* RFC 6675 pipe: outstanding bytes minus those SACKed or marked lost and not yet resent. */
static u32_t rackPipe(const struct tcp_pcb *pcb)
{
    const u32_t flight = pcb->snd_nxt - pcb->lastack;
    const u32_t gone   = pcb->ww_rack_sacked_bytes + pcb->ww_rack_lost_bytes;
    return flight - LWIP_MIN(flight, gone) + pcb->ww_rack_probe_bytes;
}

/* RFC 3522 / RFC 8985 9.3: the recovery was spurious, restore the pre-recovery window and
   widen the reordering window for the rest of the connection. */
static void rackUndo(struct tcp_pcb *pcb)
{
    if (pcb->cwnd < pcb->ww_rack_undo_cwnd)
    {
        pcb->cwnd = pcb->ww_rack_undo_cwnd;
    }
    if (pcb->ssthresh < pcb->ww_rack_undo_ssthresh)
    {
        pcb->ssthresh = pcb->ww_rack_undo_ssthresh;
    }
    pcb->ww_rack_state &= (u16_t) ~(WW_TCP_RACK_RECOVERY | WW_TCP_RACK_STAMPED | WW_TCP_RACK_UNDO_PENDING);
    pcb->ww_rack_state |= WW_TCP_RACK_REORDERED;
    pcb->ww_rack_prr_credit = 0;
    pcb->ww_rack_reo_steps  = LWIP_MIN(LWIP_MAX(pcb->ww_rack_reo_steps, 1U) + 1U, WW_TCP_RACK_REO_STEPS_MAX);
}

void wwTcpRackOnAck(struct tcp_pcb *pcb, u32_t ackno)
{
    if (! wwTcpRackActive(pcb))
    {
        return;
    }
    struct rack_ack_delivery ack = {
        .now = sys_now(), .fack_before = pcb->ww_rack_fack, .fack_valid = rackHas(pcb, WW_TCP_RACK_FACK_VALID)};
    /* RFC 6937 DeliveredData: newly cumulatively ACKed plus newly SACKed bytes, without
       counting twice what was already SACKed. */
    u32_t delivered = TCP_SEQ_GT(ackno, pcb->lastack) ? ackno - pcb->lastack : 0;
    u32_t resacked  = 0;

    struct tcp_seg *seg = pcb->unacked;
    for (; seg != NULL && TCP_SEQ_LEQ(rackSegEnd(seg), ackno); seg = seg->next)
    {
        if (seg->ww_rack_flags & WW_TCP_SEG_SACKED)
        {
            if (pcb->ww_rack_sacked_out != 0)
            {
                --pcb->ww_rack_sacked_out;
            }
            pcb->ww_rack_sacked_bytes -= LWIP_MIN(pcb->ww_rack_sacked_bytes, (u32_t) TCP_TCPLEN(seg));
            resacked += TCP_TCPLEN(seg);
            continue;
        }
        if (seg->ww_rack_flags & WW_TCP_SEG_LOST)
        {
            pcb->ww_rack_lost_bytes -= LWIP_MIN(pcb->ww_rack_lost_bytes, (u32_t) TCP_TCPLEN(seg));
        }
        if (seg->ww_rack_flags & WW_TCP_SEG_SENT)
        {
            rackOnDelivered(pcb, seg, &ack, 1);
        }
    }

    for (u8_t i = 0; i < pcb->ww_rack_sack_count; ++i)
    {
        const u32_t left  = pcb->ww_rack_sack[2U * i];
        const u32_t right = pcb->ww_rack_sack[2U * i + 1U];
        if (! TCP_SEQ_GT(right, left) || ! TCP_SEQ_GT(right, ackno) || TCP_SEQ_GT(right, pcb->snd_nxt))
        {
            continue; /* empty, already cumulatively acknowledged, or beyond what was sent */
        }
        for (struct tcp_seg *s = seg; s != NULL; s = s->next)
        {
            const u32_t start = lwip_ntohl(s->tcphdr->seqno);
            if (TCP_SEQ_GEQ(start, right))
            {
                break;
            }
            if ((s->ww_rack_flags & WW_TCP_SEG_SACKED) || TCP_SEQ_LT(start, left) || TCP_SEQ_GT(rackSegEnd(s), right))
            {
                continue;
            }
            if (s->ww_rack_flags & WW_TCP_SEG_LOST)
            {
                pcb->ww_rack_lost_bytes -= LWIP_MIN(pcb->ww_rack_lost_bytes, (u32_t) TCP_TCPLEN(s));
            }
            s->ww_rack_flags |= WW_TCP_SEG_SACKED;
            s->ww_rack_flags &= (u8_t) ~WW_TCP_SEG_LOST;
            delivered += TCP_TCPLEN(s);
            if (pcb->ww_rack_sacked_out < 0xffffU)
            {
                ++pcb->ww_rack_sacked_out;
            }
            pcb->ww_rack_sacked_bytes += TCP_TCPLEN(s);
            if (s->ww_rack_flags & WW_TCP_SEG_SENT)
            {
                rackOnDelivered(pcb, s, &ack, 0);
            }
        }
    }
    pcb->ww_rack_delivered = delivered - LWIP_MIN(delivered, resacked);
    if (ack.newest != NULL)
    {
        const u32_t xmit_ms = ack.newest->ww_rack_xmit_ms;
        const u32_t end     = rackSegEnd(ack.newest);
        pcb->ww_rack_rtt_ms = LWIP_MAX(ack.now - xmit_ms, 1U);
        /* A late delivery refreshes RTT without moving the transmission-order marker back. */
        if (! rackHas(pcb, WW_TCP_RACK_SAMPLED) ||
            rackSentAfter(xmit_ms, end, pcb->ww_rack_xmit_ms, pcb->ww_rack_end_seq))
        {
            pcb->ww_rack_xmit_ms = xmit_ms;
            pcb->ww_rack_end_seq = end;
            pcb->ww_rack_state |= WW_TCP_RACK_SAMPLED;
        }
    }
    if (TCP_SEQ_GT(ackno, pcb->lastack))
    {
        pcb->ww_rack_progress_ms = ack.now;
        if (rackProbePending(pcb))
        {
            pcb->ww_rack_state &= (u16_t) ~WW_TCP_RACK_PROBED;
        }
    }

    if (rackHas(pcb, WW_TCP_RACK_UNDO_PENDING) && TCP_SEQ_GT(ackno, pcb->lastack) &&
        TCP_SEQ_GEQ(ackno, pcb->ww_rack_undo_end_seq))
    {
        /* The first ACK covering the retry settles the decision, even without an echo.
           Delivery accounting above leaves any other pending losses in place. */
        pcb->ww_rack_state &= (u16_t) ~WW_TCP_RACK_UNDO_PENDING;
        if (pcb->ww_rack_lost_bytes == 0 && rackHas(pcb, WW_TCP_RACK_ECR_VALID) &&
            rackTimeDiff(pcb->ww_rack_ts_ecr, pcb->ww_rack_retrans_stamp) < 0)
        {
            rackUndo(pcb);
        }
    }
}

/* RFC 8985 6.2 step 4. */
static u32_t rackReorderWindow(const struct tcp_pcb *pcb)
{
    if (! rackHas(pcb, WW_TCP_RACK_REORDERED) &&
        (rackHas(pcb, WW_TCP_RACK_RECOVERY) || pcb->ww_rack_sacked_out >= WW_TCP_RACK_DUPTHRESH))
    {
        return 0;
    }
    const u32_t    steps  = pcb->ww_rack_reo_steps != 0 ? pcb->ww_rack_reo_steps : 1U;
    const uint64_t window = (uint64_t) pcb->ww_rack_min_rtt_ms * steps / 4U;
    return (u32_t) LWIP_MIN(window, pcb->ww_rack_srtt_ms);
}

static tcpwnd_size_t rackReducedThreshold(const struct tcp_pcb *pcb)
{
    const u32_t half_window = LWIP_MIN(pcb->cwnd, pcb->snd_wnd) / 2U;
    return LWIP_MAX(half_window, 2U * pcb->mss);
}

/* Keep detected losses on unacked until delivery or the ordinary RTO requeue. */
static int rackDetectLoss(struct tcp_pcb *pcb)
{
    /* Unacked is in sequence order. Data beyond the delivery marker and the
       last retry's send edge was first sent after the marker's transmission. */
    u32_t scan_end = pcb->ww_rack_end_seq;
    if (scan_end - pcb->lastack > pcb->snd_nxt - pcb->lastack)
    {
        scan_end = pcb->lastack;
    }
    if (rackHas(pcb, WW_TCP_RACK_RETRANS_BOUND_VALID) && TCP_SEQ_GT(pcb->ww_rack_retransmit_high_seq, scan_end))
    {
        scan_end = pcb->ww_rack_retransmit_high_seq;
    }
    const u32_t now     = sys_now();
    const u32_t reo_wnd = rackReorderWindow(pcb);
    for (struct tcp_seg *seg = pcb->unacked; seg != NULL; seg = seg->next)
    {
        if (TCP_SEQ_GEQ(lwip_ntohl(seg->tcphdr->seqno), scan_end))
        {
            break;
        }
        if (! (seg->ww_rack_flags & WW_TCP_SEG_SENT) || (seg->ww_rack_flags & (WW_TCP_SEG_SACKED | WW_TCP_SEG_LOST)))
        {
            continue;
        }
        if (! rackSentAfter(pcb->ww_rack_xmit_ms, pcb->ww_rack_end_seq, seg->ww_rack_xmit_ms, rackSegEnd(seg)))
        {
            continue;
        }
        if (rackTimeDiff(now, seg->ww_rack_xmit_ms + pcb->ww_rack_rtt_ms + reo_wnd) >= 0)
        {
            seg->ww_rack_flags |= WW_TCP_SEG_LOST;
            pcb->ww_rack_lost_bytes += TCP_TCPLEN(seg);
        }
    }
    if (pcb->ww_rack_lost_bytes == 0 || rackHas(pcb, WW_TCP_RACK_RECOVERY))
    {
        return 0;
    }

    /* One congestion response per episode, ending when everything outstanding at its
       start is acknowledged (RFC 6675 RecoveryPoint). */
    pcb->ww_rack_undo_cwnd     = pcb->cwnd;
    pcb->ww_rack_undo_ssthresh = pcb->ssthresh;
    pcb->ww_rack_recover       = pcb->snd_nxt;
    pcb->ssthresh              = rackReducedThreshold(pcb);
    pcb->ww_rack_recover_fs    = LWIP_MAX(pcb->snd_nxt - pcb->lastack, 1U);
    pcb->ww_rack_prr_delivered = 0;
    pcb->ww_rack_prr_out       = 0;
    pcb->ww_rack_state |= WW_TCP_RACK_RECOVERY;
    pcb->ww_rack_state &= (u16_t) ~(WW_TCP_RACK_STAMPED | WW_TCP_RACK_UNDO_PENDING | WW_TCP_RACK_PROBE_UNRESOLVED);
    if (rackProbePending(pcb))
    {
        pcb->ww_rack_state &= (u16_t) ~WW_TCP_RACK_PROBED;
    }
    return 1;
}

/* RFC 2018 8 / RFC 6675 5.1: a receiver may discard data it already SACKed (lwIP's own
   out-of-order trim does). When the cumulative ACK stops at a segment believed SACKed, the
   scoreboard no longer reflects the receiver: forget all SACK marks and resend that segment
   instead of waiting for the retransmission timeout. */
static void rackCheckReneging(struct tcp_pcb *pcb)
{
    struct tcp_seg *head = pcb->unacked;
    if (head == NULL || ! (head->ww_rack_flags & WW_TCP_SEG_SACKED) || lwip_ntohl(head->tcphdr->seqno) != pcb->lastack)
    {
        return;
    }
    for (struct tcp_seg *seg = head; seg != NULL; seg = seg->next)
    {
        seg->ww_rack_flags &= (u8_t) ~WW_TCP_SEG_SACKED;
    }
    pcb->ww_rack_sacked_out   = 0;
    pcb->ww_rack_sacked_bytes = 0;
    if (! (head->ww_rack_flags & WW_TCP_SEG_LOST))
    {
        head->ww_rack_flags |= WW_TCP_SEG_LOST;
        pcb->ww_rack_lost_bytes += TCP_TCPLEN(head);
    }
}

static void rackUpdateRecoveryWindow(struct tcp_pcb *pcb, int entered)
{
    const u32_t pipe = rackPipe(pcb);
    /* PRR grants credit on delivery. A recovery entry gets enough for the first retry,
       including when the reordering timer fires without a new ACK. */
    if (entered || pcb->ww_rack_delivered != 0)
    {
        pcb->ww_rack_prr_delivered += pcb->ww_rack_delivered;
        int64_t sndcnt;
        if (pipe > pcb->ssthresh)
        {
            const uint64_t target =
                ((uint64_t) pcb->ww_rack_prr_delivered * pcb->ssthresh + pcb->ww_rack_recover_fs - 1U) /
                pcb->ww_rack_recover_fs;
            sndcnt = (int64_t) target - pcb->ww_rack_prr_out;
        }
        else
        {
            const int64_t owed  = (int64_t) pcb->ww_rack_prr_delivered - (int64_t) pcb->ww_rack_prr_out;
            const int64_t limit = LWIP_MAX(owed, (int64_t) pcb->ww_rack_delivered) + pcb->mss;
            sndcnt              = LWIP_MIN((int64_t) (pcb->ssthresh - pipe), limit);
        }
        pcb->ww_rack_prr_credit = (u32_t) LWIP_MAX(sndcnt, pcb->ww_rack_prr_out == 0 ? pcb->mss : 0);
    }
    pcb->cwnd = (tcpwnd_size_t) (pipe + pcb->ww_rack_prr_credit);
}

/* RFC 8985 7.4.2: a covering ACK retires the extra copy from pipe. Keep the
   congestion decision until there is evidence of duplicate delivery or loss. */
static int rackSettleProbe(struct tcp_pcb *pcb, int duplicate_ack)
{
    if (! rackHas(pcb, WW_TCP_RACK_PROBED | WW_TCP_RACK_PROBE_UNRESOLVED) ||
        TCP_SEQ_LT(pcb->lastack, pcb->ww_rack_probe_end_seq))
    {
        return 0;
    }
    pcb->ww_rack_state &= (u16_t) ~WW_TCP_RACK_PROBED;
    pcb->ww_rack_probe_bytes = 0;
    if (! rackHas(pcb, WW_TCP_RACK_PROBE_UNRESOLVED))
    {
        return 0;
    }

    /* In a DSACK the first block can describe bytes below the cumulative ACK. */
    const u32_t left  = pcb->ww_rack_sack[0];
    const u32_t right = pcb->ww_rack_sack[1];
    const int   dsack = pcb->ww_rack_sack_count != 0 && TCP_SEQ_LT(left, right) && TCP_SEQ_LEQ(right, pcb->lastack) &&
                      TCP_SEQ_LEQ(left, pcb->ww_rack_probe_start_seq) && TCP_SEQ_GEQ(right, pcb->ww_rack_probe_end_seq);
    const int advanced        = TCP_SEQ_GT(pcb->lastack, pcb->ww_rack_probe_end_seq);
    const int delivered_twice = dsack || (! advanced && duplicate_ack && pcb->ww_rack_sack_count == 0);
    if (delivered_twice || advanced)
    {
        pcb->ww_rack_state &= (u16_t) ~WW_TCP_RACK_PROBE_UNRESOLVED;
    }
    return advanced && ! delivered_twice;
}

void wwTcpRackAfterAck(struct tcp_pcb *pcb, int duplicate_ack)
{
    if (! wwTcpRackActive(pcb))
    {
        return;
    }
    const int probe_repaired_loss = rackSettleProbe(pcb, duplicate_ack);
    const int was_recovering      = wwTcpRackInRecovery(pcb);
    if (was_recovering && TCP_SEQ_GEQ(pcb->lastack, pcb->ww_rack_recover))
    {
        pcb->ww_rack_state &= (u16_t) ~(WW_TCP_RACK_RECOVERY | WW_TCP_RACK_STAMPED | WW_TCP_RACK_UNDO_PENDING);
        pcb->ww_rack_prr_credit = 0;
        pcb->cwnd               = pcb->ssthresh;
    }
    rackCheckReneging(pcb);
    if (rackHas(pcb, WW_TCP_RACK_RETRANS_BOUND_VALID) && TCP_SEQ_GEQ(pcb->lastack, pcb->ww_rack_retransmit_high_seq))
    {
        pcb->ww_rack_state &= (u16_t) ~WW_TCP_RACK_RETRANS_BOUND_VALID;
    }
    const int entered = rackHas(pcb, WW_TCP_RACK_SAMPLED) && rackDetectLoss(pcb);
    if (wwTcpRackInRecovery(pcb))
    {
        rackUpdateRecoveryWindow(pcb, entered);
    }
    else if (probe_repaired_loss && ! was_recovering)
    {
        pcb->ssthresh    = rackReducedThreshold(pcb);
        pcb->cwnd        = pcb->ssthresh;
        pcb->bytes_acked = 0;
    }
    if (pcb->lastack == pcb->snd_nxt && pcb->unacked == NULL)
    {
        /* A 32-bit send-order comparison is only meaningful within half a clock wrap. */
        pcb->ww_rack_state &= (u16_t) ~WW_TCP_RACK_SAMPLED;
    }
    pcb->ww_rack_delivered = 0;
}

/* RFC 8985 7: when a whole tail is lost no later segment is delivered and RACK has nothing to
   compare against. After a probe timeout of two smoothed RTTs without a new send or ACK,
   resend the highest outstanding segment once; the ACK it elicits (with SACK) lets RACK repair
   the tail instead of waiting for the retransmission timeout. */
static int rackTailLossProbe(struct tcp_pcb *pcb)
{
    if (rackHas(pcb, WW_TCP_RACK_PROBED | WW_TCP_RACK_RECOVERY | WW_TCP_RACK_PROBE_UNRESOLVED) ||
        ! rackHas(pcb, WW_TCP_RACK_PROBE_FRESH_RTT) || pcb->ww_rack_sacked_out != 0 || (pcb->flags & TF_RTO) ||
        pcb->nrtx != 0 || pcb->snd_wnd == 0)
    {
        return 0;
    }
    const u32_t pto = LWIP_MAX(2U * pcb->ww_rack_srtt_ms, 10U);
    if (rackTimeDiff(sys_now(), pcb->ww_rack_progress_ms + pto) < 0)
    {
        return 0;
    }
    struct tcp_seg *last = pcb->unacked;
    while (last->next != NULL)
    {
        last = last->next;
    }
    const u32_t end = rackSegEnd(last);
    if (last->p->ref != 1 || end - pcb->lastack > pcb->snd_wnd)
    {
        return 0;
    }
    pcb->ww_rack_probe_start_seq = lwip_ntohl(last->tcphdr->seqno);
    pcb->ww_rack_probe_end_seq   = end;
    pcb->ww_rack_state |= WW_TCP_RACK_PROBED;
    return 1;
}

int wwTcpRackOnTimer(struct tcp_pcb *pcb)
{
    /* RFC 8985 6.3 reordering timer, at tcp_fasttmr granularity: when ACKs stop, a hole whose
       reordering window expired after the last ACK is still detected without waiting for the
       retransmission timeout. */
    if (! wwTcpRackActive(pcb) || pcb->unacked == NULL)
    {
        return 0;
    }
    rackCheckReneging(pcb);
    if (rackHas(pcb, WW_TCP_RACK_SAMPLED) &&
        (pcb->ww_rack_sacked_out != 0 || pcb->ww_rack_lost_bytes != 0 || wwTcpRackInRecovery(pcb)) &&
        rackDetectLoss(pcb))
    {
        rackUpdateRecoveryWindow(pcb, 1);
    }
    return wwTcpRackOutputPending(pcb) || rackTailLossProbe(pcb);
}

int wwTcpRackOutputPending(const struct tcp_pcb *pcb)
{
    return pcb->ww_rack_lost_bytes != 0 || rackProbePending(pcb);
}

int wwTcpRackRetryPending(const struct tcp_pcb *pcb, const struct tcp_seg *seg)
{
    return ! (seg->ww_rack_flags & WW_TCP_SEG_SACKED) &&
           ((seg->ww_rack_flags & WW_TCP_SEG_LOST) || rackIsPendingProbe(pcb, seg));
}

int wwTcpRackSendable(const struct tcp_pcb *pcb, const struct tcp_seg *seg, u32_t wnd)
{
    if (! wwTcpRackActive(pcb) || (pcb->ww_rack_sacked_bytes == 0 && pcb->ww_rack_lost_bytes == 0 &&
                                   ! (pcb->ww_rack_state & (WW_TCP_RACK_RECOVERY | WW_TCP_RACK_PROBED))))
    {
        return lwip_ntohl(seg->tcphdr->seqno) - pcb->lastack + seg->len <= wnd;
    }
    if (rackSegEnd(seg) - pcb->lastack > pcb->snd_wnd)
    {
        return 0;
    }
    if (rackIsPendingProbe(pcb, seg))
    {
        return 1;
    }
    if (rackHas(pcb, WW_TCP_RACK_RECOVERY))
    {
        return TCP_TCPLEN(seg) <= pcb->ww_rack_prr_credit;
    }
    return rackPipe(pcb) + TCP_TCPLEN(seg) <= pcb->cwnd;
}

void wwTcpRackOnTransmit(struct tcp_pcb *pcb, struct tcp_seg *seg, u32_t now)
{
    const u32_t length      = TCP_TCPLEN(seg);
    const int   sent_before = (seg->ww_rack_flags & WW_TCP_SEG_SENT) != 0;
    if (length != 0 && wwTcpRackActive(pcb) && TCP_SEQ_LT(rackSegEnd(seg), pcb->snd_nxt))
    {
        /* The output hook runs before snd_nxt advances. A split retry can have
           a fresh segment descriptor, so use sequence space to find overlap. */
        pcb->ww_rack_retransmit_high_seq = pcb->snd_nxt;
        pcb->ww_rack_state |= WW_TCP_RACK_RETRANS_BOUND_VALID;
    }
    if (length != 0 && ! sent_before)
    {
        pcb->ww_rack_progress_ms = now;
    }
    if (length != 0 && sent_before)
    {
        if (rackHas(pcb, WW_TCP_RACK_RECOVERY))
        {
            const u32_t end = rackSegEnd(seg);
            if (! rackHas(pcb, WW_TCP_RACK_STAMPED) && (pcb->flags & TF_TIMESTAMP) && (seg->flags & TF_SEG_OPTS_TS) &&
                ! (seg->ww_rack_flags & WW_TCP_SEG_RETRANS) && seg == pcb->unacked &&
                TCP_SEQ_BETWEEN(pcb->lastack, lwip_ntohl(seg->tcphdr->seqno), end - 1U))
            {
                /* RFC 3522: only the first retry of the oldest outstanding data can support undo. */
                pcb->ww_rack_retrans_stamp = now;
                pcb->ww_rack_undo_end_seq  = end;
                pcb->ww_rack_state |= WW_TCP_RACK_UNDO_PENDING;
            }
            else
            {
                pcb->ww_rack_state &= (u16_t) ~WW_TCP_RACK_UNDO_PENDING;
            }
            pcb->ww_rack_state |= WW_TCP_RACK_STAMPED;
        }
        seg->ww_rack_flags |= WW_TCP_SEG_RETRANS;
    }
    if (seg->ww_rack_flags & WW_TCP_SEG_LOST)
    {
        pcb->ww_rack_lost_bytes -= LWIP_MIN(pcb->ww_rack_lost_bytes, length);
    }
    if (rackIsPendingProbe(pcb, seg))
    {
        /* The original is already represented in pipe. Account for the probe copy. */
        pcb->ww_rack_probe_bytes = length;
        pcb->ww_rack_state &= (u16_t) ~WW_TCP_RACK_PROBE_FRESH_RTT;
        pcb->ww_rack_state |= WW_TCP_RACK_PROBE_UNRESOLVED;
    }
    if (rackHas(pcb, WW_TCP_RACK_RECOVERY))
    {
        pcb->ww_rack_prr_out += length;
        pcb->ww_rack_prr_credit -= LWIP_MIN(pcb->ww_rack_prr_credit, length);
    }
    seg->ww_rack_flags &= (u8_t) ~WW_TCP_SEG_LOST;
    seg->ww_rack_flags |= WW_TCP_SEG_SENT;
    seg->ww_rack_xmit_ms = now;
}

void wwTcpRackOnRto(struct tcp_pcb *pcb)
{
    for (struct tcp_seg *seg = pcb->unacked; seg != NULL; seg = seg->next)
    {
        seg->ww_rack_flags &= (u8_t) ~(WW_TCP_SEG_SACKED | WW_TCP_SEG_LOST);
    }
    pcb->ww_rack_sacked_out   = 0;
    pcb->ww_rack_sacked_bytes = 0;
    pcb->ww_rack_lost_bytes   = 0;
    pcb->ww_rack_prr_credit   = 0;
    pcb->ww_rack_state &= (u16_t) ~(WW_TCP_RACK_RECOVERY | WW_TCP_RACK_STAMPED | WW_TCP_RACK_UNDO_PENDING);
}

void wwTcpRackOnRtoCommit(struct tcp_pcb *pcb)
{
    pcb->ww_rack_state &= (u16_t) ~(WW_TCP_RACK_PROBED | WW_TCP_RACK_PROBE_UNRESOLVED);
    pcb->ww_rack_probe_bytes = 0;
}

#endif /* LWIP_TCP && WW_LWIP_TCP_RACK */
