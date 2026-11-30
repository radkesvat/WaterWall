#pragma once

/*
 * Time-based TCP loss detection for SACK peers (RACK, RFC 8985) with one congestion
 * response per recovery episode (RFC 6675 recovery point) and timestamp-based undo of
 * spurious recoveries (Eifel detection, RFC 3522).
 *
 * The lwIP sender otherwise treats three duplicate ACKs as loss, retransmits only the
 * head segment and halves cwnd again for every further hole. On reordering paths that
 * turns delivered-but-late segments into repeated window collapses. RACK marks a segment
 * lost only when a segment sent after it has been delivered and a reordering window has
 * elapsed, so reordering shorter than that window costs nothing.
 *
 * Hooks are inserted by tcp_rack_patch.cmake. Every hook is a no-op unless the
 * connection negotiated SACK; peers without SACK keep lwIP's classic fast retransmit.
 */

#include "lwip/opt.h"

#if LWIP_TCP && WW_LWIP_TCP_RACK

#include "lwip/arch.h"

struct tcp_pcb;
struct tcp_seg;

/* SACK option kind (RFC 2018). lwIP only names SACK-permitted. */
#define WW_TCP_OPT_SACK 5

/* tcp_seg.ww_rack_flags */
#define WW_TCP_SEG_SACKED  0x01U /* fully covered by a received SACK block */
#define WW_TCP_SEG_LOST    0x02U /* marked lost, waiting for retransmission */
#define WW_TCP_SEG_RETRANS 0x04U /* transmitted more than once */
#define WW_TCP_SEG_SENT    0x08U /* carries a valid transmit timestamp, including zero */

/* tcp_pcb.ww_rack_state */
#define WW_TCP_RACK_SAMPLED             0x01U  /* current flight has a valid delivery-order marker */
#define WW_TCP_RACK_REORDERED           0x02U  /* reordering observed on this connection */
#define WW_TCP_RACK_RECOVERY            0x04U  /* inside a loss-recovery episode */
#define WW_TCP_RACK_STAMPED             0x08U  /* first successful retransmission seen this recovery */
#define WW_TCP_RACK_ECR_VALID           0x10U  /* the ACK being processed carried a timestamp echo */
#define WW_TCP_RACK_FACK_VALID          0x20U  /* ww_rack_fack is valid */
#define WW_TCP_RACK_PROBED              0x40U  /* tail probe queued for output or in flight */
#define WW_TCP_RACK_UNDO_PENDING        0x80U  /* waiting for the ACK of the first recovery retry */
#define WW_TCP_RACK_PROBE_UNRESOLVED    0x100U /* a sent probe may have repaired a tail loss */
#define WW_TCP_RACK_PROBE_FRESH_RTT     0x200U /* an RTT sample was accepted since the last probe */
#define WW_TCP_RACK_RETRANS_BOUND_VALID 0x400U /* ww_rack_retransmit_high_seq is valid */
#define WW_TCP_RACK_ACK_WND_VALID       0x800U /* ww_rack_ack_wnd is valid */

/* Upper bound of the reordering-window multiplier after repeated spurious recoveries. */
#define WW_TCP_RACK_REO_STEPS_MAX 16U

/* Returns non-zero when RACK replaces duplicate-ACK loss detection for this pcb. */
int wwTcpRackActive(const struct tcp_pcb *pcb);
int wwTcpRackInRecovery(const struct tcp_pcb *pcb);

/* Before lwIP consumes an ACK: SACK scoreboard, RACK delivery state, spurious-recovery undo. */
void wwTcpRackOnAck(struct tcp_pcb *pcb, u32_t ackno);

/* After lwIP consumes an ACK: update recovery state, mark losses, and grant send credit. */
void wwTcpRackAfterAck(struct tcp_pcb *pcb, int duplicate_ack);

/* Successful TCP output: publish the send timestamp and charge recovery credit. */
void wwTcpRackOnTransmit(struct tcp_pcb *pcb, struct tcp_seg *seg, u32_t now);

/* Retransmission timeout: every outstanding segment is requeued, the scoreboard restarts. */
void wwTcpRackOnRto(struct tcp_pcb *pcb);
void wwTcpRackOnRtoCommit(struct tcp_pcb *pcb);

/* tcp_fasttmr(): loss detection when no ACK arrives. Returns non-zero for pending retries. */
int wwTcpRackOnTimer(struct tcp_pcb *pcb);

/* Pending recovery output and its candidates on the unacked queue. */
int wwTcpRackOutputPending(const struct tcp_pcb *pcb);
int wwTcpRackRetryPending(const struct tcp_pcb *pcb, const struct tcp_seg *seg);

/* Enforces the peer window and recovery credit. Only one tail probe may overcommit cwnd. */
int wwTcpRackSendable(const struct tcp_pcb *pcb, const struct tcp_seg *seg, u32_t wnd);

#define WW_TCP_RACK_SENDABLE(pcb, seg, wnd) wwTcpRackSendable((pcb), (seg), (wnd))

#else

#define wwTcpRackInRecovery(pcb)            0
#define WW_TCP_RACK_SENDABLE(pcb, seg, wnd) (lwip_ntohl((seg)->tcphdr->seqno) - (pcb)->lastack + (seg)->len <= (wnd))

#endif
