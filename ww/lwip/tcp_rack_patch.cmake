# Time-based loss detection for SACK peers (ww/lwip/tcp_rack.c, RFC 8985) in place of the
# three-duplicate-ACK rule, one congestion response per recovery episode, and timestamp
# undo of spurious recoveries. Applied after every other lwIP recipe, so the anchors below
# are the already-patched text. Connections without SACK keep lwIP's classic behavior.
function(ww_apply_lwip_tcp_rack_patch lwip_dir)
    # Per-pcb RACK state and the SACK blocks/timestamp echo of the ACK being processed.
    ww_lwip_replace_once("${lwip_dir}/src/include/lwip/tcp.h"
[=[  u8_t dupacks;]=]
[=[  u8_t dupacks;
#if WW_LWIP_TCP_RACK
  /* ww/lwip/tcp_rack.c */
  u32_t ww_rack_xmit_ms;       /* transmit time of the latest-sent delivered segment */
  u32_t ww_rack_end_seq;       /* its end sequence */
  u32_t ww_rack_retransmit_high_seq; /* snd_nxt at the last send below the send edge */
  u32_t ww_rack_rtt_ms;        /* newest eligible RTT sample from the latest sampling ACK */
  u32_t ww_rack_fack;          /* highest delivered end sequence */
  u32_t ww_rack_min_rtt_ms;
  u32_t ww_rack_srtt_ms;
  u32_t ww_rack_recover;       /* snd_nxt when the recovery episode started */
  u32_t ww_rack_retrans_stamp; /* wire timestamp of the RACK undo candidate */
  u32_t ww_rack_undo_end_seq;  /* end sequence of that retransmission */
  u32_t ww_rack_ts_ecr;        /* timestamp echo of the ACK being processed */
  u32_t ww_rack_sack[8];       /* SACK blocks of the ACK being processed (left, right) */
  tcpwnd_size_t ww_rack_undo_cwnd;
  tcpwnd_size_t ww_rack_undo_ssthresh;
  u32_t ww_rack_sacked_bytes; /* bytes of SACKed segments still above snd_una */
  u32_t ww_rack_lost_bytes;    /* bytes marked lost and not yet retransmitted */
  u32_t ww_rack_delivered;     /* RFC 6937 DeliveredData of the ACK being processed */
  u32_t ww_rack_prr_delivered; /* bytes delivered since recovery started */
  u32_t ww_rack_prr_out;       /* bytes sent since recovery started */
  u32_t ww_rack_prr_credit;    /* remaining recovery send allowance */
  u32_t ww_rack_recover_fs;    /* flight size when recovery started */
  u32_t ww_rack_progress_ms;   /* last new send or cumulative ACK, probe timeout base */
  u32_t ww_rack_probe_start_seq; /* start sequence of the tail loss probe */
  u32_t ww_rack_probe_end_seq; /* end sequence of the tail loss probe */
  u32_t ww_rack_probe_bytes;   /* extra probe bytes in flight after successful output */
  u16_t ww_rack_sacked_out;
  u16_t ww_rack_state;
  u16_t ww_rack_ack_wnd;       /* header window from the last admitted ACK */
  u8_t ww_rack_sack_count;
  u8_t ww_rack_reo_steps;
#endif]=])

    # Per-segment transmit time and scoreboard flags.
    ww_lwip_replace_once("${lwip_dir}/src/include/lwip/priv/tcp_priv.h"
[=[  struct tcp_hdr *tcphdr;  /* the TCP header */
};]=]
[=[  struct tcp_hdr *tcphdr;  /* the TCP header */
#if WW_LWIP_TCP_RACK
  u32_t ww_rack_xmit_ms;   /* last transmit time (sys_now), valid with WW_TCP_SEG_SENT */
  u8_t  ww_rack_flags;     /* WW_TCP_SEG_* */
#endif
};]=])

    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_in.c"
[=[#include "lwip/priv/tcp_priv.h"]=]
[=[#include "lwip/priv/tcp_priv.h"
#include "tcp_rack.h"
#if WW_LWIP_TCP_RACK
#define WW_TCP_RACK_CLASSIC_DUPACKS (!ww_rack)
#else
#define WW_TCP_RACK_CLASSIC_DUPACKS 1
#endif]=])

    # Option state belongs to one segment; clear it before parsing.
    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_in.c"
[=[  LWIP_ASSERT("tcp_parseopt: invalid pcb", pcb != NULL);
]=]
[=[  LWIP_ASSERT("tcp_parseopt: invalid pcb", pcb != NULL);
#if WW_LWIP_TCP_RACK
  pcb->ww_rack_sack_count = 0;
  pcb->ww_rack_state &= (u16_t)~WW_TCP_RACK_ECR_VALID;
#endif
]=])

    # Use timestamp echoes only on connections that negotiated timestamps.
    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_in.c"
[=[          /* Advance to next option (6 bytes already read) */
          ww_ctx_tcp_optidx += LWIP_TCP_OPT_LEN_TS - 6;]=]
[=[#if WW_LWIP_TCP_RACK
          {
            u32_t tsecr = (u32_t)tcp_get_next_optbyte() << 24;
            tsecr |= (u32_t)tcp_get_next_optbyte() << 16;
            tsecr |= (u32_t)tcp_get_next_optbyte() << 8;
            tsecr |= (u32_t)tcp_get_next_optbyte();
            if ((ww_ctx_flags & TCP_ACK) && (pcb->flags & TF_TIMESTAMP)) {
              pcb->ww_rack_ts_ecr = tsecr;
              pcb->ww_rack_state |= WW_TCP_RACK_ECR_VALID;
            }
          }
#else
          /* Advance to next option (6 bytes already read) */
          ww_ctx_tcp_optidx += LWIP_TCP_OPT_LEN_TS - 6;
#endif]=])

    # Received SACK blocks. A malformed option stops parsing like the other options.
    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_in.c"
[=[#endif /* LWIP_TCP_SACK_OUT */
        default:
          LWIP_DEBUGF(TCP_INPUT_DEBUG, ("tcp_parseopt: other\n"));]=]
[=[#endif /* LWIP_TCP_SACK_OUT */
#if WW_LWIP_TCP_RACK
        case WW_TCP_OPT_SACK:
          data = tcp_get_next_optbyte();
          if (data < 10 || ((data - 2) % 8) != 0 || (ww_ctx_tcp_optidx - 2 + data) > ww_ctx_tcphdr_optlen) {
            LWIP_DEBUGF(TCP_INPUT_DEBUG, ("tcp_parseopt: bad SACK length\n"));
            return;
          }
          {
            const u8_t blocks = (u8_t)((data - 2) / 8);
            u8_t block;
            for (block = 0; block < blocks; ++block) {
              u32_t edge[2];
              u8_t side;
              for (side = 0; side < 2; ++side) {
                edge[side] = (u32_t)tcp_get_next_optbyte() << 24;
                edge[side] |= (u32_t)tcp_get_next_optbyte() << 16;
                edge[side] |= (u32_t)tcp_get_next_optbyte() << 8;
                edge[side] |= (u32_t)tcp_get_next_optbyte();
              }
              if (pcb->ww_rack_sack_count < 4) {
                pcb->ww_rack_sack[2 * pcb->ww_rack_sack_count] = edge[0];
                pcb->ww_rack_sack[2 * pcb->ww_rack_sack_count + 1] = edge[1];
                ++pcb->ww_rack_sack_count;
              }
            }
          }
          break;
#endif /* WW_LWIP_TCP_RACK */
        default:
          LWIP_DEBUGF(TCP_INPUT_DEBUG, ("tcp_parseopt: other\n"));]=])

    # Admit repeated and advancing ACKs before lwIP changes lastack or frees segments.
    # Save the verdict for both RACK hooks, independently of SACK negotiation.
    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_in.c"
[=[    /* (From Stevens TCP/IP Illustrated Vol II, p970.) Its only a]=]
[=[#if WW_LWIP_TCP_RACK
    const int ww_rack = wwTcpRackActive(pcb);
    const int ww_rack_ack = ww_rack && TCP_SEQ_BETWEEN(ww_ctx_ackno, pcb->lastack, pcb->snd_nxt);
    int ww_rack_dup_ack = 0;
    if (ww_rack_ack) {
      /* The wire advertisement can change even when lwIP keeps its send window. */
      ww_rack_dup_ack = (pcb->ww_rack_state & WW_TCP_RACK_ACK_WND_VALID) &&
          ww_ctx_ackno == pcb->lastack && ww_ctx_tcplen == 0 &&
          ww_ctx_tcphdr->wnd == pcb->ww_rack_ack_wnd;
      pcb->ww_rack_ack_wnd = ww_ctx_tcphdr->wnd;
      pcb->ww_rack_state |= WW_TCP_RACK_ACK_WND_VALID;
      wwTcpRackOnAck(pcb, ww_ctx_ackno);
    }
#endif
    /* (From Stevens TCP/IP Illustrated Vol II, p970.) Its only a]=])

    # With RACK, duplicate ACKs neither inflate cwnd nor trigger retransmission.
    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_in.c"
[=[              if (pcb->dupacks > 3) {
                /* Inflate the congestion window */
                TCP_WND_INC(pcb->cwnd, pcb->mss);
              }
              if (pcb->dupacks >= 3) {]=]
[=[              if (pcb->dupacks > 3 && WW_TCP_RACK_CLASSIC_DUPACKS) {
                /* Inflate the congestion window */
                TCP_WND_INC(pcb->cwnd, pcb->mss);
              }
              if (pcb->dupacks >= 3 && WW_TCP_RACK_CLASSIC_DUPACKS) {]=])

    # No window growth from partial ACKs inside a recovery episode.
    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_in.c"
[=[      if (pcb->state >= ESTABLISHED) {
        if (pcb->cwnd < pcb->ssthresh) {]=]
[=[      if (pcb->state >= ESTABLISHED && !wwTcpRackInRecovery(pcb)) {
        if (pcb->cwnd < pcb->ssthresh) {]=])

    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_in.c"
[=[    LWIP_DEBUGF(TCP_RTO_DEBUG, ("tcp_receive: pcb->rttest %"U32_F" rtseq %"U32_F" ww_ctx_ackno %"U32_F"\n",]=]
[=[#if WW_LWIP_TCP_RACK
    if (ww_rack_ack) {
      wwTcpRackAfterAck(pcb, ww_rack_dup_ack);
    }
#endif
    LWIP_DEBUGF(TCP_RTO_DEBUG, ("tcp_receive: pcb->rttest %"U32_F" rtseq %"U32_F" ww_ctx_ackno %"U32_F"\n",]=])

    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_out.c"
[=[#include "lwip/priv/tcp_priv.h"]=]
[=[#include "lwip/priv/tcp_priv.h"
#include "tcp_rack.h"]=])

    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_out.c"
[=[  seg->flags = optflags;
  seg->next = NULL;]=]
[=[  seg->flags = optflags;
  seg->next = NULL;
#if WW_LWIP_TCP_RACK
  seg->ww_rack_xmit_ms = 0;
  seg->ww_rack_flags = 0;
#endif]=])

    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_out.c"
[=[  /* Remove this segment from the queue since trimming it may free pbufs */]=]
[=[#if WW_LWIP_TCP_RACK
  /* A split of requeued bytes needs the original transmission history. */
  if ((useg->ww_rack_flags & WW_TCP_SEG_SENT) &&
      TCP_SEQ_LT(lwip_ntohl(seg->tcphdr->seqno), pcb->snd_nxt)) {
    seg->ww_rack_xmit_ms = useg->ww_rack_xmit_ms;
    seg->ww_rack_flags = useg->ww_rack_flags & (WW_TCP_SEG_SENT | WW_TCP_SEG_RETRANS);
  }
#endif

  /* Remove this segment from the queue since trimming it may free pbufs */]=])

    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_out.c"
[=[    LWIP_DEBUGF(TCP_RTO_DEBUG | LWIP_DBG_LEVEL_SERIOUS, ("tcp_output_segment: segment busy\n"));
    return ERR_OK;
  }
]=]
[=[    LWIP_DEBUGF(TCP_RTO_DEBUG | LWIP_DBG_LEVEL_SERIOUS, ("tcp_output_segment: segment busy\n"));
    return ERR_OK;
  }
#if WW_LWIP_TCP_RACK
  u32_t ww_rack_send_time = sys_now();
#endif
]=])

    # Use the timestamp actually carried by a queued segment for echo comparisons.
    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_out.c"
[=[  if (seg->flags & TF_SEG_OPTS_TS) {
    tcp_build_timestamp_option(pcb, opts);
    opts += 3;
  }]=]
[=[  if (seg->flags & TF_SEG_OPTS_TS) {
    tcp_build_timestamp_option(pcb, opts);
#if WW_LWIP_TCP_RACK
    ww_rack_send_time = lwip_ntohl(opts[1]);
#endif
    opts += 3;
  }]=])

    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_out.c"
[=[  NETIF_RESET_HINTS(netif);
#if WW_LWIP_WORKER_ENGINES
  ww_tcp_commit_advertisement(pcb, ww_advertised, err);
#endif]=]
[=[  NETIF_RESET_HINTS(netif);
#if WW_LWIP_WORKER_ENGINES
  ww_tcp_commit_advertisement(pcb, ww_advertised, err);
#endif
#if WW_LWIP_TCP_RACK
  if (err == ERR_OK) {
    wwTcpRackOnTransmit(pcb, seg, ww_rack_send_time);
  }
#endif]=])

    # Resolve the route before recovery output, including when unsent is empty.
    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_out.c"
[=[  netif = tcp_route(pcb, &pcb->local_ip, &pcb->remote_ip);
  if (netif == NULL) {
    return ERR_RTE;
  }

  /* If we don't have a local IP address, we get one from netif */
  if (ip_addr_isany(&pcb->local_ip)) {
    const ip_addr_t *local_ip = ip_netif_get_local_ip(netif, &pcb->remote_ip);
    if (local_ip == NULL) {
      return ERR_RTE;
    }
    ip_addr_copy(pcb->local_ip, *local_ip);
  }

  /* Handle the current segment not fitting within the window */]=]
[=[  /* Handle the current segment not fitting within the window */]=])
    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_out.c"
[=[  seg = pcb->unsent;

  if (seg == NULL) {
    LWIP_DEBUGF(TCP_OUTPUT_DEBUG, ("tcp_output: nothing to send (%p)\n",]=]
[=[  seg = pcb->unsent;
#if WW_LWIP_TCP_RACK
  const int ww_rack_pending = wwTcpRackOutputPending(pcb);
#else
  const int ww_rack_pending = 0;
#endif
  if (seg != NULL || ww_rack_pending) {
    netif = tcp_route(pcb, &pcb->local_ip, &pcb->remote_ip);
    if (netif == NULL) {
      return ERR_RTE;
    }

    /* If we don't have a local IP address, we get one from netif */
    if (ip_addr_isany(&pcb->local_ip)) {
      const ip_addr_t *local_ip = ip_netif_get_local_ip(netif, &pcb->remote_ip);
      if (local_ip == NULL) {
        return ERR_RTE;
      }
      ip_addr_copy(pcb->local_ip, *local_ip);
    }
  }

#if WW_LWIP_TCP_RACK
  if (ww_rack_pending) {
    /* Keep withheld and failed retries visible to SACK and to the ordered RTO queue. */
    struct tcp_seg *retry;
    for (retry = pcb->unacked; retry != NULL && wwTcpRackOutputPending(pcb); retry = retry->next) {
      if (!wwTcpRackRetryPending(pcb, retry)) {
        continue;
      }
      if (retry->p->ref != 1 || !wwTcpRackSendable(pcb, retry, wnd)) {
        seg = NULL; /* Give the earliest pending retry priority over new data. */
        break;
      }
      err = tcp_output_segment(retry, pcb, netif);
      if (err != ERR_OK) {
        tcp_set_flags(pcb, TF_NAGLEMEMERR);
        return err;
      }
      MIB2_STATS_INC(mib2.tcpretranssegs);
      pcb->rttest = 0; /* Karn: no RTT sample across a retransmission. */
      pcb->rtime = 0;
      tcp_clear_flags(pcb, TF_ACK_DELAY | TF_ACK_NOW);
    }
  }
#endif

  if (seg == NULL) {
    LWIP_DEBUGF(TCP_OUTPUT_DEBUG, ("tcp_output: nothing to send (%p)\n",]=])

    # Ordinary output shares the RACK budget with retries.
    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_out.c"
[=[  if (lwip_ntohl(seg->tcphdr->seqno) - pcb->lastack + seg->len > wnd) {]=]
[=[  if (!WW_TCP_RACK_SENDABLE(pcb, seg, wnd)) {]=])
    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_out.c"
[=[  while (seg != NULL &&
         lwip_ntohl(seg->tcphdr->seqno) - pcb->lastack + seg->len <= wnd) {]=]
[=[  while (seg != NULL && WW_TCP_RACK_SENDABLE(pcb, seg, wnd)) {]=])

    # Reset RACK after the final busy-pbuf check and before reordering queues.
    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_out.c"
[=[  if (tcp_output_segment_busy(seg)) {
    LWIP_DEBUGF(TCP_RTO_DEBUG, ("tcp_rexmit_rto: segment busy\n"));
    return ERR_VAL;
  }]=]
[=[  if (tcp_output_segment_busy(seg)) {
    LWIP_DEBUGF(TCP_RTO_DEBUG, ("tcp_rexmit_rto: segment busy\n"));
    return ERR_VAL;
  }
#if WW_LWIP_TCP_RACK
  wwTcpRackOnRto(pcb);
#endif]=])

    # Preparation can fail on a busy buffer. Retire the probe only when RTO takes over.
    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_out.c"
[=[  LWIP_ASSERT("tcp_rexmit_rto_commit: invalid pcb", pcb != NULL);
]=]
[=[  LWIP_ASSERT("tcp_rexmit_rto_commit: invalid pcb", pcb != NULL);
#if WW_LWIP_TCP_RACK
  wwTcpRackOnRtoCommit(pcb);
#endif
]=])
    # Reordering-timer fallback when ACKs stop (tcp_fasttmr granularity).
    ww_lwip_replace_once("${lwip_dir}/src/core/tcp.c"
[=[#include "lwip/priv/tcp_priv.h"]=]
[=[#include "lwip/priv/tcp_priv.h"
#include "tcp_rack.h"]=])
    ww_lwip_replace_once("${lwip_dir}/src/core/tcp.c"
[=[      pcb->last_timer = ww_ctx_tcp_timer_ctr;
      /* send delayed ACKs */]=]
[=[      pcb->last_timer = ww_ctx_tcp_timer_ctr;
#if WW_LWIP_TCP_RACK
      if (wwTcpRackOnTimer(pcb)) {
        tcp_output(pcb);
      }
#endif
      /* send delayed ACKs */]=])
endfunction()
