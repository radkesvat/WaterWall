# Keep protocol receive credit intact while bounding future advertisements by an
# owner-engine fair-share target. Previously announced right edges drain normally.
function(ww_apply_lwip_receive_budget_patch lwip_dir)
    ww_lwip_replace_once("${lwip_dir}/src/include/lwip/tcp.h"
[=[  u8_t rcv_advertised_valid;]=]
[=[  u8_t rcv_advertised_valid;
  struct tcp_pcb *ww_receive_next;
  struct tcp_pcb **ww_receive_previous;
  /* Sticky: rcv_ann_right_edge becomes a successfully committed logical edge. */
  u8_t ww_receive_limited;]=])
    ww_lwip_replace_once("${lwip_dir}/src/include/lwip/priv/tcp_priv.h"
[=[#define tcp_ack(pcb)]=]
[=[u32_t wwLwipTcpReceiveWindow(struct tcp_pcb *pcb);
void wwLwipTcpPrepareReceiveWindow(struct tcp_pcb *pcb);
void wwLwipEngineForgetReceive(struct tcp_pcb *pcb);
#define tcp_ack(pcb)]=])
    # Recalculate the share before reading the previously advertised edge.
    # Joining a limited share can reset that edge to the last successful send.
    ww_lwip_replace_once("${lwip_dir}/src/core/tcp.c"
[=[  available = pcb->rcv_wnd;]=]
[=[  available = (tcpwnd_size_t)wwLwipTcpReceiveWindow(pcb);]=])
    # The fallback preserves an existing promise even when the new share is
    # smaller. rcv_wnd remains the raw credit counter used by input and close.
    ww_lwip_replace_once("${lwip_dir}/src/core/tcp.c"
[=[  tcp_ack_batch_cancel(pcb);
#endif]=]
[=[  tcp_ack_batch_cancel(pcb);
  wwLwipEngineForgetReceive(pcb);
#endif]=])
    ww_lwip_replace_once("${lwip_dir}/src/core/tcp.c"
[=[    tcp_ack_batch_cancel(pcb);
  }
#endif]=]
[=[    tcp_ack_batch_cancel(pcb);
    wwLwipEngineForgetReceive(pcb);
  }
#endif]=])
    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_out.c"
[=[  /* The TCP header has already been constructed, but the ackno and
   wnd fields remain. */]=]
[=[#if LWIP_MULTI_INSTANCE
  wwLwipTcpPrepareReceiveWindow(pcb);
#endif
  /* The TCP header has already been constructed, but the ackno and
   wnd fields remain. */]=])
    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_out.c"
[=[  LWIP_ASSERT("tcp_output_alloc_header: invalid pcb", pcb != NULL);
]=]
[=[  LWIP_ASSERT("tcp_output_alloc_header: invalid pcb", pcb != NULL);
#if LWIP_MULTI_INSTANCE
  wwLwipTcpPrepareReceiveWindow(pcb);
#endif
]=])
    # Preserve the logical edge across scale rounding, but publish it only after
    # actual local acceptance. SYN window fields are unscaled and may be smaller
    # than rcv_ann_wnd, so their logical promise is exactly their wire edge.
    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_out.c"
[=[struct tcp_advertisement {
  u32_t edge;
  u8_t valid;
};]=]
[=[struct tcp_advertisement {
  u32_t edge;
  u32_t ann_edge;
  u8_t valid;
};]=])
    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_out.c"
[=[  advertised->edge = lwip_ntohl(header->ackno) + window;
  advertised->valid = 1;]=]
[=[  advertised->edge = lwip_ntohl(header->ackno) + window;
  advertised->ann_edge = (TCPH_FLAGS(header) & TCP_SYN) != 0 ? advertised->edge :
      lwip_ntohl(header->ackno) + pcb->rcv_ann_wnd;
  advertised->valid = 1;]=])
    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_out.c"
[=[    pcb->rcv_advertised_valid = 1;]=]
[=[    pcb->rcv_advertised_valid = 1;
    if (pcb->ww_receive_limited) {
      pcb->rcv_ann_right_edge = advertised->ann_edge;
    }]=])
    ww_lwip_replace_all("${lwip_dir}/src/core/tcp_out.c"
[=[  pcb->rcv_ann_right_edge = pcb->rcv_nxt + pcb->rcv_ann_wnd;]=]
[=[#if LWIP_MULTI_INSTANCE
  if (!pcb->ww_receive_limited)
#endif
  {
    pcb->rcv_ann_right_edge = pcb->rcv_nxt + pcb->rcv_ann_wnd;
  }]=] 2)
endfunction()
