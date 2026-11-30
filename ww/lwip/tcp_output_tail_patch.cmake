# Cache the owner-local unacked tail instead of walking every in-flight segment
# before ordinary output and preserve sequence order during timeout recovery.
function(ww_apply_lwip_tcp_output_tail_patch lwip_dir)
    ww_lwip_replace_once("${lwip_dir}/src/include/lwip/tcp.h"
[=[  struct tcp_seg *unacked;  /* Sent but unacknowledged segments. */]=]
[=[  struct tcp_seg *unacked;  /* Sent but unacknowledged segments. */
#if WW_LWIP_WORKER_ENGINES
  /* Last member of unacked, or NULL when that queue is empty. */
  struct tcp_seg *ww_unacked_tail;
#endif]=])

    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_out.c"
[=[#include <string.h>]=]
[=[#include <string.h>
#if WW_LWIP_WORKER_ENGINES
#include <assert.h>
#endif]=])
    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_out.c"
[=[  /* useg should point to last segment on unacked queue */
  useg = pcb->unacked;
  if (useg != NULL) {
    for (; useg->next != NULL; useg = useg->next);
  }]=]
[=[  /* useg should point to last segment on unacked queue */
#if WW_LWIP_WORKER_ENGINES
  useg = pcb->ww_unacked_tail;
  assert((useg == NULL) == (pcb->unacked == NULL));
  assert(useg == NULL || useg->next == NULL);
#else
  useg = pcb->unacked;
  if (useg != NULL) {
    for (; useg->next != NULL; useg = useg->next);
  }
#endif]=])
    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_out.c"
[=[      /* do not queue empty segments on the unacked list */]=]
[=[#if WW_LWIP_WORKER_ENGINES
      /* First insert and tail append update useg; sorted recovery insertion
         before the existing tail leaves it unchanged. */
      pcb->ww_unacked_tail = useg;
#endif
      /* do not queue empty segments on the unacked list */]=])

    # SYN acknowledgement removes its one segment directly rather than using
    # tcp_free_acked_segments. Clear the cache before freeing the last segment.
    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_in.c"
[=[          pcb->unacked = rseg->next;]=]
[=[          pcb->unacked = rseg->next;
#if WW_LWIP_WORKER_ENGINES
          if (pcb->unacked == NULL) {
            pcb->ww_unacked_tail = NULL;
          }
#endif]=])
    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_in.c"
[=[    ww_ctx_recv_acked = (tcpwnd_size_t)(ww_ctx_recv_acked + next->len);
    tcp_seg_free(next);]=]
[=[    ww_ctx_recv_acked = (tcpwnd_size_t)(ww_ctx_recv_acked + next->len);
#if WW_LWIP_WORKER_ENGINES
    if (pcb->ww_unacked_tail == next) {
      pcb->ww_unacked_tail = NULL;
    }
#endif
    tcp_seg_free(next);]=])

    # Fast retransmission removes a prefix of one. RTO moves the complete
    # list only after every busy-pbuf check succeeds.
    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_out.c"
[=[  pcb->unacked = seg->next;]=]
[=[  pcb->unacked = seg->next;
#if WW_LWIP_WORKER_ENGINES
  if (pcb->unacked == NULL) {
    pcb->ww_unacked_tail = NULL;
  }
#endif]=])

    # Backport the submitted lwIP timeout queue-order fix (radkesvat/lwip b70d5064).
    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_out.c"
[=[  /* Move all unacked segments to the head of the unsent queue.
     However, give up if any of the unsent pbufs are still referenced by the]=]
[=[  /* Move all unacked segments to the unsent queue.
     However, give up if any of the unacked pbufs are still referenced by the]=])
    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_out.c"
[=[  /* concatenate unsent queue after unacked queue */
  seg->next = pcb->unsent;
#if TCP_OVERSIZE_DBGCHECK
  /* if last unsent changed, we need to update unsent_oversize */
  if (pcb->unsent == NULL) {
    pcb->unsent_oversize = seg->oversize_left;
  }
#endif /* TCP_OVERSIZE_DBGCHECK */
  /* unsent queue is the concatenated queue (of unacked, unsent) */
  pcb->unsent = pcb->unacked;]=]
[=[  /* If fast retransmit requeues the oldest segment and output fails, it stays
     on unsent. Prepending unacked could put a later segment at the head,
     outside the one-MSS congestion window used after a timeout. */
  if ((pcb->unsent != NULL) &&
      TCP_SEQ_LT(lwip_ntohl(pcb->unsent->tcphdr->seqno), lwip_ntohl(seg->tcphdr->seqno))) {
    struct tcp_seg *unacked = pcb->unacked;
    struct tcp_seg *unsent = pcb->unsent;
    struct tcp_seg **link = &pcb->unsent;

    /* Merge the two sorted queues in TCP sequence order. */
    while ((unacked != NULL) && (unsent != NULL)) {
      if (TCP_SEQ_LT(lwip_ntohl(unacked->tcphdr->seqno), lwip_ntohl(unsent->tcphdr->seqno))) {
        *link = unacked;
        unacked = unacked->next;
      } else {
        *link = unsent;
        unsent = unsent->next;
      }
      link = &(*link)->next;
    }
    *link = (unacked != NULL) ? unacked : unsent;
  } else {
    /* The queues already follow each other in sequence order. */
    seg->next = pcb->unsent;
    pcb->unsent = pcb->unacked;
  }
#if TCP_OVERSIZE
  if (seg->next == NULL) {
    /* The new unsent tail has already been sent and has no usable oversize. */
    pcb->unsent_oversize = 0;
  }
#endif /* TCP_OVERSIZE */]=])
    ww_lwip_replace_once("${lwip_dir}/src/core/tcp_out.c"
[=[  pcb->unacked = NULL;]=]
[=[  pcb->unacked = NULL;
#if WW_LWIP_WORKER_ENGINES
  pcb->ww_unacked_tail = NULL;
#endif]=])

    # Both terminal release paths clear the non-owning cache before free can
    # release pbuf storage. tcp_alloc zeroes the entire PCB at creation.
    ww_lwip_replace_once("${lwip_dir}/src/core/tcp.c"
[=[    if (pcb->unacked != NULL) {
      tcp_segs_free(pcb->unacked);
    }]=]
[=[#if WW_LWIP_WORKER_ENGINES
    pcb->ww_unacked_tail = NULL;
#endif
    if (pcb->unacked != NULL) {
      tcp_segs_free(pcb->unacked);
    }]=])
    ww_lwip_replace_once("${lwip_dir}/src/core/tcp.c"
[=[    tcp_segs_free(pcb->unsent);
    tcp_segs_free(pcb->unacked);
    pcb->unacked = pcb->unsent = NULL;]=]
[=[#if WW_LWIP_WORKER_ENGINES
    pcb->ww_unacked_tail = NULL;
#endif
    tcp_segs_free(pcb->unsent);
    tcp_segs_free(pcb->unacked);
    pcb->unacked = pcb->unsent = NULL;]=])
endfunction()
