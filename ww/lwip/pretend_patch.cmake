function(ww_lwip_replace_all file before after expected_count)
    file(READ "${file}" content)
    if("${before}" STREQUAL "")
        message(FATAL_ERROR "WaterWall lwIP patch failed for ${file}: empty replacement anchor")
    endif()
    string(LENGTH "${before}" before_len)
    string(LENGTH "${content}" original_len)
    string(REPLACE "${before}" "" without_matches "${content}")
    string(LENGTH "${without_matches}" without_len)
    math(EXPR actual_count "(${original_len} - ${without_len}) / ${before_len}")
    if(NOT actual_count EQUAL expected_count)
        message(FATAL_ERROR
            "WaterWall lwIP patch failed for ${file}: expected ${expected_count} occurrences, found ${actual_count}")
    endif()
    string(REPLACE "${before}" "${after}" content "${content}")
    file(WRITE "${file}" "${content}")
endfunction()

function(ww_lwip_replace_once file before after)
    ww_lwip_replace_all("${file}" "${before}" "${after}" 1)
endfunction()

function(ww_apply_lwip_pretend_patch lwip_dir)
    # Use the same checksum policy for ordinary dispatch and pretend admission.
    # A first packet must be valid before any child or callback is published;
    # redispatch after acceptance must not repeat transport checksum work.
    ww_lwip_replace_once("${lwip_dir}/src/core/udp.c"
[=[  u8_t for_us = 0;]=]
[=[  u8_t for_us = 0;
  u8_t ww_checksum_checked = 0;]=])
    ww_lwip_replace_once("${lwip_dir}/src/core/udp.c"
[=[  if (for_us) {
    LWIP_DEBUGF(UDP_DEBUG | LWIP_DBG_TRACE, ("udp_input: calculating checksum\n"));]=]
[=[  if (!ww_checksum_checked &&
      (for_us || netif_is_flag_set(inp, NETIF_FLAG_PRETEND_UDP))) {
    LWIP_DEBUGF(UDP_DEBUG | LWIP_DBG_TRACE, ("udp_input: calculating checksum\n"));]=])
    ww_lwip_replace_once("${lwip_dir}/src/core/udp.c"
[=[#endif /* CHECKSUM_CHECK_UDP */
    if (pbuf_remove_header(p, UDP_HLEN)) {]=]
[=[#endif /* CHECKSUM_CHECK_UDP */
    ww_checksum_checked = 1;
  }

  if (for_us) {
    if (pbuf_remove_header(p, UDP_HLEN)) {]=])
    # Reassembly lists are owner-engine local; pool budgets remain shared. An
    # engine can host multiple ConnectionToPackets netifs carrying the same
    # `source-ipv4`. Datagrams from one peer to that address with the same
    # protocol and identification must remain separate across those netifs;
    # engine isolation alone does not distinguish instances on one worker.
    #
    # Adding the ingress netif to the key is what separates them. lwIP does not
    # pass the netif into ip4_reass(), and ip_data.current_input_netif is only
    # assigned *after* the reassembly call returns, so reading the "current" netif
    # from inside would see the previous packet's. The interface has to change.
    ww_lwip_replace_once(
        "${lwip_dir}/src/include/lwip/ip4_frag.h"
        [=[struct ip_reassdata {
  struct ip_reassdata *next;
  struct pbuf *p;
  struct ip_hdr iphdr;
  u16_t datagram_len;
  u8_t flags;
  u8_t timer;
};]=]
        [=[struct ip_reassdata {
  struct ip_reassdata *next;
  struct pbuf *p;
  struct ip_hdr iphdr;
  u16_t datagram_len;
  /* Exact number of chained pbufs retained for this datagram. */
  u16_t pbuf_count;
  u8_t flags;
  u8_t timer;
  /* Index of the netif this datagram's fragments arrived on. Datagrams from
     different netifs never reassemble into each other, even when their source,
     destination, protocol and identification all match. */
  u8_t input_netif_idx;
};]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/include/lwip/ip4_frag.h"
        [=[struct pbuf * ip4_reass(struct pbuf *p);]=]
        [=[struct pbuf * ip4_reass(struct pbuf *p, struct netif *inp);]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/include/lwip/ip4_frag.h"
        [=[struct pbuf * ip4_reass(struct pbuf *p, struct netif *inp);]=]
        [=[struct pbuf * ip4_reass(struct pbuf *p, struct netif *inp);
u16_t ip4_reass_purge(struct netif *inp, const ip4_addr_t *src, const ip4_addr_t *dest,
                      u8_t proto, u16_t ident);
u16_t ip4_reass_purge_netif(struct netif *inp);]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv4/ip4_frag.c"
        [=[static struct ip_reassdata *
ip_reass_enqueue_new_datagram(struct ip_hdr *fraghdr, int clen)
{]=]
        [=[static struct ip_reassdata *
ip_reass_enqueue_new_datagram(struct ip_hdr *fraghdr, int clen, u8_t input_netif_idx)
{]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv4/ip4_frag.c"
        [=[  memset(ipr, 0, sizeof(struct ip_reassdata));
  ipr->timer = IP_REASS_MAXAGE;]=]
        [=[  memset(ipr, 0, sizeof(struct ip_reassdata));
  ipr->timer = IP_REASS_MAXAGE;
  ipr->input_netif_idx = input_netif_idx;]=])

    # The oldest-datagram eviction must exclude the datagram the current fragment
    # belongs to. With the netif in the key, "belongs to" means the same netif as
    # well, or a same-ID datagram on another netif could be treated as untouchable.
    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv4/ip4_frag.c"
        [=[#endif /* IP_REASS_FREE_OLDEST */

#define IP_REASS_FLAG_LASTFRAG 0x01]=]
        [=[#endif /* IP_REASS_FREE_OLDEST */

/*
 * Applications may impose a fair-share limit below the global reassembly
 * pool. Upstream lwIP configurations that do not select one retain their
 * historical behavior by allowing one datagram to consume the global cap.
 */
#ifndef IP_REASS_MAX_PBUFS_PER_DATAGRAM
#define IP_REASS_MAX_PBUFS_PER_DATAGRAM IP_REASS_MAX_PBUFS
#endif

#define IP_REASS_FLAG_LASTFRAG 0x01]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv4/ip4_frag.c"
        [=[#define IP_REASS_VALIDATE_TELEGRAM_FINISHED  1
#define IP_REASS_VALIDATE_PBUF_QUEUED        0
#define IP_REASS_VALIDATE_PBUF_DROPPED       -1]=]
        [=[#define IP_REASS_VALIDATE_TELEGRAM_FINISHED  1
#define IP_REASS_VALIDATE_PBUF_QUEUED        0
#define IP_REASS_VALIDATE_PBUF_DROPPED       -1
/* The new fragment is already linked when this is returned. The caller must
   account it and purge the complete malformed tuple rather than freeing only
   the new pbuf and leaving a dangling retained-list entry. */
#define IP_REASS_VALIDATE_DATAGRAM_INVALID   -2]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv4/ip4_frag.c"
        [=[/**
 * Chain a new pbuf into the pbuf list that composes the datagram.  The pbuf list]=]
        [=[struct ip_reass_fragment_span {
  u16_t start;
  u16_t end;
  u16_t payload_len;
};

/* Complete structural admission before applying a resource budget or
 * mutating the retained list. A rejected fragment must not make an otherwise
 * valid retained datagram look over budget. */
static int
ip_reass_validate_fragment_span(const struct ip_reassdata *ipr, const struct pbuf *new_p,
                                struct ip_reass_fragment_span *span_out)
{
  const struct ip_hdr *fraghdr = (const struct ip_hdr *)new_p->payload;
  u16_t len = lwip_ntohs(IPH_LEN(fraghdr));
  const u8_t hlen = IPH_HL_BYTES(fraghdr);
  const u16_t start = IPH_OFFSET_BYTES(fraghdr);
  const int is_last = (IPH_OFFSET(fraghdr) & PP_NTOHS(IP_MF)) == 0;
  u32_t end;
  struct pbuf *q;

  if ((hlen < IP_HLEN) || (hlen > len)) {
    return 1;
  }
  len = (u16_t)(len - hlen);
  if ((len == 0) || (!is_last && ((len & 7U) != 0))) {
    return 1;
  }
  end = (u32_t)start + (u32_t)len;
  if (end > (u32_t)(0xFFFFU - IP_HLEN)) {
    return 1;
  }

  if (ipr != NULL && ((ipr->flags & IP_REASS_FLAG_LASTFRAG) != 0)) {
    if ((end > ipr->datagram_len) || (is_last && (end != ipr->datagram_len))) {
      return 1;
    }
  }

  if (ipr != NULL) {
    for (q = ipr->p; q != NULL;) {
      const struct ip_reass_helper *retained = (const struct ip_reass_helper *)q->payload;
      /* The first final fragment is authoritative. It may not declare an end
         below data that this tuple already retained. */
      if (is_last && ((u32_t)retained->end > end)) {
        return 1;
      }
      if (start == retained->start) {
        return 1;
      }
#if IP_REASS_CHECK_OVERLAP
      if ((start < retained->end) && (end > retained->start)) {
        return 1;
      }
#endif /* IP_REASS_CHECK_OVERLAP */
      q = retained->next_pbuf;
    }
  }
  if (span_out != NULL) {
    span_out->start = start;
    span_out->end = (u16_t)end;
    span_out->payload_len = len;
  }
  return 0;
}

/**
 * Chain a new pbuf into the pbuf list that composes the datagram.  The pbuf list]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv4/ip4_frag.c"
        [=[  struct ip_reass_helper *iprh, *iprh_tmp, *iprh_prev = NULL;
  struct pbuf *q;
  u16_t offset, len;
  u8_t hlen;
  struct ip_hdr *fraghdr;
  int valid = 1;

  /* Extract length and fragment offset from current fragment */
  fraghdr = (struct ip_hdr *)new_p->payload;
  len = lwip_ntohs(IPH_LEN(fraghdr));
  hlen = IPH_HL_BYTES(fraghdr);
  if (hlen > len) {
    /* invalid datagram */
    return IP_REASS_VALIDATE_PBUF_DROPPED;
  }
  len = (u16_t)(len - hlen);
  offset = IPH_OFFSET_BYTES(fraghdr);]=]
        [=[  struct ip_reass_helper *iprh, *iprh_tmp, *iprh_prev = NULL;
  struct ip_reass_fragment_span span;
  struct pbuf *q;
  u16_t offset, len;
  int valid = 1;

  if (ip_reass_validate_fragment_span(ipr, new_p, &span)) {
    return IP_REASS_VALIDATE_PBUF_DROPPED;
  }
  offset = span.start;
  len = span.payload_len;]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv4/ip4_frag.c"
        [=[        if (valid) {
          LWIP_ASSERT("sanity check", ipr->p != NULL);]=]
        [=[        if (valid && (iprh->end != (is_last ? span.end : ipr->datagram_len))) {
          /* Contiguity alone is insufficient: never return a pbuf chain whose
             retained tail contradicts the authoritative final endpoint. */
          return IP_REASS_VALIDATE_DATAGRAM_INVALID;
        }
        if (valid) {
          LWIP_ASSERT("sanity check", ipr->p != NULL);]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv4/ip4_frag.c"
        [=[static int
ip_reass_remove_oldest_datagram(struct ip_hdr *fraghdr, int pbufs_needed)
{]=]
        [=[static int
ip_reass_remove_oldest_datagram(struct ip_hdr *fraghdr, int pbufs_needed, u8_t input_netif_idx)
{]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv4/ip4_frag.c"
        [=[      if (!IP_ADDRESSES_AND_ID_MATCH(&r->iphdr, fraghdr)) {]=]
        [=[      if (!IP_ADDRESSES_AND_ID_MATCH(&r->iphdr, fraghdr) ||
          (r->input_netif_idx != input_netif_idx)) {]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv4/ip4_frag.c"
        [=[ip4_reass(struct pbuf *p)
{
  struct pbuf *r;]=]
        [=[ip4_reass(struct pbuf *p, struct netif *inp)
{
  const u8_t input_netif_idx = (inp != NULL) ? netif_get_index(inp) : NETIF_NO_INDEX;
  struct pbuf *r;]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv4/ip4_frag.c"
        [=[  struct ip_reassdata *ipr;
  struct ip_reass_helper *iprh;]=]
        [=[  struct ip_reassdata *ipr;
  struct ip_reassdata *budget_ipr;
  struct ip_reassdata *budget_prev;
  struct ip_reass_helper *iprh;]=])

    # Enforce the configured per-datagram pbuf budget before global eviction.
    # A fragment that would grow its own tuple past the cap purges only that
    # tuple, silently, and then drops the incoming pbuf.
    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv4/ip4_frag.c"
        [=[  clen = pbuf_clen(p);
  if ((ip_reass_pbufcount + clen) > IP_REASS_MAX_PBUFS) {]=]
        [=[  clen = pbuf_clen(p);
  budget_prev = NULL;
  for (budget_ipr = reassdatagrams; budget_ipr != NULL; budget_ipr = budget_ipr->next) {
    if (IP_ADDRESSES_AND_ID_MATCH(&budget_ipr->iphdr, fraghdr) &&
        (budget_ipr->input_netif_idx == input_netif_idx)) {
      break;
    }
    budget_prev = budget_ipr;
  }
  if (ip_reass_validate_fragment_span(budget_ipr, p, NULL)) {
    goto nullreturn;
  }
  if ((clen > IP_REASS_MAX_PBUFS_PER_DATAGRAM) ||
      ((budget_ipr != NULL) &&
       (((u32_t)budget_ipr->pbuf_count + (u32_t)clen) > IP_REASS_MAX_PBUFS_PER_DATAGRAM))) {
    if (budget_ipr != NULL) {
      (void)ip_reass_free_complete_datagram_notify(budget_ipr, budget_prev, 0);
    }
    IPFRAG_STATS_INC(ip_frag.memerr);
    goto nullreturn;
  }
  if ((ip_reass_pbufcount + clen) > IP_REASS_MAX_PBUFS) {]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv4/ip4_frag.c"
        [=[  ip_reass_pbufcount = (u16_t)(ip_reass_pbufcount + clen);
  if (is_last) {]=]
        [=[  ip_reass_pbufcount = (u16_t)(ip_reass_pbufcount + clen);
  ipr->pbuf_count = (u16_t)(ipr->pbuf_count + clen);
  if (is_last) {]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv4/ip4_frag.c"
        [=[                 ipr->datagram_len));
  }

  if (valid == IP_REASS_VALIDATE_TELEGRAM_FINISHED) {]=]
        [=[                 ipr->datagram_len));
  }

  if (valid == IP_REASS_VALIDATE_DATAGRAM_INVALID) {
    struct ip_reassdata *invalid_prev = NULL;
    struct ip_reassdata *invalid_scan;
    for (invalid_scan = reassdatagrams; invalid_scan != ipr; invalid_scan = invalid_scan->next) {
      invalid_prev = invalid_scan;
    }
    (void)ip_reass_free_complete_datagram_notify(ipr, invalid_prev, 0);
    IPFRAG_STATS_INC(ip_frag.drop);
    return NULL;
  }

  if (valid == IP_REASS_VALIDATE_TELEGRAM_FINISHED) {]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv4/ip4_frag.c"
        [=[      r = iprh->next_pbuf;
    }

    /* find the previous entry in the linked list */]=]
        [=[      r = iprh->next_pbuf;
    }

    LWIP_ASSERT("returned pbuf length agrees with final IPv4 length", p->tot_len == datagram_len);

    /* find the previous entry in the linked list */]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv4/ip4_frag.c"
        [=[    /* release the sources allocate for the fragment queue entry */
    ip_reass_dequeue_datagram(ipr, ipr_prev);

    /* and adjust the number of pbufs currently queued for reassembly. */
    clen = pbuf_clen(p);]=]
        [=[    /* release the resources allocated for the fragment queue entry */
    clen = pbuf_clen(p);
    LWIP_ASSERT("completed pbuf count matches datagram accounting", ipr->pbuf_count == clen);
    ip_reass_dequeue_datagram(ipr, ipr_prev);

    /* and adjust the number of pbufs currently queued for reassembly. */]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv4/ip4_frag.c"
        [=[    if (ip_reass_remove_oldest_datagram(fraghdr, clen) >= clen) {]=]
        [=[    if (ip_reass_remove_oldest_datagram(fraghdr, clen, input_netif_idx) >= clen) {]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv4/ip4_frag.c"
        [=[    if (!ip_reass_remove_oldest_datagram(fraghdr, clen) ||]=]
        [=[    if (!ip_reass_remove_oldest_datagram(fraghdr, clen, input_netif_idx) ||]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv4/ip4_frag.c"
        [=[  is_last = (IPH_OFFSET(fraghdr) & PP_NTOHS(IP_MF)) == 0;
  if (is_last) {
    u16_t datagram_len = (u16_t)(offset + len);
    if ((datagram_len < offset) || (datagram_len > (0xFFFF - IP_HLEN))) {
      /* u16_t overflow, cannot handle this */
      goto nullreturn_ipr;
    }
  }]=]
        [=[  /* Structural span admission above is the single authority for
     MF/length/end/final-endpoint validity. */
  is_last = (IPH_OFFSET(fraghdr) & PP_NTOHS(IP_MF)) == 0;]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv4/ip4_frag.c"
        [=[    if (IP_ADDRESSES_AND_ID_MATCH(&ipr->iphdr, fraghdr)) {]=]
        [=[    if (IP_ADDRESSES_AND_ID_MATCH(&ipr->iphdr, fraghdr) &&
        (ipr->input_netif_idx == input_netif_idx)) {]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv4/ip4_frag.c"
        [=[    ipr = ip_reass_enqueue_new_datagram(fraghdr, clen);]=]
        [=[    ipr = ip_reass_enqueue_new_datagram(fraghdr, clen, input_netif_idx);]=])

    # An administrative purge must not put a packet on the wire.
    #
    # ip_reass_free_complete_datagram() sends ICMP Time Exceeded whenever the
    # datagram it drops contains fragment zero, which is right for a real
    # reassembly timeout and wrong for both of WaterWall's uses. The exact purge
    # below is a correctness barrier - it rejects a reassembly this node decided
    # not to complete, which is not something the peer timed out on - and the
    # netif-wide purge runs during teardown, where synthesizing a packet means
    # calling an output callback belonging to an interface that is being removed.
    #
    # So the notification becomes a parameter. lwIP's own timeout and
    # oldest-eviction paths pass 1 and keep their behaviour exactly.
    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv4/ip4_frag.c"
        [=[static int
ip_reass_free_complete_datagram(struct ip_reassdata *ipr, struct ip_reassdata *prev)
{]=]
        [=[static int
ip_reass_free_complete_datagram(struct ip_reassdata *ipr, struct ip_reassdata *prev)
{
  return ip_reass_free_complete_datagram_notify(ipr, prev, 1);
}

static int
ip_reass_free_complete_datagram_notify(struct ip_reassdata *ipr, struct ip_reassdata *prev, int notify_timeout)
{]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv4/ip4_frag.c"
        [=[#if LWIP_ICMP
  if (ipr->p != NULL) {
    iprh = (struct ip_reass_helper *)ipr->p->payload;]=]
        [=[#if LWIP_ICMP
  if (notify_timeout && (ipr->p != NULL)) {
    iprh = (struct ip_reass_helper *)ipr->p->payload;]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv4/ip4_frag.c"
        [=[static int ip_reass_free_complete_datagram(struct ip_reassdata *ipr, struct ip_reassdata *prev);]=]
        [=[static int ip_reass_free_complete_datagram(struct ip_reassdata *ipr, struct ip_reassdata *prev);
static int ip_reass_free_complete_datagram_notify(struct ip_reassdata *ipr, struct ip_reassdata *prev,
                                                  int notify_timeout);]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv4/ip4_frag.c"
        [=[  /* Then, unchain the struct ip_reassdata from the list and free it. */
  ip_reass_dequeue_datagram(ipr, prev);]=]
        [=[  /* Then, unchain the struct ip_reassdata from the list and free it. */
  LWIP_ASSERT("freed pbuf count matches datagram accounting", ipr->pbuf_count == pbufs_freed);
  ip_reass_dequeue_datagram(ipr, prev);]=])

    # WaterWall queues return fragments to an owner worker. A final FIFO barrier
    # uses these narrow helpers to remove any partial reassembly left by a
    # rejected/stale queued fragment before the outer association releases the
    # IPv4 identification. Netif teardown purges all entries before its index can
    # be reused.
    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv4/ip4_frag.c"
        [=[void
ip_reass_tmr(void)
{
  struct ip_reassdata *r, *prev = NULL;

  r = reassdatagrams;
  while (r != NULL) {
    /* Decrement the timer. Once it reaches 0,
     * clean up the incomplete fragment assembly */
    if (r->timer > 0) {
      r->timer--;
      LWIP_DEBUGF(IP_REASS_DEBUG, ("ip_reass_tmr: timer dec %"U16_F"\n", (u16_t)r->timer));
      prev = r;
      r = r->next;
    } else {
      /* reassembly timed out */
      struct ip_reassdata *tmp;
      LWIP_DEBUGF(IP_REASS_DEBUG, ("ip_reass_tmr: timer timed out\n"));
      tmp = r;
      /* get the next pointer before freeing */
      r = r->next;
      /* free the helper struct and all enqueued pbufs */
      ip_reass_free_complete_datagram(tmp, prev);
    }
  }
}]=]
        [=[void
ip_reass_tmr(void)
{
  struct ip_reassdata *r, *prev = NULL;

  r = reassdatagrams;
  while (r != NULL) {
    /* Decrement the timer. Once it reaches 0,
     * clean up the incomplete fragment assembly */
    if (r->timer > 0) {
      r->timer--;
      LWIP_DEBUGF(IP_REASS_DEBUG, ("ip_reass_tmr: timer dec %"U16_F"\n", (u16_t)r->timer));
      prev = r;
      r = r->next;
    } else {
      /* reassembly timed out */
      struct ip_reassdata *tmp;
      LWIP_DEBUGF(IP_REASS_DEBUG, ("ip_reass_tmr: timer timed out\n"));
      tmp = r;
      /* get the next pointer before freeing */
      r = r->next;
      /* free the helper struct and all enqueued pbufs */
      ip_reass_free_complete_datagram(tmp, prev);
    }
  }
}

u16_t
ip4_reass_purge(struct netif *inp, const ip4_addr_t *src, const ip4_addr_t *dest,
                u8_t proto, u16_t ident)
{
  const u8_t input_netif_idx = (inp != NULL) ? netif_get_index(inp) : NETIF_NO_INDEX;
  struct ip_reassdata *r = reassdatagrams;
  struct ip_reassdata *prev = NULL;

  while (r != NULL) {
    if ((r->input_netif_idx == input_netif_idx) &&
        ip4_addr_eq(&r->iphdr.src, src) && ip4_addr_eq(&r->iphdr.dest, dest) &&
        (IPH_PROTO(&r->iphdr) == proto) && (lwip_ntohs(IPH_ID(&r->iphdr)) == ident)) {
      /* Silent: this is a barrier rejecting a reassembly WaterWall chose not to
         complete, not a timeout the peer should be told about. */
      return (u16_t)ip_reass_free_complete_datagram_notify(r, prev, 0);
    }
    prev = r;
    r = r->next;
  }
  return 0;
}

u16_t
ip4_reass_purge_netif(struct netif *inp)
{
  const u8_t input_netif_idx = (inp != NULL) ? netif_get_index(inp) : NETIF_NO_INDEX;
  struct ip_reassdata *r = reassdatagrams;
  struct ip_reassdata *prev = NULL;
  u16_t purged = 0;

  while (r != NULL) {
    if (r->input_netif_idx == input_netif_idx) {
      struct ip_reassdata *next = r->next;
      /* Silent: emitting here would call the output callback of the very netif
         being torn down. */
      purged = (u16_t)(purged + ip_reass_free_complete_datagram_notify(r, prev, 0));
      r = next;
    } else {
      prev = r;
      r = r->next;
    }
  }
  return purged;
}]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv4/ip4.c"
        [=[    p = ip4_reass(p);]=]
        [=[    p = ip4_reass(p, inp);]=])

    # TCP requires its complete declared header to be contiguous in the first pbuf. IPv4
    # legally permits a first fragment with only the four tuple bytes, while
    # upstream reassembly preserves each fragment as one element of a pbuf
    # chain. Read the data offset from a bounded fixed prefix and pull up exactly
    # the declared 40..80-byte IP+TCP prefix. pbuf_coalesce() would copy the
    # complete datagram into one bounded heap class and would silently return the
    # still-short chain when that allocation was refused.
    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv4/ip4.c"
        [=[/**
 * This function is called by the network interface device driver when]=]
        [=[/** Validate and make the complete IPv4 and TCP headers contiguous. */
static struct pbuf *
ww_ip4_reass_pullup_tcp_header(struct pbuf *p)
{
  u8_t fixed_headers[IP_HLEN + TCP_HLEN];
  u16_t tcp_header_len;
  u16_t prefix_len;
  struct pbuf *head;
  struct pbuf *tail;

  if ((p == NULL) || (p->tot_len < sizeof(fixed_headers)) ||
      (pbuf_copy_partial(p, fixed_headers, sizeof(fixed_headers), 0) != sizeof(fixed_headers))) {
    pbuf_free(p);
    IP_STATS_INC(ip.lenerr);
    IP_STATS_INC(ip.drop);
    MIB2_STATS_INC(mib2.ipindiscards);
    return NULL;
  }

  tcp_header_len = (u16_t)(((fixed_headers[IP_HLEN + 12] >> 4) & 0x0f) * 4);
  if ((tcp_header_len < TCP_HLEN) || (tcp_header_len > 60)) {
    pbuf_free(p);
    IP_STATS_INC(ip.lenerr);
    IP_STATS_INC(ip.drop);
    MIB2_STATS_INC(mib2.ipindiscards);
    return NULL;
  }
  prefix_len = (u16_t)(IP_HLEN + tcp_header_len);
  if (p->tot_len < prefix_len) {
    pbuf_free(p);
    IP_STATS_INC(ip.lenerr);
    IP_STATS_INC(ip.drop);
    MIB2_STATS_INC(mib2.ipindiscards);
    return NULL;
  }
  if (p->len >= prefix_len) {
    return p;
  }

  head = pbuf_alloc(PBUF_RAW, prefix_len, PBUF_RAM);
  if (head == NULL) {
    pbuf_free(p);
    IP_STATS_INC(ip.memerr);
    IP_STATS_INC(ip.drop);
    MIB2_STATS_INC(mib2.ipindiscards);
    return NULL;
  }
  if (pbuf_copy_partial(p, head->payload, prefix_len, 0) != prefix_len) {
    pbuf_free(head);
    pbuf_free(p);
    IP_STATS_INC(ip.err);
    IP_STATS_INC(ip.drop);
    MIB2_STATS_INC(mib2.ipindiscards);
    return NULL;
  }

  /* Mutate the original chain only after allocation and copying succeeded. */
  tail = pbuf_free_header(p, prefix_len);
  if (tail != NULL) {
    pbuf_cat(head, tail);
  }
  return head;
}

/**
 * This function is called by the network interface device driver when]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv4/ip4.c"
        [=[    p = ip4_reass(p, inp);
    /* packet not fully reassembled yet? */
    if (p == NULL) {
      return ERR_OK;
    }
    iphdr = (const struct ip_hdr *)p->payload;]=]
        [=[    p = ip4_reass(p, inp);
    /* packet not fully reassembled yet? */
    if (p == NULL) {
      return ERR_OK;
    }
    if (IPH_PROTO((const struct ip_hdr *)p->payload) == IP_PROTO_TCP) {
      p = ww_ip4_reass_pullup_tcp_header(p);
      if (p == NULL) {
        return ERR_OK;
      }
    }
    iphdr = (const struct ip_hdr *)p->payload;]=])

    # Extend SYNapse's lifetime checks to the independent transparent
    # binding, which may survive a change to the ordinary output binding.
    ww_lwip_replace_once("${lwip_dir}/src/include/lwip/priv/instance.h"
[=[#define LWIP_PCB_BOUND(pcb) ((pcb)->netif_idx != NETIF_NO_INDEX)
#define LWIP_PCB_ON_NETIF(pcb, netif)                                                                        \
  (((pcb)->netif_idx == netif_get_index(netif)) && ((pcb)->netif_generation == (netif)->generation))
#define LWIP_PCB_BINDING_VALID(pcb) lwip_netif_binding_valid((pcb)->netif_idx, (pcb)->netif_generation)]=]
[=[#define LWIP_PCB_BOUND(pcb) (((pcb)->netif_idx != NETIF_NO_INDEX) || ((pcb)->pretend_netif_idx != NETIF_NO_INDEX))
#define LWIP_PCB_ON_NETIF(pcb, netif) \
  ((((pcb)->netif_idx == netif_get_index(netif)) && ((pcb)->netif_generation == (netif)->generation)) || \
   (((pcb)->pretend_netif_idx == netif_get_index(netif)) && ((pcb)->pretend_netif_generation == (netif)->generation)))
#define LWIP_PCB_BINDING_VALID(pcb) \
  (lwip_netif_binding_valid((pcb)->netif_idx, (pcb)->netif_generation) && \
   lwip_netif_binding_valid((pcb)->pretend_netif_idx, (pcb)->pretend_netif_generation))]=])
    ww_lwip_replace_once("${lwip_dir}/src/core/udp.c"
[=[  pcb->netif_generation = 0;]=]
[=[  pcb->netif_generation = 0;
  pcb->pretend_netif_idx = NETIF_NO_INDEX;
  pcb->pretend_netif_generation = 0;]=])
    ww_lwip_replace_once("${lwip_dir}/src/core/netif.c"
[=[#include "lwip/priv/raw_priv.h"]=]
[=[#include "lwip/priv/raw_priv.h"
#include "lwip/ip4_frag.h"]=])
    ww_lwip_replace_once("${lwip_dir}/src/core/netif.c"
[=[  lwip_netif_cleanup(netif);]=]
[=[  lwip_netif_cleanup(netif);
#if LWIP_IPV4 && IP_REASSEMBLY
  /* The next interface may reuse this index. */
  ip4_reass_purge_netif(netif);
#endif]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/include/lwip/netif.h"
        [=[#define NETIF_FLAG_MLD6         0x40U

/**
 * @}
 */]=]
        [=[#define NETIF_FLAG_MLD6         0x40U
/** If set, the netif accepts TCP/UDP packets for arbitrary destination hosts.
 * This is used by tun2socks-style gateways to preserve the original destination. */
#define NETIF_FLAG_PRETEND      0x80U
#define NETIF_FLAG_PRETEND_TCP  NETIF_FLAG_PRETEND
#define NETIF_FLAG_PRETEND_UDP  NETIF_FLAG_PRETEND

/**
 * @}
 */]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/include/lwip/tcp.h"
        [=[  u8_t prio;]=]
        [=[  u8_t prio; \
  u8_t pretend_netif_idx; \
  u32_t pretend_netif_generation;]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/include/lwip/udp.h"
        [=[  struct udp_pcb *next;

  u8_t flags;
  /** ports are in host byte order */
  u16_t local_port, remote_port;]=]
        [=[  struct udp_pcb *next;

  u8_t flags;
  u8_t pretend_netif_idx;
  u32_t pretend_netif_generation;
  /** ports are in host byte order */
  u16_t local_port, remote_port;]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/include/lwip/udp.h"
        [=[err_t            udp_sendto_if_src(struct udp_pcb *pcb, struct pbuf *p,
                                 const ip_addr_t *dst_ip, u16_t dst_port,
                                 struct netif *netif, const ip_addr_t *src_ip);
err_t            udp_sendto     (struct udp_pcb *pcb, struct pbuf *p,]=]
        [=[err_t            udp_sendto_if_src(struct udp_pcb *pcb, struct pbuf *p,
                                 const ip_addr_t *dst_ip, u16_t dst_port,
                                 struct netif *netif, const ip_addr_t *src_ip);
err_t            udp_sendfrom   (struct udp_pcb *pcb, struct pbuf *p,
                                 const ip_addr_t *src_ip, u16_t src_port);
err_t            udp_sendto     (struct udp_pcb *pcb, struct pbuf *p,]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv4/ip4.c"
        [=[ip4_input_accept(struct netif *netif)]=]
        [=[ip4_input_accept(struct netif *netif, const struct ip_hdr *iphdr)]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv4/ip4.c"
        [=[#endif /* LWIP_NETIF_LOOPBACK && !LWIP_HAVE_LOOPIF */
       ) {]=]
        [=[#endif /* LWIP_NETIF_LOOPBACK && !LWIP_HAVE_LOOPIF */
        || (netif_is_flag_set(netif, NETIF_FLAG_PRETEND) &&
            ((IPH_PROTO(iphdr) == IP_PROTO_TCP) || (IPH_PROTO(iphdr) == IP_PROTO_UDP)))
       ) {]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv4/ip4.c"
        [=[if (ip4_input_accept(inp)) {]=]
        [=[if (ip4_input_accept(inp, iphdr)) {]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv4/ip4.c"
        [=[          if (ip4_input_accept(netif)) {]=]
        [=[          if (ip4_input_accept(netif, iphdr)) {]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv6/ip6.c"
        [=[ip6_input_accept(struct netif *netif)]=]
        [=[ip6_input_accept(struct netif *netif, const struct ip6_hdr *ip6hdr)]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv6/ip6.c"
        [=[  if (netif_is_up(netif)) {
    u8_t i;]=]
        [=[  if (netif_is_up(netif)) {
    u8_t i;
    if (netif_is_flag_set(netif, NETIF_FLAG_PRETEND) &&
        ((IP6H_NEXTH(ip6hdr) == IP6_NEXTH_TCP) || (IP6H_NEXTH(ip6hdr) == IP6_NEXTH_UDP))) {
      return 1;
    }]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv6/ip6.c"
        [=[if (ip6_input_accept(inp)) {]=]
        [=[if (ip6_input_accept(inp, ip6hdr)) {]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/ipv6/ip6.c"
        [=[        if (ip6_input_accept(netif)) {]=]
        [=[        if (ip6_input_accept(netif, ip6hdr)) {]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/tcp.c"
        [=[      if (pcb->local_port != 0) {
        TCP_RMV(&tcp_bound_pcbs, pcb);
      }
      tcp_free(pcb);]=]
        [=[      if ((pcb->local_port != 0) || (pcb->pretend_netif_idx != NETIF_NO_INDEX)) {
        TCP_RMV(&tcp_bound_pcbs, pcb);
      }
      tcp_free(pcb);]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/tcp.c"
        [=[    if (pcb->state == CLOSED) {
      if (pcb->local_port != 0) {
        /* bound, not yet opened */
        TCP_RMV(&tcp_bound_pcbs, pcb);
      }]=]
        [=[    if (pcb->state == CLOSED) {
      if ((pcb->local_port != 0) || (pcb->pretend_netif_idx != NETIF_NO_INDEX)) {
        /* bound, not yet opened */
        TCP_RMV(&tcp_bound_pcbs, pcb);
      }]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/tcp.c"
        [=[  struct tcp_pcb *cpcb;
#if LWIP_IPV6 && LWIP_IPV6_SCOPES]=]
        [=[  struct tcp_pcb *cpcb;
  struct netif *netif;
#if LWIP_IPV6 && LWIP_IPV6_SCOPES]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/tcp.c"
        [=[#if LWIP_MULTI_INSTANCE
  if (!LWIP_PCB_BINDING_VALID(pcb) || lwip_instance_releasing()) {
    return ERR_IF;
  }
#endif

#if LWIP_IPV4]=]
        [=[#if LWIP_MULTI_INSTANCE
  if (!LWIP_PCB_BINDING_VALID(pcb) || lwip_instance_releasing()) {
    return ERR_IF;
  }
#endif

  if ((ipaddr == NULL) && (port == 0) && (pcb->netif_idx != NETIF_NO_INDEX)) {
    /* Check if the pretend binding is already in use. */
    for (i = 0; i < NUM_TCP_PCB_LISTS; i++) {
      for (cpcb = *tcp_pcb_lists[i]; cpcb; cpcb = cpcb->next) {
        if ((cpcb->pretend_netif_idx == pcb->netif_idx) &&
            (cpcb->pretend_netif_generation == pcb->netif_generation)) {
          return ERR_USE;
        }
      }
    }

    netif = netif_get_by_index(pcb->netif_idx);
    if (netif_is_flag_set(netif, NETIF_FLAG_PRETEND_TCP)) {
      pcb->pretend_netif_idx = pcb->netif_idx;
      pcb->pretend_netif_generation = pcb->netif_generation;
      goto done;
    }
  }

#if LWIP_IPV4]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/tcp.c"
        [=[  pcb->local_port = port;
  TCP_REG(&tcp_bound_pcbs, pcb);]=]
        [=[done:
  pcb->local_port = port;
  TCP_REG(&tcp_bound_pcbs, pcb);]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/tcp.c"
        [=[  lpcb->netif_idx = pcb->netif_idx;
  lpcb->ttl = pcb->ttl;]=]
        [=[  lpcb->netif_idx = pcb->netif_idx;
  lpcb->pretend_netif_idx = pcb->pretend_netif_idx;
  lpcb->pretend_netif_generation = pcb->pretend_netif_generation;
  lpcb->ttl = pcb->ttl;]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/tcp.c"
        [=[  if (pcb->local_port != 0) {
    TCP_RMV(&tcp_bound_pcbs, pcb);
  }]=]
        [=[  if ((pcb->local_port != 0) || (pcb->pretend_netif_idx != NETIF_NO_INDEX)) {
    TCP_RMV(&tcp_bound_pcbs, pcb);
  }]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/tcp_in.c"
        [=[      if (lpcb->local_port == tcp_in.tcphdr->dest) {]=]
        [=[      if ((lpcb->pretend_netif_idx != NETIF_NO_INDEX) &&
          (lpcb->pretend_netif_idx == netif_get_index(inp)) &&
          (lpcb->pretend_netif_generation == inp->generation)) {
        if (IP_ADDR_PCB_VERSION_MATCH(lpcb, ip_current_dest_addr())) {
          break;
        }
      } else if (lpcb->local_port == tcp_in.tcphdr->dest) {]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/tcp_in.c"
        [=[    npcb->local_port = pcb->local_port;]=]
        [=[    npcb->local_port = tcp_in.tcphdr->dest;]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/tcp_in.c"
        [=[    npcb->netif_idx = pcb->netif_idx;]=]
        [=[    npcb->netif_idx = pcb->netif_idx;
    npcb->pretend_netif_idx = pcb->pretend_netif_idx;
    npcb->pretend_netif_generation = pcb->pretend_netif_generation;]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/udp.c"
        [=[  pcb = NULL;
  prev = NULL;
  uncon_pcb = NULL;]=]
        [=[again:
  pcb = NULL;
  prev = NULL;
  uncon_pcb = NULL;]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/udp.c"
        [=[    /* compare PCB local addr+port to UDP destination addr+port */
    if ((pcb->local_port == dest) &&]=]
        [=[    if ((pcb->pretend_netif_idx != NETIF_NO_INDEX) &&
        (pcb->pretend_netif_idx == netif_get_index(inp)) &&
        (pcb->pretend_netif_generation == inp->generation)) {
      if (((pcb->flags & UDP_FLAGS_CONNECTED) != 0) &&
          (pcb->remote_port == src) &&
          ip_addr_cmp(&pcb->remote_ip, ip_current_src_addr()) &&
          (pcb->local_port == dest) &&
          ip_addr_cmp(&pcb->local_ip, ip_current_dest_addr())) {
        break;
      }
      /* The wildcard pretend listener is selected only by the listener scan
       * below, which retains p while it creates a child and redispatches it. */
      prev = pcb;
      continue;
    }

    /* compare PCB local addr+port to UDP destination addr+port */
    if ((pcb->local_port == dest) &&]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/udp.c"
        [=[              if (mpcb->recv != NULL) {
                struct pbuf *q;
                q = pbuf_clone(PBUF_RAW, PBUF_POOL, p);]=]
        [=[              if ((mpcb->recv != NULL) && (pcb->pretend_netif_idx == NETIF_NO_INDEX)) {
                struct pbuf *q;
                q = pbuf_clone(PBUF_RAW, PBUF_POOL, p);]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/udp.c"
        [=[        pcb->recv(pcb->recv_arg, pcb, p, ip_current_src_addr(), src);]=]
        [=[        if (pcb->pretend_netif_idx != NETIF_NO_INDEX) {
          ip_addr_set_ipaddr(&pcb->local_ip, ip_current_dest_addr());
          pcb->local_port = dest;
        }
        pcb->recv(pcb->recv_arg, pcb, p, ip_current_src_addr(), src);]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/udp.c"
        [=[  } else {
    pbuf_free(p);
  }
end:]=]
        [=[  } else {
    for (pcb = udp_pcbs; pcb != NULL; pcb = pcb->next) {
      if ((pcb->pretend_netif_idx != NETIF_NO_INDEX) &&
          (pcb->pretend_netif_idx == netif_get_index(inp)) &&
          (pcb->pretend_netif_generation == inp->generation) &&
          ((pcb->flags & UDP_FLAGS_CONNECTED) == 0) &&
          (pcb->recv != NULL) &&
          IP_ADDR_PCB_VERSION_MATCH(pcb, ip_current_dest_addr())) {
        struct udp_pcb *npcb = udp_new_ip_type(pcb->local_ip.type);
        if (npcb != NULL) {
          ip_addr_set_ipaddr(&npcb->local_ip, ip_current_dest_addr());
          ip_addr_set_ipaddr(&npcb->remote_ip, ip_current_src_addr());
          npcb->local_port = dest;
          npcb->remote_port = src;
          npcb->flags |= UDP_FLAGS_CONNECTED;
          npcb->netif_idx = pcb->netif_idx;
          npcb->netif_generation = pcb->netif_generation;
          npcb->pretend_netif_idx = pcb->pretend_netif_idx;
          npcb->pretend_netif_generation = pcb->pretend_netif_generation;
          npcb->next = udp_pcbs;
          udp_pcbs = npcb;
          pcb->recv(pcb->recv_arg, npcb, p, ip_current_dest_addr(), dest);
          goto again;
        }
        break;
      }
    }

    pbuf_free(p);
  }
end:]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/udp.c"
        [=[#endif /* LWIP_CHECKSUM_ON_COPY && CHECKSUM_GEN_UDP */

/**
 * @ingroup udp_raw
 * Send data to a specified address using UDP.]=]
        [=[#endif /* LWIP_CHECKSUM_ON_COPY && CHECKSUM_GEN_UDP */

/**
 * @ingroup udp_raw
 * Send data from a specified address using UDP.
 */
err_t
udp_sendfrom(struct udp_pcb *pcb, struct pbuf *p,
             const ip_addr_t *src_ip, u16_t src_port)
{
  err_t err;
  ip_addr_t addr;
  u16_t port;

  LWIP_ASSERT_OWNER(pcb);
  ip_addr_set_ipaddr(&addr, &pcb->local_ip);
  port = pcb->local_port;

  ip_addr_set_ipaddr(&pcb->local_ip, src_ip);
  pcb->local_port = src_port;

  err = udp_send(pcb, p);

  ip_addr_set_ipaddr(&pcb->local_ip, &addr);
  pcb->local_port = port;

  return err;
}

/**
 * @ingroup udp_raw
 * Send data to a specified address using UDP.]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/udp.c"
        [=[      if (netif_get_ip6_addr_match(netif, ip_2_ip6(&pcb->local_ip)) < 0) {]=]
        [=[      if (!netif_is_flag_set(netif, NETIF_FLAG_PRETEND_UDP) &&
          netif_get_ip6_addr_match(netif, ip_2_ip6(&pcb->local_ip)) < 0) {]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/udp.c"
        [=[      if (!ip4_addr_eq(ip_2_ip4(&(pcb->local_ip)), netif_ip4_addr(netif))) {]=]
        [=[      if (!netif_is_flag_set(netif, NETIF_FLAG_PRETEND_UDP) &&
          !ip4_addr_eq(ip_2_ip4(&(pcb->local_ip)), netif_ip4_addr(netif))) {]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/udp.c"
        [=[  struct udp_pcb *ipcb;
  u8_t rebind;]=]
        [=[  struct udp_pcb *ipcb;
  struct netif *netif;
  u8_t rebind = 0;]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/udp.c"
        [=[#if LWIP_MULTI_INSTANCE
  if (!LWIP_PCB_BINDING_VALID(pcb) || lwip_instance_releasing()) {
    return ERR_IF;
  }
#endif

#if LWIP_IPV4]=]
        [=[#if LWIP_MULTI_INSTANCE
  if (!LWIP_PCB_BINDING_VALID(pcb) || lwip_instance_releasing()) {
    return ERR_IF;
  }
#endif

  /* Rebinding must preserve list membership even on the pretend fast path. */
  for (ipcb = udp_pcbs; ipcb != NULL; ipcb = ipcb->next) {
    if (ipcb == pcb) {
      rebind = 1;
      break;
    }
  }

  if ((ipaddr == NULL) && (port == 0) && (pcb->netif_idx != NETIF_NO_INDEX)) {
    for (ipcb = udp_pcbs; ipcb != NULL; ipcb = ipcb->next) {
      if ((ipcb->pretend_netif_idx == pcb->netif_idx) &&
          (ipcb->pretend_netif_generation == pcb->netif_generation)) {
        return ERR_USE;
      }
    }

    netif = netif_get_by_index(pcb->netif_idx);
    if (netif_is_flag_set(netif, NETIF_FLAG_PRETEND_UDP)) {
      pcb->pretend_netif_idx = pcb->netif_idx;
      pcb->pretend_netif_generation = pcb->netif_generation;
      goto done;
    }
  }

#if LWIP_IPV4]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/udp.c"
        [=[  rebind = 0;
  /* Check for double bind and rebind of the same pcb */
  for (ipcb = udp_pcbs; ipcb != NULL; ipcb = ipcb->next) {
    /* is this UDP PCB already on active list? */
    if (pcb == ipcb) {
      rebind = 1;
      break;
    }
  }]=]
        [=[  /* Active-list membership was checked before pretend binding. */]=])

    ww_lwip_replace_once(
        "${lwip_dir}/src/core/udp.c"
        [=[  pcb->local_port = port;
  mib2_udp_bind(pcb);]=]
        [=[done:
  pcb->local_port = port;
  mib2_udp_bind(pcb);]=])
endfunction()
