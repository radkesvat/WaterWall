#include "MuxClient/parent.h"

#include "loggers/network_logger.h"
#include "tunnel_progress.h"

static void muxclientPingExpired(local_idle_item_t *item);
static void muxclientPongDeadlineExpired(local_idle_item_t *item);

static void muxclientRemoveKeepaliveItem(local_idle_item_t **slot)
{
    local_idle_item_t *item = *slot;
    if (item == NULL)
        return;
    *slot              = NULL;
    const bool removed = localidletableRemoveIdleItem(item->table, item);
    assert(removed);
    discard removed;
}

static local_idle_item_t *muxclientCreateKeepaliveItem(muxclient_lstate_t *parent, local_idle_item_t **slot,
                                                       LocalIdleExpireCallBack callback, uint64_t age_ms)
{
    _Static_assert(sizeof(uintptr_t) <= sizeof(hash_t), "MuxClient keepalive item keys must fit pointers");
    assert(lineIsOnCurrentWorker(parent->l) && *slot == NULL);
    muxclient_tstate_t *ts    = tunnelGetState(parent->t);
    local_idle_table_t *table = ts->worker_states[lineGetWID(parent->l)].keepalive_table;
    local_idle_item_t  *item  = localidletableCreateItem(table, (hash_t) (uintptr_t) slot, parent, callback, age_ms);
    if (UNLIKELY(item == NULL))
    {
        LOGF("MuxClient: duplicate keepalive item key");
        abortProgramNow(1);
    }
    return item;
}

void muxclientDisarmKeepalive(muxclient_lstate_t *parent)
{
    assert(lineIsOnCurrentWorker(parent->l));
    muxclientRemoveKeepaliveItem(&parent->parent_state->ping_item);
    muxclientRemoveKeepaliveItem(&parent->parent_state->pong_deadline_item);
}

void muxclientAcknowledgePong(muxclient_parent_state_t *state)
{
    muxclientRemoveKeepaliveItem(&state->pong_deadline_item);
    state->awaiting_pong = false;
}

uint64_t muxclientUnansweredPingMS(const muxclient_tstate_t *ts, const muxclient_parent_state_t *state, uint64_t now)
{
    if (! ts->keepalive || ! state->peer_keepalive || ! state->awaiting_pong)
        return 0;
    return now >= state->ping_sent_at_ms ? now - state->ping_sent_at_ms : 0;
}

static bool muxclientProbeParent(tunnel_t *t, line_t *l)
{
    assert(lineIsOnCurrentWorker(l));
    muxclient_tstate_t *ts     = tunnelGetState(t);
    muxclient_lstate_t *parent = lineGetState(l, t);
    if (! muxParentActive(t, l) || parent->selection_retired)
        return false;
    muxclient_parent_state_t *state = parent->parent_state;
    assert(state != NULL && state->transport_established);
    const uint64_t now = wloopNowMonotonicMS(getWorkerLoop(lineGetWID(l)));
    if (state->awaiting_pong || now < state->next_ping_at_ms)
        return true;
    /* An unsent probe retains its due time without queueing or
     * starting a reply deadline. */
    if ((state->credit != NULL && ! muxCreditReady(state->credit)) || tunnelConsumerPaused(t, l, true) ||
        muxParentOutputBusy(&state->output) || ! tunnelDispatchCanStartBatch(l) || tunnelPayloadPending(l, true) ||
        (! state->credit && (tunnelInputHeld(t, l, true) || tunnelNeighborPayloadBlocked(t, l, true))))
        return true;

    sbuf_t *buf = muxControlFrame(t, l, ++state->ping_token, kMuxFlagPing, false);
    // Publish the token and deadline before a synchronous Pong or Finish.
    state->awaiting_pong      = true;
    state->ping_sent_at_ms    = now;
    state->next_ping_at_ms    = now + ts->ping_interval_ms;
    state->pong_deadline_item = muxclientCreateKeepaliveItem(
        parent, &state->pong_deadline_item, muxclientPongDeadlineExpired, ts->pong_timeout_ms);
    if (! state->credit)
        return muxSendParentOutput(t, l, buf, NULL, kMuxFlagPing);

    // Both timer callers retain the parent across the Credit handoff.
    muxclientWriteDirect(t, l, &state->output, buf);
    if (muxParentActive(t, l) && ! muxParentOutputBusy(&state->output))
        muxCreditPump(state->credit);
    return muxOutputParent(t, l) != NULL;
}

static void muxclientRearmPing(muxclient_lstate_t *parent)
{
    muxclient_parent_state_t *state = parent->parent_state;
    if (state->ping_item == NULL)
        return;
    const uint64_t now = wloopNowMonotonicMS(getWorkerLoop(lineGetWID(parent->l)));
    const uint64_t age = state->next_ping_at_ms > now ? state->next_ping_at_ms - now : kMuxKeepaliveRetryMs;
    localidletableKeepIdleItemForAtleast(state->ping_item->table, state->ping_item, age);
}

static void muxclientPingExpired(local_idle_item_t *item)
{
    muxclient_lstate_t *parent = item->userdata;
    tunnel_t           *t      = parent->t;
    line_t             *l      = parent->l;
    assert(lineIsOnCurrentWorker(l));
    assert(parent->parent_state->ping_item == item);
    /* Only this exact line needs a reference. Reentrant sibling removal takes
     * that sibling out of the table before the heap visits it. */
    lineRef(l);
    // A write can seal the carrier immediately and leave cleanup queued.
    // The expiring item cannot remain published through that gap.
    parent->parent_state->ping_item = NULL;
    if (muxclientProbeParent(t, l) && muxParentActive(t, l) && ! parent->selection_retired)
    {
        parent->parent_state->ping_item = item;
        muxclientRearmPing(parent);
    }
    lineUnref(l);
}

static void muxclientPongDeadlineExpired(local_idle_item_t *item)
{
    muxclient_lstate_t       *parent = item->userdata;
    muxclient_parent_state_t *state  = parent->parent_state;
    tunnel_t                 *t      = parent->t;
    line_t                   *l      = parent->l;
    assert(lineIsOnCurrentWorker(l));
    assert(state->awaiting_pong && state->pong_deadline_item == item);
    if (! muxParentActive(t, l))
    {
        /* Admission can close while the parent is still in the inventory.
         * The table reclaims this item as soon as the callback returns. */
        state->pong_deadline_item = NULL;
        return;
    }
    lineRef(l);
    if (! state->peer_keepalive)
    {
        // An unconfirmed peer may have keepalive disabled: retry discovery.
        muxclientAcknowledgePong(state);
        if (muxclientProbeParent(t, l))
            muxclientRearmPing(parent);
    }
    else
    {
        assert(state->selection_slot != NULL && *state->selection_slot == l);
        muxclient_tstate_t *ts = tunnelGetState(t);
        /* Retirement can disarm the parent or even destroy its state. */
        state->pong_deadline_item = NULL;
        muxclientRetireUnresponsiveParent(t, ts, lineGetWID(l), state->selection_slot);
        if (muxParentActive(t, l) && ! parent->selection_retired && state->awaiting_pong)
        {
            /* Retirement capacity can be occupied. Retry without moving the
             * original send time, including while output is paused. */
            localidletableKeepIdleItemForAtleast(item->table, item, kMuxKeepaliveRetryMs);
            state->pong_deadline_item = item;
        }
    }
    lineUnref(l);
}

void muxclientArmKeepalive(tunnel_t *t, muxclient_lstate_t *parent)
{
    assert(lineIsOnCurrentWorker(parent->l));
    muxclient_tstate_t       *ts     = tunnelGetState(t);
    muxclient_worker_state_t *worker = &ts->worker_states[lineGetWID(parent->l)];
    muxclient_parent_state_t *state  = parent->parent_state;
    assert(state->transport_established && state->ping_item == NULL);
    if (! ts->keepalive || ! muxParentActive(t, parent->l) || parent->selection_retired)
        return;
    wloop_t       *loop = getWorkerLoop(lineGetWID(parent->l));
    const uint64_t now  = wloopNowMonotonicMS(loop);
    const uint64_t age  = state->next_ping_at_ms > now ? state->next_ping_at_ms - now : 0;
    if (worker->keepalive_table == NULL)
    {
        worker->keepalive_table = localIdleTableTryCreate(loop);
        if (UNLIKELY(worker->keepalive_table == NULL))
            return;
        // Installing the table timer refreshes the owner's cached loop clock.
        state->next_ping_at_ms = wloopNowMonotonicMS(loop) + age;
    }
    state->ping_item = muxclientCreateKeepaliveItem(parent, &state->ping_item, muxclientPingExpired, age);
}
