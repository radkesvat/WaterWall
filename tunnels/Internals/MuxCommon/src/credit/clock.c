#include "internal.h"

static void muxWake(void *userdata)
{
    // The loop unlinks the embedded wake before dispatch. The pump may free it.
    muxCreditPump(userdata);
}

void muxCreditDefer(mux_credit_parent_t *p)
{
    if (p->destroyed || tunnelWakePending(&p->config.output->turn))
        return;

    // Both protocols publish the carrier turn where direct Ping checks it.
    // Closed loop admission leaves accepted work in the parent inventory for Stop.
    const bool scheduled = tunnelDefer(p->t, p->parent, &p->config.output->turn, kTunnelWakeOrdinary, muxWake, p);
    discard    scheduled;
}

static void muxRemoveDeadline(mux_credit_parent_t *p)
{
    if (p->deadline == 0)
        return;

    if (p->due_prev != NULL)
        p->due_prev->due_next = p->due_next;
    else
        p->config.worker->due_head = p->due_next;
    if (p->due_next != NULL)
        p->due_next->due_prev = p->due_prev;
    else
        p->config.worker->due_tail = p->due_prev;
    p->due_prev = NULL;
    p->due_next = NULL;
    p->deadline = 0;
}

static void muxDeadlineExpired(wtimer_t *timer);

static bool muxArmDeadline(mux_credit_worker_t *worker)
{
    mux_credit_parent_t *head = worker->due_head;
    if (head == NULL)
    {
        wtimerDeleteAndClear(&worker->timer);
        worker->deadline = 0;
        return true;
    }
    if (worker->timer != NULL && worker->deadline == head->deadline)
        return true;

    const uint64_t now   = muxNow(head);
    const uint32_t delay = head->deadline <= now ? 1U : (uint32_t) MIN_U64(head->deadline - now, UINT32_MAX);
    if (worker->timer == NULL)
    {
        worker->timer = wtimerAddDeadline(head->loop, muxDeadlineExpired, delay);
        if (worker->timer == NULL)
            return false;
        weventSetUserData(worker->timer, worker);
    }
    else if (! wtimerReset(worker->timer, delay))
        return false;

    worker->deadline = head->deadline;
    return true;
}

static void muxDeadlineExpired(wtimer_t *timer)
{
    mux_credit_worker_t *worker = weventGetUserdata(timer);
    assert(worker->timer == timer);
    // Dispatch owns this expired one-shot. Nested work can arm a fresh one.
    worker->timer    = NULL;
    worker->deadline = 0;
    weventSetUserData(timer, NULL);

    for (unsigned n = 0; n < 64; ++n)
    {
        mux_credit_parent_t *p = worker->due_head;
        if (p == NULL || p->deadline > muxNow(p))
            break;
        muxRemoveDeadline(p);
        // Pump may destroy this parent, remove a sibling or change the next deadline.
        discard tunnelRunRoot(p->t, p->parent, muxWake, p);
    }
    if (! muxArmDeadline(worker))
        muxCreditDefer(worker->due_head);
}

bool muxCreditSchedule(mux_credit_parent_t *p, uint64_t deadline)
{
    mux_credit_worker_t *worker = p->config.worker;
    if (deadline != 0 && p->destroyed)
        return false;
    if (p->deadline == deadline && (deadline == 0 || worker->timer != NULL))
        return true;

    muxRemoveDeadline(p);
    if (deadline != 0)
    {
        // A batch of parents often arms the same deadline. Append in
        // submission order and search only for an earlier insertion.
        mux_credit_parent_t *prev = worker->due_tail;
        mux_credit_parent_t *next = NULL;
        if (prev != NULL && prev->deadline > deadline)
        {
            prev = NULL;
            next = worker->due_head;
            while (next->deadline <= deadline)
            {
                prev = next;
                next = next->due_next;
            }
        }
        p->deadline = deadline;
        p->due_prev = prev;
        p->due_next = next;
        if (prev != NULL)
            prev->due_next = p;
        else
            worker->due_head = p;
        if (next != NULL)
            next->due_prev = p;
        else
            worker->due_tail = p;
    }
    if (muxArmDeadline(worker))
        return true;
    muxRemoveDeadline(p);
    return false;
}

void muxCreditUnlink(mux_credit_parent_t *p)
{
    mux_credit_worker_t *worker = p->config.worker;
    tunnelWakeCancel(&p->config.output->turn);
    muxRemoveDeadline(p);
    if (p->prev != NULL)
        p->prev->next = p->next;
    else
        worker->parents = p->next;
    if (p->next != NULL)
        p->next->prev = p->prev;
    p->prev = NULL;
    p->next = NULL;

    if (! muxArmDeadline(worker))
        muxCreditDefer(worker->due_head);
}

void muxCreditQuiesce(mux_credit_worker_t *worker)
{
    muxDeferredClosesQuiesce(&worker->detached.closes);
    wtimerDeleteAndClear(&worker->timer);
    worker->deadline = 0;
    // Keep parent ownership intact for the independent client and server drains.
    for (mux_credit_parent_t *p = worker->parents; p != NULL; p = p->next)
    {
        tunnelWakeCancel(&p->config.output->turn);
        muxRemoveDeadline(p);
    }
    assert(worker->due_head == NULL && worker->due_tail == NULL);
}
