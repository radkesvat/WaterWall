/*
 * Covers: randomized schedules on the normal-line dispatcher. Every handler can
 * forward, reply, call itself, use a companion line, open lines, close, become
 * transparent, block its input and register feedback decisions.
 * Setup: one real worker loop and a six-tunnel chain. A seed reproduces a schedule.
 * Checks: an external model of the documented contract (Part 2). See the
 * numbered invariants next to each check.
 * Usage: tunnel_dispatch_model_test [first-seed] [runs]
 * CTest: waterwall.tunnel_dispatch_model_unit
 */
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"
#include "tunnel_dispatch.h"
#include "wloop_internal.h"

enum
{
    kTunnels    = 6,
    kLines      = 5,
    kGrants     = 4096,
    kUp         = 1,
    kDown       = 0,
    kNoneSender = 0xFF,
    kSettleCap  = 200000
};

typedef struct
{
    uint32_t seq;
    uint32_t controls;
    uint16_t line;
    uint16_t generation;
    uint8_t  sender;
    uint8_t  up;
    uint8_t  pad[2];
    uint64_t serial; // Global submission order.
} tag_t;

typedef enum
{
    kWaitNone,
    kWaitFeedback,
    kWaitLinked,
    kWaitPayload,
    kWaitReceiver,
    kWaitNeighbor,
    kWaitRefusal,
    kWaitOutput // Filed by a paced receiver, whose hold ends with it.
} wait_kind_t;

typedef struct model_s model_t;

typedef struct
{
    model_t               *m;
    int                    index;
    bool                   attached, dead, transparent, was_transparent, next_init, init_first, leaving;
    unsigned               depth, inits, finishes, cleanups;
    uint32_t               sent[2], sent_controls[2], got_controls[2];
    uint32_t               last_seq[2];
    uint8_t                last_sender[2];
    bool                   blocked[2], ever_blocked[2], paused[2];
    bool                   paced[2];    // Blocked with a wake of its own, so Finish waits.
    bool                   settling[2]; // Paced by the wait for its own output. Finish passes a refusal of it.
    wloop_deferred_t       pace_wake[2];
    uint32_t               outstanding[2];
    uint64_t               leave_serial;
    tunnel_feedback_wait_t wait;
    wait_kind_t            wait_kind;
    bool                   wait_up;
    model_t               *wait_companion;
    uint16_t               wait_companion_generation;
} slot_t;

struct model_s
{
    line_t  *line;
    uint16_t generation;
    int      creator;
    bool     closing, mixed;
    slot_t   slot[kTunnels];
};

typedef struct
{
    unsigned commits, settles;
    bool     delivered, used;
} grant_t;

static tunnel_t        *path[kTunnels];
static model_t          lines[kLines];
static grant_t          grants[kGrants];
static unsigned         grant_count;
static twf_worker_env_t env;
static uint64_t         rng;
static uint64_t         seed_now;
static int              budget;
static bool             big_payloads, quiescing, heavy;
static uint64_t         serial;
static char             case_name[96];
static uint64_t         stat_payloads, stat_queued, stat_closes, stat_transparent, stat_waits, stat_lines, stat_aborts,
    stat_blocks, stat_finishes, stat_paced, stat_settling, stat_refused;
static unsigned paced_slots;

static uint32_t rnd(uint32_t n)
{
    rng ^= rng << 13;
    rng ^= rng >> 7;
    rng ^= rng << 17;
    return (uint32_t) ((rng >> 11) % n);
}

static bool chance(uint32_t percent)
{
    return rnd(100) < percent;
}

static int indexOf(const tunnel_t *t)
{
    for (int i = 0; i < kTunnels; ++i)
        if (path[i] == t)
            return i;
    twfRequire(false, "unknown tunnel");
    return -1;
}

static model_t *modelOf(const line_t *l)
{
    for (int i = 0; i < kLines; ++i)
        if (lines[i].line == l)
            return &lines[i];
    twfRequire(false, "callback for a released line");
    return NULL;
}

static void act(int index, model_t *here, bool in_frame, bool frame_up, bool finishing);

static bool tracing;
#define TRACE(...)                                                                                                     \
    do                                                                                                                 \
    {                                                                                                                  \
        if (tracing)                                                                                                   \
            printf(__VA_ARGS__);                                                                                       \
    } while (0)

/* I1: one callback at a time in an exact normal slot. I2: only between Init and retirement. */
static slot_t *enter(tunnel_t *t, line_t *l)
{
    model_t *m = modelOf(l);
    slot_t  *s = &m->slot[indexOf(t)];
    twfRequire(s->attached && ! s->dead, "I2: event reached a slot outside its lifetime");
    twfRequire(! s->transparent, "I2: a transparent slot ran its protocol handler");
    twfRequire(s->depth == 0, "I1: nested entry into a busy slot");
    twfRequire(tryGetCurrentWorker() == &env.worker, "callback without its worker");
    ++s->depth;
    TRACE("L%d.%d enter %c\n", (int) (m - lines), m->generation, 'A' + s->index);
    return s;
}

static void leave(slot_t *s)
{
    twfRequire(s->depth == 1, "I1: unbalanced callback depth");
    TRACE("L%d leave %c\n", (int) (s->m - lines), 'A' + s->index);
    --s->depth;
}

static void dropWait(slot_t *s)
{
    tunnelCancelFeedback(&s->wait);
    s->wait_kind = kWaitNone;
}

static void dropPace(slot_t *s, bool up)
{
    if (s->settling[up])
    {
        s->settling[up] = false;
        dropWait(s);
    }
    if (! s->paced[up])
        return;
    s->paced[up] = false;
    --paced_slots;
    if (wloopDeferPending(&s->pace_wake[up]))
        discard wloopDeferCancel(env.loop, &s->pace_wake[up]);
}

static void unblock(slot_t *s, bool up)
{
    dropPace(s, up);
    s->blocked[up] = false;
    up ? tunnelUnblockUpstreamPayload(path[s->index], s->m->line)
       : tunnelUnblockDownstreamPayload(path[s->index], s->m->line);
}

static void onPaceWakeUp(void *userdata)
{
    unblock(userdata, true);
}
static void onPaceWakeDown(void *userdata)
{
    unblock(userdata, false);
}

static void onOutputSettled(void *userdata)
{
    slot_t *s = userdata;
    twfRequire(s->wait_kind == kWaitOutput && s->settling[0] != s->settling[1], "I7: a canceled output wait ran");
    twfRequire(! tunnelPayloadPending(s->wait_companion->line, s->wait_up), "I7: the output had not settled");
    unblock(s, s->settling[1]);
}

/* Prefer output that is itself held by a paced receiver, for longer routes. */
static model_t *settlingLine(bool up)
{
    const uint32_t first = rnd(kLines);
    for (uint32_t i = 0; i < kLines; ++i)
    {
        model_t *m = &lines[(first + i) % kLines];
        for (int k = 0; k < kTunnels && m->line != NULL && lineIsAlive(m->line); ++k)
            if (m->slot[k].settling[up] && tunnelReceiverPayloadPending(path[k], m->line, up))
                return m;
    }
    return &lines[first];
}

/* A decoder can also wait for the output it already produced, on any line. */
static bool paceBehindOutput(slot_t *s, bool up)
{
    const bool output_up = chance(70) ? up : ! up;
    model_t   *other     = chance(75) ? settlingLine(output_up) : s->m;
    if (s->wait_kind != kWaitNone || other->line == NULL || ! lineIsAlive(other->line) || other->line->aborting ||
        ! tunnelPayloadPending(other->line, output_up) ||
        ! tunnelAfterLinkedPayload(s->m->line, other->line, output_up, &s->wait, onOutputSettled, s))
        return false;
    s->wait_kind      = kWaitOutput;
    s->wait_up        = output_up;
    s->wait_companion = other;
    s->settling[up]   = true;
    ++stat_settling;
    tunnelPacePayload(path[s->index], s->m->line, up, &s->wait);
    return true;
}

/* Independent of the dispatcher's own search. Some input on this line waits
 * for a receiver which needs a Resume, directly or through other receivers. */
static bool outputIsRefused(const model_t *m, bool up, unsigned route)
{
    const unsigned bit = 1U << (2 * (unsigned) (m - lines) + up);
    if (route & bit)
        return true;
    for (int k = 0; k < kTunnels; ++k)
    {
        const slot_t *s = &m->slot[k];
        /* A slot keeps its parked input until its Finish callback returns. */
        if (! s->attached || (s->dead && s->depth == 0) || s->transparent || ! s->blocked[up] || s->paced[up] ||
            ! tunnelReceiverPayloadPending(path[k], m->line, up))
            continue;
        if (! s->settling[up] || outputIsRefused(s->wait_companion, s->wait_up, route | bit))
            return true;
    }
    return false;
}

static void block(slot_t *s, bool up, bool paced)
{
    dropPace(s, up);
    s->blocked[up] = s->ever_blocked[up] = true;
    ++stat_blocks;
    if (paced && ! quiescing && chance(70) && paceBehindOutput(s, up))
        return;
    /* A paced receiver promises to continue without any other event. */
    if (paced && ! quiescing && wloopDefer(env.loop, &s->pace_wake[up], up ? onPaceWakeUp : onPaceWakeDown, s))
    {
        s->paced[up] = true;
        ++paced_slots;
        ++stat_paced;
        tunnelPacePayload(path[s->index], s->m->line, up, NULL);
    }
    else
        up ? tunnelBlockUpstreamPayload(path[s->index], s->m->line)
           : tunnelBlockDownstreamPayload(path[s->index], s->m->line);
}

/* I5: every attached protocol slot is cleaned exactly once, by cleanup or Finish. */
static void retire(slot_t *s, bool transparent)
{
    dropWait(s);
    dropPace(s, true);
    dropPace(s, false);
    twfRequire(s->cleanups == 0, "I5: a slot was cleaned twice");
    ++s->cleanups;
    lineZeroState(lineGetState(s->m->line, path[s->index]), path[s->index]->lstate_size);
    if (transparent)
        s->transparent = s->was_transparent = true;
    else
        s->dead = true;
}

static void cleanupClose(tunnel_t *t, line_t *l)
{
    model_t *m = modelOf(l);
    slot_t  *s = &m->slot[indexOf(t)];
    twfRequire(! lineCanStartWork(l, t), "I5: cleanup ran with admission open");
    twfRequire(lineTunnelIsAttached(l, t), "I5: cleanup on a detached slot");
    retire(s, false);
}

static void cleanupTransparent(tunnel_t *t, line_t *l)
{
    model_t *m = modelOf(l);
    slot_t  *s = &m->slot[indexOf(t)];
    twfRequire(lineTunnelIsAttached(l, t), "I5: cleanup on a detached slot");
    /* Forced cleanup runs the destructor of a queued transparency request as a close. */
    retire(s, ! l->aborting);
}

static bool grantCommit(void *context)
{
    grant_t *g = context;
    twfRequire(g->commits == 0 && g->settles == 0, "I8: a grant was committed twice or after settlement");
    ++g->commits;
    return true;
}

static void grantSettle(void *context, bool delivered)
{
    grant_t *g = context;
    twfRequire(g->settles == 0, "I8: a grant was settled twice");
    ++g->settles;
    g->delivered = delivered;
    twfRequire(delivered == (g->commits == 1), "I8: settlement disagrees with the commit");
}

static void sendPayload(slot_t *s, bool up)
{
    model_t   *m     = s->m;
    line_t    *l     = m->line;
    const int  i     = s->index;
    const bool large = big_payloads && chance(60);
    sbuf_t    *buf =
        large ? bufferpoolGetLargeBuffer(lineGetBufferPool(l)) : bufferpoolGetSmallBuffer(lineGetBufferPool(l));
    const uint32_t len = large ? 30000 + rnd(30000) : (uint32_t) sizeof(tag_t) + rnd(200);
    sbufSetLength(buf, len);
    tag_t tag = {.seq        = ++s->sent[up],
                 .controls   = s->sent_controls[up],
                 .line       = (uint16_t) (m - lines),
                 .generation = m->generation,
                 .sender     = (uint8_t) i,
                 .up         = up,
                 .serial     = ++serial};
    memoryCopy(sbufGetMutablePtr(buf), &tag, sizeof(tag));
    ++s->outstanding[up];
    ++stat_payloads;
    TRACE("L%d %c sends payload %u %s ctl %u len %u\n",
          (int) (m - lines),
          'A' + i,
          tag.seq,
          up ? "up" : "down",
          tag.controls,
          len);

    grant_t                  *g = NULL;
    tunnel_payload_delivery_t delivery;
    if (grant_count < kGrants && chance(25))
    {
        g        = &grants[grant_count++];
        *g       = (grant_t) {.used = true};
        delivery = (tunnel_payload_delivery_t) {.context = g, .commit = grantCommit, .settle = grantSettle};
    }
    bool                          admitted   = false;
    const uint32_t                before     = s->outstanding[up];
    const uint16_t                generation = m->generation;
    const tunnel_payload_result_t r = tunnelSubmitPayload(path[i], l, up, buf, &admitted, g != NULL ? &delivery : NULL);
    if (m->generation != generation)
        return;
    twfRequire(admitted == (r != kTunnelPayloadRefused), "I8: marker disagrees with the result");
    if (r == kTunnelPayloadRefused)
    {
        twfRequire(s->outstanding[up] == before, "I8: a refused payload was delivered");
        --s->outstanding[up];
        twfRequire(g == NULL || (g->settles == 1 && ! g->delivered), "I8: refused grant was not settled");
    }
    else if (r == kTunnelPayloadQueued)
        ++stat_queued;
}

static void sendControl(slot_t *s, bool up)
{
    line_t   *l = s->m->line;
    const int i = s->index;
    ++s->sent_controls[up];
    TRACE("L%d %c sends control %u %s\n", (int) (s->m - lines), 'A' + i, s->sent_controls[up], up ? "up" : "down");
    /* Strict alternation lets the receiver detect a reordered or lost control. */
    s->paused[up] = ! s->paused[up];
    if (up)
        s->paused[up] ? tunnelNextUpstreamPause(path[i], l) : tunnelNextUpstreamResume(path[i], l);
    else
        s->paused[up] ? tunnelPrevDownstreamPause(path[i], l) : tunnelPrevDownstreamResume(path[i], l);
}

static void onDecision(void *userdata)
{
    slot_t           *s    = userdata;
    line_t           *l    = s->m->line;
    const wait_kind_t kind = s->wait_kind;
    twfRequire(kind != kWaitNone, "I7: a canceled decision ran");
    twfRequire(! quiescing, "I7: a decision ran after quiescence");
    twfRequire(lineIsAlive(l) && ! l->aborting, "I7: a decision ran on a closed line");
    twfRequire(lineRunnableEventCount(l) == 0, "I7: a decision ran ahead of runnable feedback");
    twfRequire(tunnelDispatchCanStartBatch(l), "I7: a decision cannot start a batch");
    if (kind == kWaitPayload)
        twfRequire(! tunnelPayloadPending(l, s->wait_up), "I7: decision ran before the payload settled");
    if (kind == kWaitRefusal)
        twfRequire(! tunnelPayloadPending(l, s->wait_up) || outputIsRefused(s->m, s->wait_up, 0),
                   "I7: a closing producer stopped waiting for a receiver that only paces itself");
    if (kind == kWaitReceiver)
        twfRequire(! tunnelReceiverPayloadPending(path[s->index], l, s->wait_up), "I7: decision ran before own input");
    s->wait_kind = kWaitNone;
    ++stat_waits;
    if (lineCanStartWork(l, path[s->index]))
        act(s->index, s->m, false, false, false);
}

static void registerWait(slot_t *s)
{
    if (s->wait_kind != kWaitNone)
        return;
    line_t    *l      = s->m->line;
    tunnel_t  *t      = path[s->index];
    const bool up     = chance(50);
    bool       ok     = false;
    s->wait_up        = up;
    s->wait_companion = NULL;
    switch (1 + rnd(6))
    {
    case kWaitFeedback:
        s->wait_kind = kWaitFeedback;
        ok           = tunnelAfterFeedback(l, &s->wait, onDecision, s);
        break;
    case kWaitLinked: {
        model_t *other = &lines[rnd(kLines)];
        if (other->line == NULL || other == s->m || ! lineIsAlive(other->line) || other->line->aborting)
            return;
        s->wait_kind                 = kWaitLinked;
        s->wait_companion            = other;
        s->wait_companion_generation = other->generation;
        ok                           = tunnelAfterLinkedFeedback(l, other->line, &s->wait, onDecision, s);
        break;
    }
    case kWaitPayload:
        s->wait_kind = kWaitPayload;
        ok           = tunnelAfterPayload(l, up, &s->wait, onDecision, s);
        break;
    case kWaitReceiver:
        s->wait_kind = kWaitReceiver;
        ok           = tunnelAfterReceiverPayload(t, l, up, &s->wait, onDecision, s);
        break;
    case kWaitNeighbor:
        if ((up && ! s->next_init) || (! up && s->index == s->m->creator) || ! lineCanStartWork(l, t))
            return;
        s->wait_kind = kWaitNeighbor;
        ok           = tunnelAfterNeighborGateClears(t, l, up, &s->wait, onDecision, s);
        break;
    case kWaitRefusal:
        s->wait_kind = kWaitRefusal;
        ok           = tunnelAfterPayloadOrRefusal(l, up, &s->wait, onDecision, s);
        break;
    }
    if (! ok)
    {
        twfRequire(quiescing || l->aborting || ! lineIsAlive(l), "I7: a live line refused a new decision");
        s->wait_kind = kWaitNone;
    }
}

static void openLine(int creator)
{
    for (int i = 0; i < kLines; ++i)
    {
        model_t *m = &lines[i];
        if (m->line != NULL)
            continue;
        const uint16_t generation = (uint16_t) (m->generation + 1);
        *m                        = (model_t) {.generation = generation, .creator = creator};
        for (int k = 0; k < kTunnels; ++k)
        {
            m->slot[k].m              = m;
            m->slot[k].index          = k;
            m->slot[k].last_sender[0] = m->slot[k].last_sender[1] = kNoneSender;
        }
        m->line                                           = twfObservedLine(path[creator]);
        slot_t *s                                         = &m->slot[creator];
        s->attached                                       = true;
        s->inits                                          = 1;
        *(uint8_t *) lineGetState(m->line, path[creator]) = 1;
        ++stat_lines;
        if (creator + 1 < kTunnels)
        {
            s->next_init = s->init_first = true;
            tunnelNextUpstreamInit(path[creator], m->line);
        }
        return;
    }
}

static bool actingAllowed(const slot_t *s, bool in_own_frame)
{
    if (! s->attached || s->dead || s->transparent || s->leaving)
        return false;
    return in_own_frame ? ! s->m->line->aborting : lineCanStartWork(s->m->line, path[s->index]);
}

static void closeSlot(slot_t *s)
{
    s->leaving = true;
    if (s->leave_serial == 0)
        s->leave_serial = ++serial;
    TRACE("L%d %c closes\n", (int) (s->m - lines), 'A' + s->index);
    s->m->closing = true;
    ++stat_closes;
    tunnelCloseFrom(path[s->index], s->m->line, cleanupClose);
}

/* One protocol decision by tunnel `index`. Inside a frame it may use its own
 * running slot, or its slots on other lines after the documented check. */
static void act(int index, model_t *here, bool in_frame, bool frame_up, bool finishing)
{
    unsigned       steps      = rnd(4);
    const uint16_t generation = here != NULL ? here->generation : 0;
    while (steps-- != 0 && budget > 0)
    {
        --budget;
        model_t *m   = here;
        bool     own = in_frame;
        if (m == NULL || chance(30))
        {
            m   = &lines[rnd(kLines)];
            own = in_frame && m == here;
        }
        if (here != NULL && (here->generation != generation || here->line == NULL))
            return;
        if (m->line == NULL)
        {
            if (! quiescing && chance(30))
                openLine((int) (chance(60) ? 0 : index));
            continue;
        }
        slot_t *s = &m->slot[index];
        if (! actingAllowed(s, own))
            continue;
        /* A received Finish may only add final output in its own direction. */
        if (finishing && own)
        {
            if (frame_up ? s->next_init : index != m->creator)
                sendPayload(s, frame_up);
            continue;
        }
        const bool up       = chance(50);
        const bool can_send = up ? s->next_init : index != m->creator;
        switch (rnd(16))
        {
        case 0:
        case 1:
        case 2:
        case 3:
            if (can_send)
                sendPayload(s, up);
            break;
        case 4:
            if (can_send)
            {
                unsigned n = 1 + rnd(chance(heavy ? 60 : 15) ? 160 : 6);
                while (n-- != 0 && actingAllowed(s, own))
                    chance(75) ? sendPayload(s, up) : sendControl(s, up);
            }
            break;
        case 5:
        case 6:
            if (can_send)
                sendControl(s, up);
            break;
        case 7:
            m->mixed = true; // Queued work can run before the call returns.
            up ? tunnelUpstreamPause(path[index], m->line) : tunnelDownstreamPause(path[index], m->line);
            break;
        case 8:
        case 9:
            registerWait(s);
            break;
        case 10:
        case 11:
            /* Only the receiver operates its block, in its own frame or as a root. */
            if (! s->blocked[up] || chance(20))
                block(s, up, chance(50));
            else
                unblock(s, up);
            break;
        case 12:
            if (! s->next_init && index + 1 < kTunnels && m->slot[index + 1].inits == 0)
            {
                s->next_init = true;
                TRACE("L%d %c late Init\n", (int) (m - lines), 'A' + index);
                s->init_first = ! m->closing;
                tunnelNextUpstreamInit(path[index], m->line);
            }
            break;
        case 13:
            if (chance(25))
            {
                closeSlot(s);
                if (own)
                    return;
            }
            break;
        case 14:
            if (chance(40) && index != m->creator && s->next_init && index + 1 < kTunnels)
            {
                s->leaving      = true;
                s->leave_serial = ++serial;
                m->mixed        = true;
                ++stat_transparent;
                tunnelMakeTransparent(path[index], m->line, cleanupTransparent);
                if (own)
                    return;
            }
            break;
        case 15:
            if (! quiescing && chance(20))
                openLine(chance(60) ? 0 : index);
            break;
        }
    }
}

static void onInit(tunnel_t *t, line_t *l)
{
    const int i = indexOf(t);
    model_t  *m = modelOf(l);
    slot_t   *s = &m->slot[i];
    twfRequire(s->inits == 0 && ! s->attached && ! s->dead, "I2: Init delivered twice");
    twfRequire(i > 0 && lineTunnelIsAttached(l, path[i - 1]), "I2: Init without its predecessor");
    twfRequire(! quiescing, "I2: Init delivered after quiescence");
    twfRequireLineStateZeroed(l, t, "stale line state at Init");
    s->attached = true;
    ++s->inits;
    *(uint8_t *) lineGetState(l, t) = 1;
    s                               = enter(t, l);
    if (i + 1 < kTunnels && chance(75))
    {
        s->next_init  = true;
        s->init_first = ! m->closing;
        tunnelNextUpstreamInit(t, l);
    }
    act(i, m, true, true, false);
    leave(s);
}

static void onPayload(tunnel_t *t, line_t *l, sbuf_t *buf, bool up)
{
    const int i = indexOf(t);
    model_t  *m = modelOf(l);
    tag_t     tag;
    memoryCopy(&tag, sbufGetRawPtr(buf), sizeof(tag));
    slot_t *s = enter(t, l);
    TRACE("L%d %c got payload %u from %c %s ctl %u (got %u)\n",
          (int) (m - lines),
          'A' + i,
          tag.seq,
          'A' + tag.sender,
          up ? "up" : "down",
          tag.controls,
          s->got_controls[up]);
    twfRequire(tag.line == m - lines && tag.generation == m->generation && tag.up == up, "I3: payload changed lines");
    twfRequire(up ? tag.sender < i : tag.sender > i, "I3: payload arrived from the wrong side");
    twfRequire(! s->blocked[up], "I6: a blocked receiver got a payload");
    twfRequire(s->leave_serial == 0 || tag.serial < s->leave_serial,
               "I2: input submitted after a cleanup request reached the retiring protocol");
    /* I3: submissions of one sender arrive in order. Output of a relay that became
     * transparent precedes the traffic which then passes straight through it. */
    if (s->last_sender[up] != kNoneSender)
    {
        if (tag.sender == s->last_sender[up])
            twfRequire(tag.seq > s->last_seq[up], "I3: payloads of one sender were reordered");
        else
            twfRequire(up ? tag.sender < s->last_sender[up] : tag.sender > s->last_sender[up],
                       "I3: a transparent relay's own output arrived after traffic passing through it");
    }
    for (int k = up ? i - 1 : i + 1; k != tag.sender; k += up ? -1 : 1)
        twfRequire(m->slot[k].was_transparent, "I3: payload skipped a protocol slot");
    if (! m->mixed && ! m->closing)
    {
        if (! s->ever_blocked[up])
            twfRequire(tag.controls == s->got_controls[up], "I3: payload and control events were reordered");
        else
            twfRequire(tag.controls <= s->got_controls[up], "I3: payload overtook an earlier control event");
    }
    s->last_sender[up] = tag.sender;
    s->last_seq[up]    = tag.seq;
    twfRequire(m->slot[tag.sender].outstanding[up] != 0, "I4: payload delivered twice");
    --m->slot[tag.sender].outstanding[up];
    lineReuseBuffer(l, buf);
    if (chance(45) && (up ? s->next_init : i != m->creator))
        sendPayload(s, up);
    act(i, m, true, up, false);
    leave(s);
}

static void onPayloadUp(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    onPayload(t, l, buf, true);
}

static void onPayloadDown(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    onPayload(t, l, buf, false);
}

static void onControl(tunnel_t *t, line_t *l, bool up)
{
    model_t *m = modelOf(l);
    slot_t  *s = enter(t, l);
    ++s->got_controls[up];
    TRACE("L%d %c got control %u %s\n", (int) (m - lines), 'A' + s->index, s->got_controls[up], up ? "up" : "down");
    act(s->index, m, true, up, false);
    leave(s);
}

static void checkControl(tunnel_t *t, line_t *l, bool up, bool pause)
{
    model_t *m = modelOf(l);
    slot_t  *s = &m->slot[indexOf(t)];
    if (! m->mixed && ! m->closing)
        twfRequire(pause == ((s->got_controls[up] & 1U) == 0), "I3: control events were reordered or lost");
    onControl(t, l, up);
}

static void onPauseUp(tunnel_t *t, line_t *l)
{
    checkControl(t, l, true, true);
}
static void onPauseDown(tunnel_t *t, line_t *l)
{
    checkControl(t, l, false, true);
}
static void onResumeUp(tunnel_t *t, line_t *l)
{
    checkControl(t, l, true, false);
}
static void onResumeDown(tunnel_t *t, line_t *l)
{
    checkControl(t, l, false, false);
}

static void onFinish(tunnel_t *t, line_t *l, bool up)
{
    model_t  *m = modelOf(l);
    slot_t   *s = enter(t, l);
    const int i = s->index;
    TRACE("L%d %c Finish %s next_init %d next inits %u runnable %zu up %zu pending_init %d\n",
          (int) (m - lines),
          'A' + i,
          up ? "up" : "down",
          s->next_init,
          i + 1 < kTunnels ? m->slot[i + 1].inits : 0,
          l->runnable_event_count,
          l->runnable_upstream_count,
          l->pending_init != NULL);
    twfRequire(++s->finishes == 1, "I5: Finish delivered twice");
    twfRequire(m->closing || l->aborting || quiescing, "I5: Finish without a close");
    twfRequire(! s->paced[up] || l->aborting || quiescing, "I4: Finish overtook input which a paced receiver holds");
    if (s->settling[up] && ! l->aborting && ! quiescing)
    {
        twfRequire(outputIsRefused(s->wait_companion, s->wait_up, 0),
                   "I4: Finish overtook input which waits for output that still moves");
        ++stat_refused;
    }
    ++stat_finishes;
    /* I4: accepted input toward a live, unblocked receiver precedes Finish. */
    if (! l->aborting && ! quiescing && ! s->blocked[up])
    {
        for (int k = up ? i - 1 : i + 1; k >= 0 && k < kTunnels; k += up ? -1 : 1)
        {
            if (m->slot[k].outstanding[up] != 0)
            {
                printError("seed %llu line %d receiver %d sender %d up %d outstanding %u\n",
                           (unsigned long long) seed_now,
                           (int) (m - lines),
                           i,
                           k,
                           up,
                           m->slot[k].outstanding[up]);
                twfRequire(false, "I4: Finish overtook an accepted payload");
            }
            if (! m->slot[k].was_transparent)
                break;
        }
    }
    if (up && s->next_init && s->init_first && ! l->aborting && ! quiescing)
        twfRequire(m->slot[i + 1].inits == 1, "I4: Finish overtook the Init this slot had submitted");
    dropWait(s);
    act(i, m, true, up, true);
    dropWait(s);
    retire(s, false);
    if (up)
    {
        twfRequire(i != m->creator, "I5: the creator received an upstream Finish");
        if (s->next_init)
            tunnelNextUpstreamFinish(t, l);
    }
    else if (i != m->creator)
        tunnelPrevDownstreamFinish(t, l);
    leave(s);
}

static void onFinishUp(tunnel_t *t, line_t *l)
{
    onFinish(t, l, true);
}
static void onFinishDown(tunnel_t *t, line_t *l)
{
    onFinish(t, l, false);
}

static bool dispatcherIdle(void)
{
    const tunnel_dispatch_t *d = &env.worker.dispatch;
    return twfWorkerRunnableCount(&env) == 0 && d->aborts == NULL && ! wloopDeferPending(&d->wake) &&
           (d->feedback_ready.next == NULL || list_empty(&d->feedback_ready));
}

static void releaseDeadLines(void)
{
    for (int i = 0; i < kLines; ++i)
    {
        model_t *m = &lines[i];
        if (m->line == NULL || lineIsAlive(m->line) || m->line->backlog_count != 0)
            continue;
        if (atomicLoadU32Relaxed(&m->line->allocation_refs) != 1)
            continue; // Another line's decision can still hold this allocation.
        for (int k = 0; k < kTunnels; ++k)
        {
            const slot_t *s = &m->slot[k];
            twfRequire(! s->attached || s->cleanups == 1, "I5: a participant was never cleaned");
        }
        if (m->line->aborting)
            ++stat_aborts;
        twfReleaseObservedLine(m->line);
        m->line = NULL;
        ++m->generation;
    }
}

static void settle(void)
{
    unsigned turns = 0;
    while (! dispatcherIdle() || (paced_slots != 0 && ! quiescing))
    {
        discard wloopProcessEvents(env.loop, 0);
        twfRequire(++turns < kSettleCap, "I9: the dispatcher never became idle (lost wake or livelock)");
    }
}

/* Between roots with an empty worker FIFO. */
static void checkQuiet(void)
{
    twfRequire(env.worker.dispatch.active == NULL && ! env.worker.dispatch.driving, "dispatcher still active");
    for (int i = 0; i < kLines; ++i)
    {
        model_t *m = &lines[i];
        if (m->line == NULL)
            continue;
        line_t *l = m->line;
        if (m->closing || l->aborting)
        {
            twfRequire(! lineIsAlive(l), "I5: a closed line kept a participant");
            continue;
        }
        for (int up = 0; up < 2; ++up)
        {
            bool blocked = false;
            for (int k = 0; k < kTunnels; ++k)
                blocked |= m->slot[k].attached && m->slot[k].blocked[up] && ! m->slot[k].transparent;
            for (int k = 0; k < kTunnels && ! blocked; ++k)
                twfRequire(m->slot[k].outstanding[up] == 0, "I4: an accepted payload was lost on a live line");
            if (! blocked)
                twfRequire(! tunnelPayloadPending(l, up), "I4: a queue charge leaked");
        }
        for (int k = 0; k < kTunnels; ++k)
        {
            slot_t *s = &m->slot[k];
            if (s->wait_kind == kWaitNone)
                continue;
            twfRequire(tunnelFeedbackPending(&s->wait), "I7: a decision vanished without running");
            const bool unsettled =
                (s->wait_kind == kWaitPayload && tunnelPayloadPending(l, s->wait_up)) ||
                (s->wait_kind == kWaitOutput && tunnelPayloadPending(s->wait_companion->line, s->wait_up)) ||
                (s->wait_kind == kWaitRefusal && tunnelPayloadPending(l, s->wait_up) &&
                 ! outputIsRefused(m, s->wait_up, 0)) ||
                (s->wait_kind == kWaitReceiver && tunnelReceiverPayloadPending(path[k], l, s->wait_up)) ||
                (s->wait_kind == kWaitNeighbor && tunnelNeighborPayloadBlocked(path[k], l, s->wait_up));
            if (! unsettled)
                printError("seed %llu line %d slot %d wait kind %d up %d\n",
                           (unsigned long long) seed_now,
                           i,
                           k,
                           (int) s->wait_kind,
                           s->wait_up);
            twfRequire(unsettled, "I7: lost wakeup, a ready decision never ran");
        }
    }
}

static void rootBody(void *context)
{
    discard  context;
    unsigned n = 1 + rnd(4);
    while (n-- != 0)
        act((int) rnd(kTunnels), NULL, false, false, false);
}

static void unblockAll(void)
{
    for (int i = 0; i < kLines; ++i)
        for (int k = 0; k < kTunnels; ++k)
            for (int up = 0; up < 2; ++up)
            {
                slot_t *s = &lines[i].slot[k];
                if (lines[i].line == NULL || ! s->blocked[up] || ! actingAllowed(s, false))
                    continue;
                unblock(s, up);
            }
}

static void closeAll(void)
{
    for (int i = 0; i < kLines; ++i)
    {
        model_t *m = &lines[i];
        if (m->line == NULL)
            continue;
        for (int n = 0; n < kTunnels; ++n)
        {
            slot_t *s = &m->slot[(n + (int) rnd(kTunnels)) % kTunnels];
            if (m->line != NULL && lineIsAlive(m->line) && actingAllowed(s, false))
            {
                closeSlot(s);
                break;
            }
        }
        slot_t *owner = &m->slot[m->creator];
        if (m->line != NULL && lineIsAlive(m->line) && actingAllowed(owner, false))
            closeSlot(owner);
    }
}

static void run(uint64_t seed)
{
    seed_now = seed;
    rng      = seed * 0x9E3779B97F4A7C15ULL + 0xD1B54A32D192ED03ULL;
    for (int i = 0; i < 8; ++i)
        discard rnd(2);
    stringNPrintf(case_name, sizeof(case_name), "dispatch model, seed %llu", (unsigned long long) seed);
    twfSetCase(case_name);
    big_payloads = chance(15);
    heavy        = chance(30);
    quiescing    = false;
    grant_count  = 0;
    budget       = 0;

    unsigned roots = 5 + rnd(60);
    while (roots-- != 0)
    {
        budget = 5 + (int) rnd(chance(20) ? 300 : 40);
        if (chance(50))
            wloopInvokeNormalCallback(env.loop, rootBody, NULL);
        else
            rootBody(NULL);
        if (chance(heavy ? 25 : 60))
            discard wloopProcessEvents(env.loop, 0);
        if (chance(heavy ? 8 : 35))
        {
            settle();
            budget = 0;
            checkQuiet();
            releaseDeadLines();
        }
    }

    if (chance(50))
    {
        /* Ordinary end: release every block, then close from random sides. */
        settle();
        budget = 0;
        for (int i = 0; i < 4; ++i)
        {
            unblockAll();
            settle();
        }
        checkQuiet();
        releaseDeadLines();
        closeAll();
        settle();
        checkQuiet();
    }
    else
    {
        /* Shutdown with work, gates, grants and decisions still pending. */
        budget    = 20;
        quiescing = true;
        tunnelDispatchQuiesce(&env.worker);
        closeAll();
        budget = 0;
        tunnelDispatchDrain(&env.worker);
        closeAll();
        for (int i = 0; i < kLines; ++i)
            twfRequire(lines[i].line == NULL || ! lineIsAlive(lines[i].line), "I10: a line survived the worker drain");
        env.worker.dispatch   = (tunnel_dispatch_t) {0};
        env.loop->on_boundary = NULL;
    }
    for (int i = 0; i < kLines; ++i)
        for (int k = 0; k < kTunnels; ++k)
            twfRequire(! tunnelFeedbackPending(&lines[i].slot[k].wait), "I7: a decision outlived its line");
    releaseDeadLines();
    for (int i = 0; i < kLines; ++i)
        twfRequire(lines[i].line == NULL, "I5: a dead line kept an allocation reference");
    for (unsigned i = 0; i < grant_count; ++i)
        twfRequire(grants[i].settles == 1, "I8: a grant was never settled");
    twfRequireNoLeakedBuffers();
}

int main(int argc, char **argv)
{
    uint64_t first = argc > 1 ? strtoull(argv[1], NULL, 10) : 1;
    uint64_t runs  = argc > 2 ? strtoull(argv[2], NULL, 10) : 1000;
    tracing        = argc > 3;
    if (tracing)
        setvbuf(stdout, NULL, _IOLBF, 0);
    twfWorkerEnvSetup(&env, 65536, 0);
    node_t node = {.type = (char *) "DispatchModel", .layer_group = kNodeLayer4};
    for (int i = 0; i < kTunnels; ++i)
    {
        tunnel_t *t = tunnelCreate(&node, 0, 1);
        twfRequire(t != NULL, "fixture tunnel allocation failed");
        path[i] = t;
        if (i != 0)
            tunnelBind(path[i - 1], t);
        t->fnInitU    = onInit;
        t->fnPayloadU = onPayloadUp;
        t->fnPayloadD = onPayloadDown;
        t->fnPauseU   = onPauseUp;
        t->fnPauseD   = onPauseDown;
        t->fnResumeU  = onResumeUp;
        t->fnResumeD  = onResumeDown;
        t->fnFinishU  = onFinishUp;
        t->fnFinishD  = onFinishDown;
    }
    tunnel_t       *nodes[] = {path[3], path[0], path[5], path[1], path[4], path[2]};
    tunnel_chain_t *chain   = twfChainCreate(nodes, ARRAY_SIZE(nodes), false);
    /* A circle of paced receivers with a closing producer behind it. */
    run(100879);
    for (uint64_t i = 0; i < runs; ++i)
        run(first + i);
    printf("runs %llu lines %llu payloads %llu queued %llu closes %llu finishes %llu transparent %llu blocks %llu "
           "paced %llu settling %llu past a refusal %llu "
           "decisions %llu aborts %llu\n",
           (unsigned long long) runs,
           (unsigned long long) stat_lines,
           (unsigned long long) stat_payloads,
           (unsigned long long) stat_queued,
           (unsigned long long) stat_closes,
           (unsigned long long) stat_finishes,
           (unsigned long long) stat_transparent,
           (unsigned long long) stat_blocks,
           (unsigned long long) stat_paced,
           (unsigned long long) stat_settling,
           (unsigned long long) stat_refused,
           (unsigned long long) stat_waits,
           (unsigned long long) stat_aborts);
    twfChainDestroy(chain);
    for (int i = 0; i < kTunnels; ++i)
        tunnelDestroy(path[i]);
    twfWorkerEnvTeardown(&env);
    return 0;
}
