/* Establish MSVC compatibility types before lwIP can define fallback types. */
#include "wdef.h"

#include "capacity_internal.h"
#include "engine_internal.h"
#include "packet_batch.h"
#include "pool_cache_internal.h"
#include "port_registry.h"
#include "shared_pools.h"
#include "wmem.h"

#include "lwip/instance.h"
#include "lwip/netif.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/timeouts.h"

#include <assert.h>

/* sys.h intentionally hides this declaration for NO_SYS, but our protected
 * allocators and Windows clock still require exclusive process bootstrap. */
void sys_init(void);
void wwLwipPortCleanup(void);

struct ww_lwip_engine_s
{
    uint8_t                    owner;
    struct wloop_s            *loop;
    unsigned                   depth;
    bool                       dispatching;
    lwip_instance_t           *instance;
    bool                       quiesced;
    struct tcp_pcb            *receive_members;
    uint32_t                   receive_budget;
    uint32_t                   receive_connections;
    uint32_t                   receive_share;
    bool                       receive_rebalance;
    packet_batch_participant_t receive_batch;
    ww_lwip_wake_fn            wake;
    void                      *wake_argument;
    ww_lwip_pool_cache_t       pool_cache;
};

static size_t   control_size;
static bool     shared_initialized;
static uint32_t default_receive_budget = WW_LWIP_DEFAULT_RECEIVE_BUDGET;

static void engineFlushAcks(ww_lwip_engine_t *engine);

void wwLwipEngineSetDefaultReceiveBudget(uint32_t budget)
{
    assert(! shared_initialized && wwLwipEngineCurrent() == NULL);
    assert(budget == 0 || (budget >= WW_LWIP_MIN_RECEIVE_WINDOW && budget <= 1024U * 1024U * 1024U));
    default_receive_budget = budget;
}

void wwLwipEngineSharedInit(void)
{
    LWIP_ASSERT("exclusive shared bootstrap", ! shared_initialized && wwLwipEngineCurrent() == NULL);
    sys_init();
    wwLwipCapacityInitialize();
    wwLwipPortsInitialize();
    const size_t bytes = lwip_instance_size();
    if (bytes == 0 || bytes > SIZE_MAX - sizeof(ww_lwip_engine_t) || lwip_instance_shared_init() != ERR_OK)
        LWIP_PLATFORM_ASSERT("cannot initialize shared SYNapse storage");
    control_size       = sizeof(ww_lwip_engine_t) + bytes;
    shared_initialized = true;
}

void wwLwipEngineSharedCleanup(void)
{
    LWIP_ASSERT("shared cleanup outside stack execution", wwLwipEngineCurrent() == NULL);
    LWIP_ASSERT("IPv4 reassembly fully released", wwLwipReassemblyUsage(4) == 0);
    LWIP_ASSERT("IPv6 reassembly fully released", wwLwipReassemblyUsage(6) == 0);
    if (lwip_instance_shared_shutdown() != ERR_OK)
        LWIP_PLATFORM_ASSERT("SYNapse still has live instances or shared allocations");
    wwLwipCapacityCleanup();
    wwLwipPortCleanup();
    wwLwipPortsFinalize();
    shared_initialized = false;
}

size_t wwLwipEngineControlSize(void)
{
    return control_size;
}

ww_lwip_engine_t *wwLwipEngineCurrent(void)
{
    return lwip_instance_user_data(lwip_instance_current());
}

ww_lwip_pool_cache_t *wwLwipEnginePoolCache(void)
{
    ww_lwip_engine_t *engine = wwLwipEngineCurrent();
    assert(engine == NULL || wwLwipEngineOwnerIsCurrent(engine->owner, engine->loop));
    return engine != NULL ? &engine->pool_cache : NULL;
}

void wwLwipEngineAssertCurrent(void)
{
    ww_lwip_engine_t *engine = wwLwipEngineCurrent();
    if (engine == NULL || ! wwLwipEngineOwnerIsCurrent(engine->owner, engine->loop))
        LWIP_PLATFORM_ASSERT("lwIP engine requires its owner event worker");
}

bool wwLwipEngineEnter(ww_lwip_engine_t *engine, ww_lwip_engine_t **previous)
{
    if (! wwLwipEngineOwnerIsCurrent(engine->owner, engine->loop))
        return false;
    ww_lwip_engine_t *current = wwLwipEngineCurrent();
    if (lwip_instance_enter(engine->instance) != ERR_OK)
        return false;
    *previous = current;
    ++engine->depth;
    return true;
}

static void engineLeave(ww_lwip_engine_t *engine, ww_lwip_engine_t *previous, bool notify)
{
    LWIP_ASSERT("balanced engine scope", wwLwipEngineCurrent() == engine && engine->depth != 0);
    if (engine->depth == 1 && engine->receive_rebalance && ! tcp_ack_batch_active() && ! engine->dispatching &&
        ! engine->quiesced)
        engineFlushAcks(engine);
    --engine->depth;
    lwip_instance_leave(engine->instance);
    LWIP_ASSERT("matching enclosing engine", wwLwipEngineCurrent() == previous);
    (void) previous;
    if (notify && engine->depth == 0 && ! engine->quiesced && engine->wake != NULL)
        engine->wake(engine, engine->wake_argument);
}

void wwLwipEngineLeave(ww_lwip_engine_t *engine, ww_lwip_engine_t *previous)
{
    engineLeave(engine, previous, true);
}

uint32_t wwLwipEngineNextTimeout(ww_lwip_engine_t *engine)
{
    if (! wwLwipEngineOwnerIsCurrent(engine->owner, engine->loop))
        return SYS_TIMEOUTS_SLEEPTIME_INFINITE;
    return lwip_instance_next_timeout(engine->instance);
}

void wwLwipEngineSetWake(ww_lwip_engine_t *engine, ww_lwip_wake_fn wake, void *argument)
{
    LWIP_ASSERT("wake owner", wwLwipEngineOwnerIsCurrent(engine->owner, engine->loop));
    LWIP_ASSERT("no rearm after quiescence", wake == NULL || ! engine->quiesced);
    engine->wake          = wake;
    engine->wake_argument = argument;
}

void wwLwipEngineQuiesce(ww_lwip_engine_t *engine)
{
    if (! wwLwipEngineOwnerIsCurrent(engine->owner, engine->loop) || engine->depth != 0 ||
        lwip_instance_quiesce(engine->instance) != ERR_OK)
        LWIP_PLATFORM_ASSERT("quiesce requires an idle owner outside a receive batch");
    engine->quiesced      = true;
    engine->wake          = NULL;
    engine->wake_argument = NULL;
}

void wwLwipEngineBeginAckBatch(ww_lwip_engine_t *engine)
{
    assert(engine != NULL && engine->depth == 0 && ! engine->dispatching && ! engine->quiesced);
    ww_lwip_engine_t *previous;
    if (! wwLwipEngineEnter(engine, &previous) || tcp_ack_batch_begin() != ERR_OK)
        LWIP_PLATFORM_ASSERT("ACK batch requires its idle owner event worker");
    engineLeave(engine, previous, false);
}

static void engineReceiveBatchBegin(void *context)
{
    wwLwipEngineBeginAckBatch(context);
}

static void engineReceiveBatchEnd(void *context)
{
    wwLwipEngineEndAckBatch(context);
}

bool wwLwipEngineJoinReceiveBatch(ww_lwip_engine_t *engine)
{
    assert(engine != NULL && wwLwipEngineOwnerIsCurrent(engine->owner, engine->loop));
    return packetBatchJoin(&engine->receive_batch);
}

static void engineUpdateReceiveShare(ww_lwip_engine_t *engine)
{
    const uint32_t previous = engine->receive_share;
    engine->receive_share =
        engine->receive_connections == 0
            ? TCP_WND
            : LWIP_MIN(TCP_WND,
                       LWIP_MAX(WW_LWIP_MIN_RECEIVE_WINDOW, engine->receive_budget / engine->receive_connections));
    /* Joining never enlarges a share. Retiring members at either clamp also
     * leaves every advertised target unchanged, so no member scan is needed. */
    if (engine->receive_connections == 0)
        engine->receive_rebalance = false;
    else if (engine->receive_share > previous)
        engine->receive_rebalance = true;
}

uint32_t wwLwipTcpReceiveWindow(struct tcp_pcb *pcb)
{
    ww_lwip_engine_t *current_engine = wwLwipEngineCurrent();
    assert(current_engine != NULL && pcb->instance == current_engine->instance && pcb->state != LISTEN);
    if (current_engine->receive_budget == 0 || pcb->state == CLOSED || pcb->state == TIME_WAIT)
        return pcb->rcv_wnd;
    if (pcb->ww_receive_previous == NULL)
    {
        pcb->ww_receive_next     = current_engine->receive_members;
        pcb->ww_receive_previous = &current_engine->receive_members;
        if (pcb->ww_receive_next != NULL)
            pcb->ww_receive_next->ww_receive_previous = &pcb->ww_receive_next;
        current_engine->receive_members = pcb;
        ++current_engine->receive_connections;
        engineUpdateReceiveShare(current_engine);
    }
    assert(current_engine->receive_connections > 0 && pcb->rcv_wnd <= TCP_WND_MAX(pcb));
    const uint32_t share = LWIP_MIN((uint32_t) TCP_WND_MAX(pcb), current_engine->receive_share);
    const uint32_t held  = TCP_WND_MAX(pcb) - pcb->rcv_wnd;
    if (share < TCP_WND_MAX(pcb) && ! pcb->ww_receive_limited)
    {
        pcb->ww_receive_limited = 1;
        /* Earlier unbounded output may have advanced the speculative edge
         * before failing. Start from the successful wire promise once; later
         * output commits its logical edge to avoid cumulative scale rounding. */
        pcb->rcv_ann_right_edge = pcb->rcv_advertised_valid ? pcb->rcv_advertised_edge : pcb->rcv_nxt;
    }
    return held < share ? LWIP_MIN((uint32_t) pcb->rcv_wnd, share - held) : 0;
}

void wwLwipTcpPrepareReceiveWindow(struct tcp_pcb *pcb)
{
    if (! pcb->ww_receive_limited)
        discard wwLwipTcpReceiveWindow(pcb);
    if (pcb->ww_receive_limited)
        tcp_update_rcv_ann_wnd(pcb);
}

void wwLwipEngineForgetReceive(struct tcp_pcb *pcb)
{
    ww_lwip_engine_t *current_engine = wwLwipEngineCurrent();
    assert(current_engine != NULL && pcb->instance == current_engine->instance);
    if (pcb->ww_receive_previous != NULL)
    {
        *pcb->ww_receive_previous = pcb->ww_receive_next;
        if (pcb->ww_receive_next != NULL)
            pcb->ww_receive_next->ww_receive_previous = pcb->ww_receive_previous;
        pcb->ww_receive_previous = NULL;
        pcb->ww_receive_next     = NULL;
        assert(current_engine->receive_connections > 0);
        --current_engine->receive_connections;
        engineUpdateReceiveShare(current_engine);
    }
}

static void engineRebalanceReceiveWindows(ww_lwip_engine_t *engine)
{
    engine->receive_rebalance = false;
    /* Recalculation cannot call a neighbour or free a PCB. Collect ACK intent
     * first; the existing pop-before-output queue handles callback retirement. */
    for (struct tcp_pcb *pcb = engine->receive_members; pcb != NULL; pcb = pcb->ww_receive_next)
    {
        if (pcb->state == ESTABLISHED && pcb->rcv_advertised_valid &&
            TCP_SEQ_LEQ(pcb->rcv_advertised_edge, pcb->rcv_nxt))
        {
            tcp_update_rcv_ann_wnd(pcb);
            if (RCV_WND_SCALE(pcb, pcb->rcv_ann_wnd) != 0)
            {
                tcp_ack_now(pcb);
                tcp_ack_batch_queue(pcb);
            }
        }
    }
}

static void engineFlushAcks(ww_lwip_engine_t *engine)
{
    assert(wwLwipEngineCurrent() == engine && ! engine->dispatching);
    engine->dispatching = true;
    do
    {
        if (engine->receive_rebalance)
            engineRebalanceReceiveWindows(engine);
        /* A larger share can reopen a window even outside a receive burst.
         * During a burst both sources share SYNapse's one pending list. */
        const err_t result = tcp_ack_batch_active() ? tcp_ack_batch_end() : tcp_ack_batch_flush();
        if (result != ERR_OK)
            LWIP_PLATFORM_ASSERT("recursive ACK batch flush");
    } while (engine->receive_rebalance);
    engine->dispatching = false;
}

void wwLwipEngineEndAckBatch(ww_lwip_engine_t *engine)
{
    assert(engine != NULL && engine->depth == 0 && ! engine->dispatching);
    ww_lwip_engine_t *previous;
    if (! wwLwipEngineEnter(engine, &previous))
        LWIP_PLATFORM_ASSERT("ACK batch requires its owner event worker");
    assert(tcp_ack_batch_active());
    engineFlushAcks(engine);
    wwLwipEngineLeave(engine, previous);
}

ww_lwip_engine_t *wwLwipEngineCreate(uint8_t owner, struct wloop_s *loop)
{
    if (! shared_initialized || ! wwLwipEngineOwnerIsCurrent(owner, loop))
    {
        return NULL;
    }
    ww_lwip_engine_t *engine = memoryAllocateZero(control_size);
    engine->owner            = owner;
    engine->loop             = loop;
    engine->receive_budget   = default_receive_budget;
    engine->receive_share    = TCP_WND;
    engine->receive_batch    = (packet_batch_participant_t) {
           .begin = engineReceiveBatchBegin, .end = engineReceiveBatchEnd, .context = engine};
    wwLwipPoolCacheInitialize(&engine->pool_cache);
    engine->instance = lwip_instance_create(engine + 1, control_size - sizeof(*engine), engine);
    if (engine->instance == NULL)
    {
        wwLwipPoolCacheDestroy(&engine->pool_cache);
        memoryFree(engine);
        return NULL;
    }
    return engine;
}

int wwLwipEngineInput(ww_lwip_engine_t *engine, struct pbuf *packet, struct netif *netif)
{
    ww_lwip_engine_t *previous;
    if (! wwLwipEngineEnter(engine, &previous))
    {
        return ERR_ARG;
    }
    if (engine->quiesced || engine->dispatching)
    {
        wwLwipEngineLeave(engine, previous);
        return ERR_ARG;
    }
    engine->dispatching = true;
    const err_t result  = lwip_instance_input(engine->instance, packet, netif);
    engine->dispatching = false;
    wwLwipEngineLeave(engine, previous);
    return result;
}

void wwLwipEngineCheckTimeouts(ww_lwip_engine_t *engine)
{
    ww_lwip_engine_t *previous;
    if (! wwLwipEngineEnter(engine, &previous))
    {
        return;
    }
    if (! engine->quiesced && ! engine->dispatching)
    {
        engine->dispatching = true;
        discard lwip_instance_poll(engine->instance, MEMP_NUM_SYS_TIMEOUT);
        engine->dispatching = false;
    }
    wwLwipEngineLeave(engine, previous);
}

void wwLwipEngineDestroy(ww_lwip_engine_t *engine)
{
    assert(engine->receive_batch.batch == NULL);
    wwLwipEngineQuiesce(engine);
    if (lwip_instance_destroy(engine->instance) != ERR_OK)
        LWIP_PLATFORM_ASSERT("SYNapse instance still busy at engine destruction");
    LWIP_ASSERT("receive-window membership fully released",
                engine->receive_members == NULL && engine->receive_connections == 0);
    wwLwipPoolCacheDestroy(&engine->pool_cache);
    memoryFree(engine);
}
