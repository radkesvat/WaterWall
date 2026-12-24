/*
 * Covers: packetstoconnection receive batch; the explicit inputs, callbacks and expected results below
 * define this suite.
 * Cases: caseBatchAndPause, caseDeferredReceiveCreditAcks, caseReentryAndFin, caseCloseDuringDelivery,
 * caseBoundAndCancellation, caseDetachedReceiveCredit,
 * caseRefusalThenRetry, caseReusePadding, caseReuseFallback, caseReuseRefusal; the driver lists the
 * remaining cases
 * CTest: waterwall.packetstoconnection_receive_batch_unit
 */
/* PTC receive staging stays owned by the line until deferred delivery. */
#include "PacketsToConnection/structure.h"
#include "capacity.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/lwip/lwip_test_runtime.h"
#include "fixtures/managed_lines.h"
#include "wloop_internal.h"

typedef struct fixture_s
{
    twf_worker_env_t          env;
    tunnel_t                 *ptc;
    tunnel_t                 *next;
    tunnel_chain_t           *chain;
    line_t                   *line;
    ww_lwip_engine_t         *engine;
    interface_route_context_t route;
    uint32_t                  submitted;
    uint32_t                  delivered;
    unsigned                  payloads;
    unsigned                  finishes;
    unsigned                  write_pauses;
    bool                      inject_on_init;
    bool                      close_on_init;
    bool                      close_on_payload;
    bool                      pause_on_payload;
    unsigned                  feedback_count;
    uint16_t                  prepend;
    sbuf_t                   *expected_buffer;
    unsigned                  window_acks;
    uint16_t                  last_window;
    uint32_t                  last_ack;
    bool                      record_credit_output;
    unsigned                  paced_turns; // Payloads after which the service holds its input for a turn.
    bool                      refuse_after_pace;
    wloop_deferred_t          pace_wake;
} fixture_t;

typedef struct queued_task_s
{
    line_t           *line;
    tunnel_t         *tunnel;
    LineTaskFnNoBuf   callback;
    LineTaskFnWithBuf buffered_callback;
    sbuf_t           *buffer;
} queued_task_t;

static fixture_t    *fixture;
static queued_task_t tasks[1024];
static unsigned      task_count;
static bool          reject_task;
static bool          custom_inputs;
static struct pbuf  *captured_input;

int __wrap_wwLwipEngineInput(ww_lwip_engine_t *engine, struct pbuf *p, struct netif *netif);
int __wrap_wwLwipEngineInput(ww_lwip_engine_t *engine, struct pbuf *p, struct netif *netif)
{
    discard netif;
    twfRequire(engine == fixture->engine && engine == wwLwipEngineCurrent(), "RX wrapping lost its owner engine");
    twfRequire(captured_input == NULL, "RX wrapping overwrote an unclaimed packet");
    captured_input = p;
    return ERR_OK;
}

static struct pbuf *makeCustomInput(sbuf_t *buf, uint16_t length, uint16_t trim_left, uint16_t trim_right)
{
    const uint32_t header = 40 + trim_left;
    const uint32_t total  = header + length + trim_right;
    if (buf == NULL)
        buf = bufferpoolGetBestFit(fixture->env.pool, total, bufferpoolGetLargeBufferPadding(fixture->env.pool));
    twfRequire(sbufGetWritableCapacity(buf) >= total && total <= UINT16_MAX, "invalid custom RX fixture");
    sbufSetLength(buf, total);
    uint8_t *bytes = sbufGetMutablePtr(buf);
    memoryZero(bytes, total);
    bytes[0] = 0x45;
    bytes[9] = IP_PROTO_TCP;
    PUT_BE16(bytes + 2, total);
    for (uint32_t i = 0; i < length; ++i)
        bytes[header + i] = (uint8_t) (fixture->submitted + i);
    ptcReceiveAdmissionTestSubmitPacketToStack(buf, &fixture->route.netif);
    struct pbuf *p = captured_input;
    captured_input = NULL;
    twfRequire(p != NULL && ((my_custom_pbuf_t *) p)->sbuf == buf, "fixture did not retain the original RX sbuf");
    twfRequire(pbuf_remove_header(p, header) == 0, "RX fixture could not strip headers/overlap");
    pbuf_realloc(p, length);
    return p;
}

line_task_submit_result_e __wrap_lineScheduleTask(line_t *line, LineTaskFnNoBuf callback, tunnel_t *tunnel,
                                                  LineTaskCancelFn on_cancel);
line_task_submit_result_e __wrap_lineScheduleTaskWithBuf(line_t *line, LineTaskFnWithBuf callback, tunnel_t *tunnel,
                                                         sbuf_t *buffer, LineTaskCancelFn on_cancel);
line_task_submit_result_e __wrap_lineScheduleTask(line_t *line, LineTaskFnNoBuf callback, tunnel_t *tunnel,
                                                  LineTaskCancelFn on_cancel)
{
    twfRequire(on_cancel == NULL, "receive scheduling installed an owner-unsafe cancellation callback");
    if (reject_task)
        return kLineTaskSubmitRejectedSettled;
    twfRequire(task_count < ARRAY_SIZE(tasks), "receive task queue overflow");
    lineRef(line);
    tasks[task_count++] = (queued_task_t) {.line = line, .tunnel = tunnel, .callback = callback};
    return kLineTaskSubmitAcceptedAsync;
}

/* Also model the original per-pbuf scheduling path, so the before-fix fixture
 * fails on the batching assertion rather than requiring a running scheduler. */
line_task_submit_result_e __wrap_lineScheduleTaskWithBuf(line_t *line, LineTaskFnWithBuf callback, tunnel_t *tunnel,
                                                         sbuf_t *buffer, LineTaskCancelFn on_cancel)
{
    twfRequire(on_cancel == NULL, "unexpected buffered cancellation callback");
    if (reject_task)
    {
        lineReuseBuffer(line, buffer);
        return kLineTaskSubmitRejectedSettled;
    }
    twfRequire(task_count < ARRAY_SIZE(tasks), "buffered receive task queue overflow");
    lineRef(line);
    tasks[task_count++] =
        (queued_task_t) {.line = line, .tunnel = tunnel, .buffered_callback = callback, .buffer = buffer};
    return kLineTaskSubmitAcceptedAsync;
}

static void runTask(void)
{
    twfRequire(task_count != 0, "no deferred task to run");
    twfRequire(wwLwipEngineCurrent() == NULL, "receive delivery reentered the active stack");
    const queued_task_t task = tasks[0];
    memmove(tasks, tasks + 1, --task_count * sizeof(tasks[0]));
    if (lineCanStartWork(task.line, task.tunnel))
    {
        if (task.buffer != NULL)
            task.buffered_callback(task.tunnel, task.line, task.buffer);
        else
            task.callback(task.tunnel, task.line);
    }
    else if (task.buffer != NULL)
        lineReuseBuffer(task.line, task.buffer);
    lineUnref(task.line);
}

static struct pbuf *makeInput(uint16_t length)
{
    if (custom_inputs)
        return makeCustomInput(NULL, length, 0, 0);
    struct pbuf *p = pbuf_alloc(PBUF_RAW, length, PBUF_RAM);
    twfRequire(p != NULL, "receive test pbuf allocation failed");
    twfRequire(p->len == length, "receive fixture expected one contiguous pbuf");
    for (uint32_t i = 0; i < length; ++i)
        ((uint8_t *) p->payload)[i] = (uint8_t) (fixture->submitted + i);
    return p;
}

static void submit(uint16_t length)
{
    ptc_lstate_t     *ls = lineGetState(fixture->line, fixture->ptc);
    ww_lwip_engine_t *previous;
    twfRequire(wwLwipEngineEnter(fixture->engine, &previous), "receive fixture cannot enter engine");
    if (fixture->record_credit_output)
    {
        /* The receive callback sees these fields after TCP accepts the input. */
        twfRequire(ls->tcp_pcb->rcv_wnd >= length, "credit fixture exceeded its receive window");
        ls->tcp_pcb->rcv_wnd -= length;
        ls->tcp_pcb->rcv_nxt += length;
        tcp_update_rcv_ann_wnd(ls->tcp_pcb);
    }
    struct pbuf *p = makeInput(length);
    twfRequire(lwipThreadPtcTcpRecvCallback(ls, ls->tcp_pcb, p, ERR_OK) == ERR_OK, "receive callback refused data");
    fixture->submitted += length;
    wwLwipEngineLeave(fixture->engine, previous);
}

static err_t recordCreditOutput(struct netif *netif, struct pbuf *packet, const ip4_addr_t *destination)
{
    discard    destination;
    fixture_t *f = netif->state;
    uint8_t    header[40];
    twfRequire(wwLwipEngineCurrent() == f->engine, "credit output escaped its owner engine");
    twfRequire(pbuf_copy_partial(packet, header, sizeof(header), 0) == sizeof(header),
               "credit output omitted its IPv4/TCP headers");
    if (header[33] == TCP_ACK)
    {
        ++f->window_acks;
        f->last_ack    = GET_BE32(header + 28);
        f->last_window = GET_BE16(header + 34);
    }
    return ERR_OK;
}

static err_t initCreditNetif(struct netif *netif)
{
    netif->name[0] = 'r';
    netif->name[1] = 'c';
    netif->mtu     = 1500;
    netif->output  = recordCreditOutput;
    return ERR_OK;
}

static void enableCreditOutput(fixture_t *f)
{
    ww_lwip_engine_t *previous;
    twfRequire(wwLwipEngineEnter(f->engine, &previous), "credit fixture engine entry failed");
    ip4_addr_t local, mask, gateway;
    IP4_ADDR(&local, 192, 0, 2, 1);
    IP4_ADDR(&mask, 255, 255, 255, 0);
    IP4_ADDR(&gateway, 0, 0, 0, 0);
    twfRequire(netif_add(&f->route.netif, &local, &mask, &gateway, f, initCreditNetif, ip_input) != NULL,
               "credit fixture netif allocation failed");
    netif_set_up(&f->route.netif);
    netif_set_link_up(&f->route.netif);
    ptc_lstate_t   *ls  = lineGetState(f->line, f->ptc);
    struct tcp_pcb *pcb = ls->tcp_pcb;
    twfRequire(tcp_bind_netif_checked(pcb, &f->route.netif) == ERR_OK, "credit fixture netif binding failed");
    IP_ADDR4(&pcb->local_ip, 192, 0, 2, 1);
    IP_ADDR4(&pcb->remote_ip, 192, 0, 2, 2);
    pcb->local_port              = 8000;
    pcb->remote_port             = 40000;
    pcb->state                   = ESTABLISHED;
    pcb->mss                     = 1460;
    pcb->rcv_nxt                 = 1234;
    pcb->rcv_wnd                 = TCP_WND;
    pcb->rcv_ann_wnd             = TCP_WND;
    pcb->rcv_ann_right_edge      = pcb->rcv_nxt + TCP_WND;
    pcb->rcv_advertised_edge     = pcb->rcv_ann_right_edge;
    pcb->rcv_advertised_valid    = 1;
    pcb->rcv_scale               = 7;
    tcp_set_flags(pcb, TF_WND_SCALE);
    TCP_REG_ACTIVE(pcb);
    f->record_credit_output = true;
    wwLwipEngineLeave(f->engine, previous);
}

static void onInit(tunnel_t *t, line_t *l)
{
    discard t;
    if (fixture->inject_on_init)
    {
        fixture->inject_on_init = false;
        submit(31);
    }
    if (fixture->close_on_init)
        tunnelCloseFrom(t, l, NULL);
}

static void endPace(void *userdata)
{
    fixture_t *f = userdata;
    if (f->refuse_after_pace)
    {
        f->submitted = f->delivered; // Only a Resume could deliver the rest.
        tunnelBlockUpstreamPayload(f->next, f->line);
    }
    else
        tunnelUnblockUpstreamPayload(f->next, f->line);
}

/* Hold input as a decoder does which yields between two quanta. */
static void paceService(fixture_t *f)
{
    if (f->paced_turns == 0)
        return;
    --f->paced_turns;
    tunnelPacePayload(f->next, f->line, true, NULL);
    twfRequire(wloopDefer(f->env.loop, &f->pace_wake, endPace, f), "service could not schedule its next turn");
}

static void onPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    discard        t;
    const size_t   length = sbufGetLength(buf);
    twfRequire(length <= kTunnelPayloadHandoffBytes, "PTC sent a whole receive window as one handoff");
    if (fixture->expected_buffer != NULL)
    {
        twfRequire(buf == fixture->expected_buffer,
                   "eligible receive copied instead of transferring the original sbuf");
        fixture->expected_buffer = NULL;
    }
    twfRequire(sbufGetInitialHeadroom(buf) >= fixture->prepend && sbufGetHeadroom(buf) >= fixture->prepend,
               "receive lost the onward padding reservation or available headroom");
    sbufShiftLeft(buf, fixture->prepend);
    memset(sbufGetMutablePtr(buf), 0xa5, fixture->prepend);
    sbufShiftRight(buf, fixture->prepend);
    const uint8_t *bytes = sbufGetRawPtr(buf);
    for (uint32_t i = 0; i < length; ++i)
        twfRequire(bytes[i] == (uint8_t) (fixture->delivered + i), "coalescing changed receive bytes or FIFO order");
    fixture->delivered += length;
    ++fixture->payloads;
    lineReuseBuffer(l, buf);
    for (unsigned i = 0; i < fixture->feedback_count; ++i)
        tunnelPrevDownstreamResume(t, l);
    if (fixture->pause_on_payload)
        tunnelPrevDownstreamPause(t, l);
    if (fixture->close_on_payload)
        tunnelCloseFrom(t, l, NULL);
    paceService(fixture);
}

static void onWritePause(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    ++fixture->write_pauses;
}

static void onFinish(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    twfRequire(fixture->delivered == fixture->submitted, "FIN overtook deferred receive bytes");
    ++fixture->finishes;
}

static void setup(fixture_t *f)
{
    memoryZero(f, sizeof(*f));
    fixture     = f;
    task_count  = 0;
    reject_task = false;
    twfWorkerEnvSetupWithBufferSizes(&f->env, 131072, 4096, 32, 131072, 131072);
    f->engine = wwLwipEngineCreate(0, f->env.loop);
    twfRequire(f->engine != NULL, "receive fixture engine allocation failed");
    f->ptc  = tunnelCreate(NULL, sizeof(ptc_tstate_t), sizeof(ptc_lstate_t));
    f->next = tunnelCreate(NULL, 0, 0);
    twfRequire(f->ptc != NULL && f->next != NULL, "receive fixture tunnel allocation failed");
    f->next->fnInitU    = onInit;
    f->next->fnPayloadU = onPayload;
    f->next->fnPauseU   = onWritePause;
    f->next->fnFinishU  = onFinish;
    tunnelBind(f->ptc, f->next);
    f->ptc->fnPayloadD      = ptcTunnelDownstreamPayload;
    f->ptc->fnFinishD       = ptcTunnelDownstreamFinish;
    f->ptc->fnPauseD        = ptcTunnelDownstreamPause;
    f->ptc->fnResumeD       = ptcTunnelDownstreamResume;
    tunnel_t *path[]        = {f->ptc, f->next};
    f->chain                = twfChainCreate(path, 2, true);
    ptc_tstate_t *ts        = tunnelGetState(f->ptc);
    ts->mtu                 = 1500;
    ts->max_pending_bytes   = kPtcDefaultMaxPendingBytes;
    ts->max_pending_entries = kPtcMaxPendingEntries;
    ts->owned_worker_count  = 1;
    ts->owned_lines         = memoryAllocateZero(sizeof(*ts->owned_lines));
    twfRequire(ts->owned_lines != NULL, "receive fixture owner registry allocation failed");
    mutexInit(&ts->drain_lock);
    atomic_init(&ts->stopping, false);
    quiescenceGateInit(&ts->output_gate);
    quiescenceGateInit(&ts->next_gate);
    twfRequire(quiescenceGateOpen(&ts->output_gate) && quiescenceGateOpen(&ts->next_gate), "receive gates failed");
    f->line = lineCreateForTunnel(f->ptc, 0);
    ww_lwip_engine_t *previous;
    twfRequire(wwLwipEngineEnter(f->engine, &previous), "receive fixture engine entry failed");
    struct tcp_pcb *pcb = tcp_new_ip_type(IPADDR_TYPE_V4);
    twfRequire(pcb != NULL, "receive fixture PCB allocation failed");
    ptc_lstate_t *ls = lineGetState(f->line, f->ptc);
    ptcLinestateInitialize(ls, f->ptc, f->line, kPtcLineKindTcp, pcb);
    f->route.engine = f->engine;
    f->route.tunnel = f->ptc;
    ls->route_ctx   = &f->route;
    tcp_arg(pcb, ls);
    tcp_recv(pcb, lwipThreadPtcTcpRecvCallback);
    tcp_err(pcb, lwipThreadPtcTcpConnectionErrorCallback);
    wwLwipEngineLeave(f->engine, previous);
}

static void teardown(fixture_t *f)
{
    if (f->line != NULL)
    {
        /* These teardown cases may intentionally cancel accepted receive data. */
        f->submitted = f->delivered;
        ptcCloseLineForStop(f->ptc, f->line);
        f->line = NULL;
    }
    while (task_count != 0)
        runTask();
    twfRequireNoLeakedBuffers();
    ptc_tstate_t *ts = tunnelGetState(f->ptc);
    twfRequire(ts->owned_lines[0] == NULL, "receive teardown left an owned line");
    twfRequire(f->route.drains == NULL && ts->drain_count == 0, "receive teardown retained its closing PCB");
    mutexDestroy(&ts->drain_lock);
    memoryFree(ts->owned_lines);
    twfRequire(lineIsAlive(tunnelchainGetWorkerPacketLine(f->chain, 0)), "receive path destroyed its packet line");
    twfChainDestroy(f->chain);
    tunnelDestroy(f->next);
    tunnelDestroy(f->ptc);
    if (f->record_credit_output)
    {
        ww_lwip_engine_t *previous;
        twfRequire(wwLwipEngineEnter(f->engine, &previous), "credit teardown engine entry failed");
        netif_remove(&f->route.netif);
        wwLwipEngineLeave(f->engine, previous);
    }
    wwLwipEngineDestroy(f->engine);
    twfWorkerEnvTeardown(&f->env);
    fixture = NULL;
}

static void pauseService(fixture_t *f)
{
    twfRequire(ptcEnsureNextInit(f->ptc, f->line, lineGetState(f->line, f->ptc)), "service Init was rejected");
    tunnelPrevDownstreamPause(f->next, f->line);
}

static void caseBatchAndPause(void)
{
    twfSetCase("PTC batches beyond uint16 length and returns aggregated paused credit");
    fixture_t f;
    setup(&f);
    for (unsigned i = 0; i < 90; ++i)
        submit(1460);
    twfRequireEqualU32(task_count, 1, "PTC scheduled one task per segment");
    twfRequire(f.payloads == 0, "PTC delivered from active lwIP input");
    pauseService(&f);
    f.pause_on_payload = true;
    runTask();
    ptc_lstate_t *ls = lineGetState(f.line, f.ptc);
    twfRequireEqualU32(f.payloads, 1, "PTC did not publish one coalesced Payload");
    twfRequireEqualU32(ls->read_paused_len, f.submitted, "PTC lost aggregated paused credit");
    twfRequireEqualU32(ls->rx_uncredited, f.submitted, "PTC returned paused credit early");
    tunnelPrevDownstreamResume(f.next, f.line);
    twfRequire(ls->rx_uncredited == 0 && ls->read_paused_len == 0, "PTC failed to return credit beyond uint16");
    teardown(&f);
}

static void deliverBeforePause(wevent_t *event)
{
    fixture_t *f = weventGetUserdata(event);
    runTask();
    ptc_lstate_t *ls = lineGetState(f->line, f->ptc);
    twfRequire(f->payloads == 1 && ls->rx_uncredited == f->submitted && ! ls->read_paused,
               "PTC returned receive credit before the later message in its wake");
}

static void pauseAfterDelivery(wevent_t *event)
{
    fixture_t *f = weventGetUserdata(event);
    tunnelPrevDownstreamPause(f->next, f->line);
}

static void resumeBeforePause(wevent_t *event)
{
    fixture_t *f = weventGetUserdata(event);
    tunnelPrevDownstreamResume(f->next, f->line);
}

static void caseCreditWaitsForWholeWake(void)
{
    twfSetCase("PTC credit observes a second worker message in the same wake");
    fixture_t f;
    setup(&f);
    submit(1460);
    wevent_t deliver = {.cb = deliverBeforePause, .userdata = &f};
    wevent_t pause   = {.cb = pauseAfterDelivery, .userdata = &f};
    twfRequire(wloopPostEvent(f.env.loop, &deliver) && wloopPostEvent(f.env.loop, &pause) &&
                   wloopProcessEvents(f.env.loop, 0) >= 0,
               "could not run the PTC credit wake");
    ptc_lstate_t *ls = lineGetState(f.line, f.ptc);
    twfRequire(ls->read_paused && ls->rx_uncredited == f.submitted && ls->read_paused_len == f.submitted,
               "PTC lost the delivery or credited bytes through Pause");
    wevent_t resume = {.cb = resumeBeforePause, .userdata = &f};
    twfRequire(wloopPostEvent(f.env.loop, &resume) && wloopPostEvent(f.env.loop, &pause) &&
                   wloopProcessEvents(f.env.loop, 0) >= 0,
               "could not run the PTC transient Resume wake");
    twfRequire(ls->read_paused && ls->rx_uncredited == f.submitted && ls->read_paused_len == f.submitted,
               "PTC transient Resume returned credit before the later Pause");
    tunnelPrevDownstreamResume(f.next, f.line);
    twfRequire(! ls->read_paused && ! ls->rx_uncredited && ! ls->read_paused_len,
               "PTC failed to settle pending receive credit once");
    teardown(&f);
}

static void caseCreditWaitsForPayload(bool close)
{
    twfSetCase("PTC holds receive credit while a service handoff is parked");
    fixture_t f;
    setup(&f);
    ptc_lstate_t *ls = lineGetState(f.line, f.ptc);
    twfRequire(ptcEnsureNextInit(f.ptc, f.line, ls), "service Init was rejected");
    tunnelBlockUpstreamPayload(f.next, f.line);
    for (unsigned i = 0; i < TCP_WND / 8192; ++i)
        submit(8192);
    runTask();
    twfRequire(! tunnelDispatchHasRunnableEntries(f.line) && tunnelPayloadPending(f.line, true) &&
                   ls->rx_uncredited == f.submitted && f.delivered == 0,
               "PTC returned receive credit for a parked service record");
    if (! close)
    {
        f.pause_on_payload = true;
        tunnelUnblockUpstreamPayload(f.next, f.line);
        twfRequire(f.payloads == 1 && f.delivered == kTunnelPayloadHandoffBytes && ls->rx_uncredited == f.submitted,
                   "PTC sent another piece or published credit through queued Pause");
        f.pause_on_payload = false;
        tunnelPrevDownstreamResume(f.next, f.line);
        for (unsigned i = 0; i < 4 && ls->rx_uncredited != 0; ++i)
            discard wloopProcessEvents(f.env.loop, 0);
        twfRequire(f.delivered == f.submitted && ls->rx_uncredited == 0, "PTC did not settle the unblocked window");
    }
    teardown(&f);
}

static void caseCreditWaitsForFeedback(unsigned feedback, bool close)
{
    twfSetCase("PTC TCP credit waits for reverse feedback across the dispatch turn");
    fixture_t f;
    setup(&f);
    f.feedback_count   = feedback;
    f.pause_on_payload = ! close;
    f.close_on_payload = close;
    line_t *line       = f.line;
    lineRef(line);
    submit(1460);
    runTask();
    ptc_lstate_t *ls = lineGetState(line, f.ptc);
    twfRequire(f.payloads == 1, "the submitted batch did not reach the service");
    if (lineRunnableEventCount(line) != 0)
        twfRequire(ls->rx_uncredited == f.submitted, "PTC returned credit ahead of queued feedback");
    for (unsigned i = 0; i < 4; ++i)
        discard wloopProcessEvents(f.env.loop, 0);
    if (close)
    {
        twfRequire(! lineIsAlive(line) && f.finishes == 0, "queued receiver Finish was lost or reflected");
        twfReleaseObservedLine(line);
        f.line = NULL;
    }
    else
    {
        twfRequire(ls->read_paused_len == f.submitted && ls->rx_uncredited == f.submitted,
                   "PTC missed a late Pause or duplicated credit");
        tunnelPrevDownstreamResume(f.next, line);
        twfRequire(ls->read_paused_len == 0 && ls->rx_uncredited == 0, "PTC Resume did not settle credit");
        lineUnref(line);
    }
    teardown(&f);
}

static void caseDeferredReceiveCreditAcks(bool paused, bool closed_window)
{
    twfSetCase("PTC returns one deferred receive delivery without intermediate window ACKs");
    fixture_t f;
    setup(&f);
    enableCreditOutput(&f);
    for (uint32_t remaining = closed_window ? TCP_WND : 90U * 1460U; remaining != 0;)
    {
        const uint16_t length = (uint16_t) min(remaining, 1460U);
        submit(length);
        remaining -= length;
    }
    twfRequireEqualU32(task_count, 1, "credit fixture did not aggregate deferred receive delivery");
    if (paused)
        pauseService(&f);
    ptc_lstate_t *ls = lineGetState(f.line, f.ptc);
    twfRequire((ls->tcp_pcb->rcv_wnd == 0) == closed_window, "credit fixture has the wrong wire-window state");
    runTask();
    if (paused)
    {
        twfRequireEqualU32(f.window_acks, 0, "paused delivery returned receive credit");
        tunnelPrevDownstreamResume(f.next, f.line);
    }
    for (unsigned i = 0; i < 4 && ls->rx_uncredited != 0; ++i)
        discard wloopProcessEvents(f.env.loop, 0);
    twfRequire(ls->rx_uncredited == 0 && ls->read_paused_len == 0 && ls->tcp_pcb->rcv_wnd == TCP_WND,
               "deferred credit return lost receive capacity");
    twfRequireEqualU32(f.window_acks, 1, "one deferred receive delivery emitted intermediate window ACKs");
    twfRequire(f.last_ack == ls->tcp_pcb->rcv_nxt && f.last_window == TCP_WND >> 7,
               "deferred credit return did not advertise its complete final window");
    teardown(&f);
}

static void caseReentryAndFin(void)
{
    twfSetCase("PTC detaches before reentrant Init and preserves receive-before-FIN FIFO");
    fixture_t f;
    setup(&f);
    f.inject_on_init = true;
    submit(1460);
    runTask();
    twfRequireEqualU32(task_count, 1, "reentrant receive did not own a separate deferred task");
    ptc_lstate_t     *ls = lineGetState(f.line, f.ptc);
    ww_lwip_engine_t *previous;
    twfRequire(wwLwipEngineEnter(f.engine, &previous), "FIN fixture engine entry failed");
    twfRequire(lwipThreadPtcTcpRecvCallback(ls, ls->tcp_pcb, NULL, ERR_OK) == ERR_OK, "FIN callback failed");
    wwLwipEngineLeave(f.engine, previous);
    twfRequireEqualU32(task_count, 2, "FIN did not follow queued receive data");
    runTask();
    twfRequire(f.delivered == f.submitted && f.finishes == 0, "FIN or receive order changed");
    line_t *line = f.line;
    lineRef(line);
    runTask();
    twfRequire(! lineIsAlive(line) && f.finishes == 1, "PTC FIN failed to retire owner line");
    lineUnref(line);
    f.line = NULL;
    teardown(&f);
}

static void deliverAndClose(wevent_t *event)
{
    discard event;
    runTask();
    runTask();
}

typedef enum
{
    kFinReady,
    kFinPaused,
    kFinBlocked,
    kFinPaced,        // The service holds its input for one turn after each piece.
    kFinPacedRefused, // It refuses the input at the end of its first turn.
    kFinModes
} fin_mode_t;

static void caseWindowAndFin(fin_mode_t mode)
{
    static const char *const names[] = {"PTC delivers ready receive pieces before peer FIN",
                                        "PTC delivers acknowledged bytes before peer FIN through Pause",
                                        "PTC cancels blocked data at peer FIN",
                                        "PTC keeps peer FIN behind a service that only paces itself",
                                        "PTC closes once a paced service refuses its input"};
    const bool               blocked = mode == kFinBlocked;
    const bool               paused  = mode == kFinPaused;
    twfSetCase(names[mode]);
    fixture_t f;
    setup(&f);
    ptc_lstate_t *ls = lineGetState(f.line, f.ptc);
    twfRequire(ptcEnsureNextInit(f.ptc, f.line, ls), "service Init was rejected");
    if (blocked)
        tunnelBlockUpstreamPayload(f.next, f.line);
    if (paused)
        pauseService(&f);
    f.paced_turns       = mode == kFinPaced ? 4 : mode == kFinPacedRefused ? 1 : 0;
    f.refuse_after_pace = mode == kFinPacedRefused;
    paceService(&f);
    for (unsigned i = 0; i < TCP_WND / 8192; ++i)
        submit(8192);
    ww_lwip_engine_t *previous;
    twfRequire(wwLwipEngineEnter(f.engine, &previous), "FIN fixture engine entry failed");
    twfRequire(lwipThreadPtcTcpRecvCallback(ls, ls->tcp_pcb, NULL, ERR_OK) == ERR_OK, "FIN callback failed");
    wwLwipEngineLeave(f.engine, previous);
    twfRequireEqualU32(task_count, 2, "FIN did not follow receive data");
    if (blocked)
        f.submitted = 0; // No service handoff can finish before the line closes.
    wevent_t wake = {.cb = deliverAndClose};
    lineRef(f.line);
    twfRequire(wloopPostEvent(f.env.loop, &wake), "receive and FIN wake submission failed");
    for (unsigned i = 0; i < 16 && lineIsAlive(f.line); ++i)
        discard wloopProcessEvents(f.env.loop, 0);
    twfRequire(! lineIsAlive(f.line) && f.finishes == 1 && f.delivered == f.submitted && f.paced_turns == 0,
               "PTC waited for another input or lost ready bytes before FIN");
    lineUnref(f.line);
    f.line = NULL;
    teardown(&f);
}

static void caseDetachedReceiveCredit(bool paused, bool retry_first)
{
    twfSetCase(retry_first ? "PTC stale write retry leaves accepted input ahead of reset close"
                           : "PTC reset settles queued receive credit without scheduling another close");
    fixture_t f;
    setup(&f);
    ptc_lstate_t     *ls = lineGetState(f.line, f.ptc);
    ww_lwip_engine_t *previous;
    if (retry_first)
    {
        twfRequire(ptcEnsureNextInit(f.ptc, f.line, ls), "retry fixture service Init failed");
        enableCreditOutput(&f);
        twfRequire(wwLwipEngineEnter(f.engine, &previous), "retry fixture engine entry failed");
        ls->tcp_pcb->snd_buf = 0;
        wwLwipEngineLeave(f.engine, previous);

        sbuf_t *blocked = bufferpoolGetSmallBuffer(f.env.pool);
        sbufSetLength(blocked, 1);
        sbufGetMutablePtr(blocked)[0] = 42;
        tunnelPrevDownstreamPayload(f.next, f.line, blocked);
        twfRequire(f.write_pauses == 1 && ls->write_poll_armed, "blocked write did not arm a poll");
        twfRequire(wwLwipEngineEnter(f.engine, &previous), "poll fixture engine entry failed");
        for (unsigned tick = 0; tick < kPtcWritePollInterval; ++tick)
            tcp_slowtmr();
        wwLwipEngineLeave(f.engine, previous);
        twfRequire(task_count == 1 && ls->write_retry_queued, "write retry was not queued first");
    }
    submit(64);
    if (paused)
    {
        pauseService(&f);
        runTask();
    }
    lineRef(f.line);
    twfRequire(wwLwipEngineEnter(f.engine, &previous), "reset fixture engine entry failed");
    tcp_abort(ls->tcp_pcb);
    wwLwipEngineLeave(f.engine, previous);
    twfRequire(ls->tcp_pcb == NULL, "connection error did not detach its PCB");
    if (retry_first)
    {
        twfRequireEqualU32(task_count, 3, "expected retry, delivery and close in that order");
        runTask();
        twfRequire(lineCanStartWork(f.line, f.ptc) && ! ls->write_retry_queued && f.finishes == 0,
                   "stale retry retired the line before receive delivery");
    }
    if (paused)
        tunnelPrevDownstreamResume(f.next, f.line);
    else
        runTask();
    twfRequire(f.delivered == f.submitted && ls->rx_uncredited == 0 && ls->read_paused_len == 0,
               "detached receive credit did not settle");
    twfRequireEqualU32(task_count, 1, "ordinary PCB detach scheduled a redundant invariant-failure close");
    runTask();
    twfRequire(! lineIsAlive(f.line) && f.finishes == 1, "reset close did not retire its owned line once");
    lineUnref(f.line);
    f.line = NULL;
    teardown(&f);
}

static void caseCloseDuringDelivery(bool during_init)
{
    twfSetCase("PTC settles a detached receive when next closes reentrantly");
    fixture_t f;
    setup(&f);
    f.close_on_init    = during_init;
    f.close_on_payload = ! during_init;
    submit(1460);
    line_t *line = f.line;
    lineRef(line);
    runTask();
    twfRequire(! lineIsAlive(line), "reentrant next Finish left PTC owner alive");
    twfRequireLineStateZeroed(line, f.ptc, "reentrant close retained PTC receive state");
    lineUnref(line);
    f.line = NULL;
    twfRequireEqualU32(f.payloads, during_init ? 0 : 1, "receive callback ran after Init closed the line");
    teardown(&f);
}

static void caseBoundAndCancellation(void)
{
    twfSetCase("PTC caps pending receive and owner drain settles canceled tasks");
    fixture_t f;
    setup(&f);
    for (unsigned i = 0; i < TCP_WND / 8192; ++i)
        submit(8192);
    ptc_lstate_t *ls = lineGetState(f.line, f.ptc);
    twfRequireEqualU32(sbufGetLength(ls->rx_delivery), TCP_WND, "receive did not reach its exact bound");
    twfRequire(sbufGetWritableCapacity(ls->rx_delivery) <= TCP_WND, "receive staging exceeded its storage bound");
    ww_lwip_engine_t *previous;
    twfRequire(wwLwipEngineEnter(f.engine, &previous), "bound fixture engine entry failed");
    struct pbuf *p = makeInput(1);
    twfRequire(lwipThreadPtcTcpRecvCallback(ls, ls->tcp_pcb, p, ERR_OK) == ERR_MEM, "receive exceeded TCP_WND bound");
    twfRequireEqualU32(p->ref, 1, "bound refusal consumed lwIP's replay pbuf");
    pbuf_free(p);
    wwLwipEngineLeave(f.engine, previous);
    twfRequire(task_count == 1 && ls->rx_uncredited == TCP_WND, "bound refusal changed task/credit ownership");
    /* Cancel the scheduler's reference before owner Stop, without entering line
     * state or touching the owner's staging storage from cancellation. */
    const queued_task_t canceled = tasks[--task_count];
    testWorkerBindWID(kInvalidWID);
    lineUnref(canceled.line);
    testWorkerBindWID(0);
    twfRequireEqualU32(sbufGetLength(ls->rx_delivery), TCP_WND, "cancellation stole owner receive storage");
    teardown(&f);
}

static void caseRefusalThenRetry(void)
{
    twfSetCase("PTC submission refusal preserves a chained pbuf for exact retry");
    fixture_t f;
    setup(&f);
    ptc_lstate_t     *ls = lineGetState(f.line, f.ptc);
    ww_lwip_engine_t *previous;
    twfRequire(wwLwipEngineEnter(f.engine, &previous), "refusal fixture engine entry failed");
    struct pbuf *first = makeInput(1000);
    f.submitted        = 1000;
    struct pbuf *last  = makeInput(1000);
    f.submitted        = 0;
    pbuf_cat(first, last);
    reject_task = true;
    twfRequire(lwipThreadPtcTcpRecvCallback(ls, ls->tcp_pcb, first, ERR_OK) == ERR_MEM,
               "refused scheduling did not request pbuf replay");
    twfRequire(first->ref == 1 && first->next == last && last->ref == 1, "refusal consumed the original pbuf chain");
    twfRequire(ls->rx_delivery == NULL && ls->rx_uncredited == 0 && task_count == 0,
               "refusal retained staged buffer, receive credit, or task");
    twfRequire(g_twf_buffers.live_count == (custom_inputs ? 2U : 0U),
               "refusal lost or duplicated pbuf backing storage");
    reject_task = false;
    twfRequire(lwipThreadPtcTcpRecvCallback(ls, ls->tcp_pcb, first, ERR_OK) == ERR_OK, "receive replay failed");
    f.submitted = 2000;
    wwLwipEngineLeave(f.engine, previous);
    runTask();
    twfRequire(f.delivered == 2000 && f.payloads == 1 && ls->rx_uncredited == 0,
               "receive replay changed bytes or credit");
    teardown(&f);
}

static void caseReusePadding(uint16_t padding, bool grow)
{
    twfSetCase("PTC transfers a trimmed RX sbuf and preserves onward prepend space through batching growth");
    fixture_t f;
    setup(&f);
    f.prepend = padding;
    bufferpoolUpdateAllocationPaddings(
        f.env.pool, padding, padding, padding, bufferpoolGetSpliceBufferPadding(f.env.pool));
    ptc_lstate_t     *ls = lineGetState(f.line, f.ptc);
    ww_lwip_engine_t *previous;
    twfRequire(wwLwipEngineEnter(f.engine, &previous), "reuse fixture engine entry failed");
    struct pbuf *p        = makeCustomInput(NULL, 3000, 7, 11);
    sbuf_t      *original = ((my_custom_pbuf_t *) p)->sbuf;
    void        *payload  = p->payload;
    twfRequire(lwipThreadPtcTcpRecvCallback(ls, ls->tcp_pcb, p, ERR_OK) == ERR_OK, "reusable RX input refused");
    f.submitted = 3000;
    twfRequire(ls->rx_delivery == original, "eligible receive copied instead of reusing its original allocation");
    twfRequire(sbufGetRawPtr(original) == payload && sbufGetLength(original) == 3000,
               "reuse exposed wrong payload range");
    wwLwipEngineLeave(f.engine, previous);
    if (grow)
    {
        submit(3000);
        twfRequire(ls->rx_delivery != original, "fixture did not exercise receive-batch growth");
    }
    else
        f.expected_buffer = original;
    twfRequireEqualU32(task_count, 1, "reuse changed batching into per-packet delivery");
    runTask();
    twfRequire(f.delivered == f.submitted && f.payloads == 1 && ls->rx_uncredited == 0, "reuse lost bytes or credit");
    teardown(&f);
}

static void caseReuseFallback(unsigned variant)
{
    static const char *names[] = {
        "PTC copies when only stripped headers provide the requested padding",
        "PTC copies when the payload cursor leaves insufficient headroom",
        "PTC copies a shared RX pbuf without changing the other reference",
        "PTC copies oversized backing storage into bounded receive storage",
        "PTC copies a pbuf whose payload aliases storage outside its RX sbuf",
        "PTC compacts a small payload instead of retaining a large device scratch",
    };
    twfSetCase(names[variant]);
    fixture_t f;
    setup(&f);
    f.prepend = variant == 1 ? 512 : 16;
    bufferpoolUpdateAllocationPaddings(
        f.env.pool, f.prepend, f.prepend, f.prepend, bufferpoolGetSpliceBufferPadding(f.env.pool));
    const uint16_t padding = bufferpoolGetLargeBufferPadding(f.env.pool);
    sbuf_t        *source  = NULL;
    if (variant == 0)
        source = twfTrackAcquired(sbufCreateWithPadding(4096, 0));
    else if (variant == 1)
    {
        source = bufferpoolGetSmallBuffer(f.env.pool);
        sbufShiftLeft(source, 64);
    }
    else if (variant == 3)
        source = twfTrackAcquired(sbufCreateWithPadding(TCP_WND + 64, padding));
    else if (variant == 5)
        source = bufferpoolGetBestFit(f.env.pool, 65535, padding);
    ww_lwip_engine_t *previous;
    twfRequire(wwLwipEngineEnter(f.engine, &previous), "fallback fixture engine entry failed");
    struct pbuf *p                 = makeCustomInput(source, 100, 0, 0);
    source                         = ((my_custom_pbuf_t *) p)->sbuf;
    const size_t   original_cursor = sbufGetHeadroom(source);
    const size_t   original_length = sbufGetLength(source);
    uint8_t        separate[100];
    if (variant == 4)
    {
        for (unsigned i = 0; i < sizeof(separate); ++i)
            separate[i] = (uint8_t) i;
        p->payload = separate;
    }
    if (variant == 2)
        pbuf_ref(p);
    ptc_lstate_t *ls = lineGetState(f.line, f.ptc);
    twfRequire(lwipThreadPtcTcpRecvCallback(ls, ls->tcp_pcb, p, ERR_OK) == ERR_OK, "fallback receive refused");
    f.submitted = 100;
    twfRequire(ls->rx_delivery != source, "ineligible RX storage was transferred");
    twfRequire(sbufGetTotalCapacityNoPadding(ls->rx_delivery) <= TCP_WND, "fallback retained oversized storage");
    if (variant == 2)
    {
        twfRequire(p->ref == 1 && ((my_custom_pbuf_t *) p)->sbuf == source &&
                       sbufGetHeadroom(source) == original_cursor && sbufGetLength(source) == original_length,
                   "receive stole shared storage or changed its geometry");
        pbuf_free(p);
    }
    wwLwipEngineLeave(f.engine, previous);
    runTask();
    twfRequire(f.delivered == 100 && ls->rx_uncredited == 0, "fallback lost data or receive credit");
    teardown(&f);
}

static void caseReuseRefusal(void)
{
    twfSetCase("PTC scheduling refusal preserves an eligible RX buffer for exact replay and later adoption");
    fixture_t f;
    setup(&f);
    ww_lwip_engine_t *previous;
    twfRequire(wwLwipEngineEnter(f.engine, &previous), "adoption refusal fixture engine entry failed");
    struct pbuf   *p       = makeCustomInput(NULL, 3000, 7, 11);
    sbuf_t        *source  = ((my_custom_pbuf_t *) p)->sbuf;
    const size_t   cursor  = sbufGetHeadroom(source);
    const size_t   length  = sbufGetLength(source);
    void          *payload = p->payload;
    ptc_lstate_t  *ls      = lineGetState(f.line, f.ptc);
    reject_task            = true;
    twfRequire(lwipThreadPtcTcpRecvCallback(ls, ls->tcp_pcb, p, ERR_OK) == ERR_MEM,
               "adoption ignored scheduling refusal");
    twfRequire(p->ref == 1 && p->payload == payload && p->len == 3000 && p->tot_len == 3000 &&
                   ((my_custom_pbuf_t *) p)->sbuf == source && sbufGetHeadroom(source) == cursor &&
                   sbufGetLength(source) == length,
               "refused adoption changed lwIP's pbuf or backing storage");
    twfRequire(ls->rx_delivery == NULL && ls->rx_uncredited == 0 && task_count == 0 && g_twf_buffers.live_count == 1,
               "refused adoption lost ownership or retained delivery/credit");
    reject_task = false;
    twfRequire(lwipThreadPtcTcpRecvCallback(ls, ls->tcp_pcb, p, ERR_OK) == ERR_OK, "adoption retry failed");
    f.submitted       = 3000;
    f.expected_buffer = source;
    wwLwipEngineLeave(f.engine, previous);
    runTask();
    twfRequire(f.delivered == 3000 && ls->rx_uncredited == 0, "adoption replay changed data or credit");
    teardown(&f);
}

static void caseReuseCancellation(bool foreign_cancel)
{
    twfSetCase("PTC owner teardown settles an adopted buffer before or after foreign task cancellation");
    fixture_t f;
    setup(&f);
    submit(1460);
    ptc_lstate_t *ls    = lineGetState(f.line, f.ptc);
    sbuf_t       *owned = ls->rx_delivery;
    twfRequire(task_count == 1 && g_twf_buffers.live_count == 1, "adopted receive did not have one owner/task");
    if (foreign_cancel)
    {
        const queued_task_t canceled = tasks[--task_count];
        testWorkerBindWID(kInvalidWID);
        lineUnref(canceled.line);
        testWorkerBindWID(0);
        twfRequire(ls->rx_delivery == owned && sbufGetLength(owned) == 1460,
                   "foreign cancellation touched owner-held receive storage");
    }
    teardown(&f);
}

static void caseRetainedInputBudget(void)
{
    fixture_t f;
    setup(&f);
    ww_lwip_engine_t *previous;
    twfRequire(wwLwipEngineEnter(f.engine, &previous), "input-budget engine entry failed");
    struct pbuf                *held = makeCustomInput(NULL, 32, 0, 0);
    ww_lwip_capacity_snapshot_t before, full, after;
    wwLwipCapacitySnapshot(&before, NULL, 0);
    twfRequire(before.external_bytes == ((my_custom_pbuf_t *) held)->allocation_charge,
               "custom pbuf did not charge its complete retained sbuf");
    /* Force free slab/cache reclamation before occupying the remaining budget.
     * The live PCB and custom wrapper keep their slabs charged. */
    twfRequire(! wwLwipCapacityTryReserveExternal((size_t) before.config.memory_budget),
               "retained input was omitted from the shared budget");
    wwLwipCapacitySnapshot(&full, NULL, 0);
    const size_t reservation =
        (size_t) (full.config.memory_budget - full.recovery_headroom - full.reserved_bytes + full.recovery_bytes);
    twfRequire(wwLwipCapacityTryReserveExternal(reservation), "could not fill retained-input budget");
    sbuf_t *packet = bufferpoolGetBestFit(f.env.pool, 72, 0);
    sbufSetLength(packet, 72);
    memoryZero(sbufGetMutablePtr(packet), 72);
    ptcReceiveAdmissionTestSubmitPacketToStack(packet, &f.route.netif);
    twfRequire(captured_input == NULL, "packet escaped exhausted retained-input budget");
    wwLwipCapacitySnapshot(&after, NULL, 0);
    twfRequire(after.external_refusals == full.external_refusals + 1, "retained-input refusal was not counted");

    /* Direct trusted TUN input may omit checksums. Header-only ACKs still
     * require complete geometry, and the retained copy must be compact even
     * when the device delivered a large scratch allocation. */
    f.route.netif.ww_trusted_receive_checksums = 1;
    packet                                     = bufferpoolGetLargeBuffer(f.env.pool);
    const size_t source_charge                 = sbufGetAllocationCharge(packet);
    sbufSetLength(packet, 40);
    uint8_t *bytes = sbufGetMutablePtr(packet);
    memoryZero(bytes, 40);
    bytes[0] = 0x45;
    bytes[9] = IP_PROTO_TCP;
    PUT_BE16(bytes + 2, 40);
    PUT_BE16(bytes + 20, 40000);
    PUT_BE16(bytes + 22, 8000);
    bytes[32] = 0x50;
    bytes[33] = TCP_ACK;
    ptcReceiveAdmissionTestSubmitPacketToStack(packet, &f.route.netif);
    struct pbuf *control = captured_input;
    captured_input       = NULL;
    twfRequire(control != NULL && ((my_custom_pbuf_t *) control)->recovery_allocation &&
                   ((my_custom_pbuf_t *) control)->allocation_charge < source_charge,
               "ACK could not enter through compact reserved receive storage");
    wwLwipCapacitySnapshot(&after, NULL, 0);
    twfRequire(after.external_recovery_bytes != 0 && after.recovery_bytes <= after.recovery_headroom &&
                   after.reserved_bytes <= after.config.memory_budget,
               "ACK recovery escaped the configured memory ceiling");
    pbuf_free(control);
    wwLwipCapacitySnapshot(&after, NULL, 0);
    twfRequire(after.external_recovery_bytes == 0, "ACK recovery charge leaked after pbuf free");
    wwLwipCapacityReleaseExternal(reservation);
    struct pbuf *recovered = makeCustomInput(NULL, 32, 0, 0);
    pbuf_free(recovered);
    pbuf_free(held);
    wwLwipCapacitySnapshot(&after, NULL, 0);
    twfRequire(after.external_bytes == 0, "retained-input budget did not settle after pbuf free");
    wwLwipEngineLeave(f.engine, previous);
    teardown(&f);
}

int main(void)
{
    twfRequire(lwipTestRuntimeInitialize(), "failed to initialize lwIP receive runtime");
    wwLwipEngineSharedInit();
    ptcRxWrapperPoolInitializeOnce();
    caseRetainedInputBudget();
    caseCreditWaitsForWholeWake();
    caseCreditWaitsForPayload(false);
    caseCreditWaitsForPayload(true);
    for (unsigned feedback = 63; feedback <= 65; ++feedback)
        caseCreditWaitsForFeedback(feedback, false);
    caseCreditWaitsForFeedback(65, true);
    caseBatchAndPause();
    caseDeferredReceiveCreditAcks(false, false);
    caseDeferredReceiveCreditAcks(true, false);
    caseDeferredReceiveCreditAcks(false, true);
    caseDeferredReceiveCreditAcks(true, true);
    for (unsigned mode = 0; mode < kFinModes; ++mode)
        caseWindowAndFin((fin_mode_t) mode);
    caseReentryAndFin();
    caseDetachedReceiveCredit(false, false);
    caseDetachedReceiveCredit(true, false);
    caseDetachedReceiveCredit(false, true);
    caseCloseDuringDelivery(true);
    caseCloseDuringDelivery(false);
    caseBoundAndCancellation();
    caseRefusalThenRetry();
    caseReusePadding(16, false);
    caseReusePadding(512, false);
    caseReusePadding(512, true);
    for (unsigned i = 0; i < 6; ++i)
        caseReuseFallback(i);
    caseReuseRefusal();
    custom_inputs = true;
    for (unsigned feedback = 63; feedback <= 65; ++feedback)
        caseCreditWaitsForFeedback(feedback, false);
    caseCreditWaitsForFeedback(65, true);
    caseBatchAndPause();
    caseReentryAndFin();
    caseCloseDuringDelivery(true);
    caseCloseDuringDelivery(false);
    caseBoundAndCancellation();
    caseRefusalThenRetry();
    caseReuseCancellation(false);
    caseReuseCancellation(true);
    wwLwipEngineSharedCleanup();
    lwipTestRuntimeCleanup();
    puts("packetstoconnection_receive_batch_test: all cases passed");
    return 0;
}
