#include "structure.h"

#include "loggers/network_logger.h"

static const uint8_t kConnectionFisherClientPing[kConnectionFisherHandshakeLength]  = {'F', 'I', 'S', 'H', '?'};
static const uint8_t kConnectionFisherClientReply[kConnectionFisherHandshakeLength] = {'F', 'I', 'S', 'H', '!'};

bool connectionfisherclientSendPing(tunnel_t *t, line_t *child_l)
{
    connectionfisherclient_lstate_t *child_ls = lineGetState(child_l, t);
    if (child_ls->ping_sent || child_ls->next_paused || child_ls->child_initializing)
        return true;
    child_ls->ping_sent = true;
    sbuf_t *buf         = bufferpoolGetSmallBuffer(lineGetBufferPool(child_l));

    sbufSetLength(buf, kConnectionFisherHandshakeLength);
    memoryCopy(sbufGetMutablePtr(buf), kConnectionFisherClientPing, kConnectionFisherHandshakeLength);

    return lineCallWithRefWithBuf(child_l, tunnelNextUpStreamPayload, t, buf);
}

bool connectionfisherclientSyncMainSource(tunnel_t *t, line_t *main_l)
{
    connectionfisherclient_lstate_t *main_ls = lineGetState(main_l, t);
    bool paused = main_ls->pumping_up || bufferqueueGetEntryCount(&main_ls->pending_up) != 0;
    if (main_ls->selected_child != NULL)
    {
        connectionfisherclient_lstate_t *child_ls = lineGetState(main_ls->selected_child, t);
        paused |= child_ls->next_paused;
    }
    if (main_ls->prev_pause_sent == paused)
        return true;
    // The FIFO owns admitted data before source notification. Protocol pressure
    // targets only the application source; child probes/replies stay runnable.
    main_ls->prev_pause_sent = paused;
    return paused ? lineCallWithRef(main_l, tunnelPrevDownStreamPause, t)
                  : lineCallWithRef(main_l, tunnelPrevDownStreamResume, t);
}

static void cancelCloseDrain(close_drain_t *drain, const char *reason)
{
    connectionfisherclient_lstate_t *ls = container_of(drain, connectionfisherclient_lstate_t, close_drain);
    LOGW("ConnectionFisherClient: %s with %zu undelivered upstream bytes",
         reason,
         bufferqueueGetLength(&ls->pending_up));
    connectionfisherclientCloseChildLine(ls->drain_tunnel, ls->drain_line, false);
}

static void closeDrainExpired(close_drain_t *drain)
{
    cancelCloseDrain(drain, "close drain timed out");
}

void connectionfisherclientQuiesceDrains(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard                          context;
    connectionfisherclient_tstate_t *ts = tunnelGetState(t);
    assert(currentThreadOwnsWorker(wid));
    for (close_drain_t *drain = ts->drains[wid]; drain != NULL; drain = drain->next)
        closeDrainCancelTimer(drain);
}

void connectionfisherclientStopDrains(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard                          context;
    connectionfisherclient_tstate_t *ts = tunnelGetState(t);
    assert(currentThreadOwnsWorker(wid));
    while (ts->drains[wid] != NULL)
        cancelCloseDrain(ts->drains[wid], "worker stopped during close drain");
}

void connectionfisherclientSetReplyPaused(tunnel_t *t, line_t *child, bool paused)
{
    connectionfisherclient_lstate_t *ls = lineGetState(child, t);
    ls->reply_paused                    = paused;
    if (paused)
        tunnelNextUpStreamPause(t, child);
    else
        tunnelNextUpStreamResume(t, child);
}

void connectionfisherclientPumpClose(tunnel_t *t, line_t *child)
{
    connectionfisherclient_lstate_t *ls = lineGetState(child, t);
    if (! closeDrainIsActive(&ls->close_drain) || ls->handoff_depth != 0)
        return;

    wloop_t *loop = getWorkerLoop(lineGetWID(child));
    lineRef(child);
    ++ls->handoff_depth;
    while (lineIsAlive(child))
    {
        if (bufferqueueGetEntryCount(&ls->pending_up) == 0)
        {
            connectionfisherclientCloseChildLine(t, child, false);
            break;
        }
        if (closeDrainTimeRemaining(&ls->close_drain) == 0 || ! wloopNormalDispatchAllowed(loop))
        {
            cancelCloseDrain(&ls->close_drain, "close drain deadline or worker admission ended");
            break;
        }
        if (ls->next_paused)
        {
            --ls->handoff_depth;
            if (! closeDrainArm(&ls->close_drain, loop))
                cancelCloseDrain(&ls->close_drain, "close drain timer refused");
            break;
        }
        tunnelNextUpStreamPayload(t, child, bufferqueuePopFront(&ls->pending_up));
    }
    lineUnref(child);
}

bool connectionfisherclientForwardToChild(tunnel_t *t, line_t *child, sbuf_t *buf)
{
    connectionfisherclient_lstate_t *ls = lineGetState(child, t);
    lineRef(child);
    ++ls->handoff_depth;
    tunnelNextUpStreamPayload(t, child, buf);
    if (lineIsAlive(child))
    {
        --ls->handoff_depth;
        connectionfisherclientPumpClose(t, child);
    }
    const bool alive = lineIsAlive(child);
    lineUnref(child);
    return alive;
}

bool connectionfisherclientFlushPendingToSelected(tunnel_t *t, line_t *main_l, line_t *child_l)
{
    connectionfisherclient_lstate_t *main_ls = lineGetState(main_l, t);
    if (main_ls->pumping_up || main_ls->selecting_child)
        return true;
    lineRef(main_l);
    lineRef(child_l);
    main_ls->pumping_up = true;
    while (lineIsAlive(main_l) && lineIsAlive(child_l) && main_ls->selected_child == child_l)
    {
        connectionfisherclient_lstate_t *child_ls = lineGetState(child_l, t);
        if (child_ls->next_paused || bufferqueueGetEntryCount(&main_ls->pending_up) == 0)
            break;
        sbuf_t *buf = bufferqueuePopFront(&main_ls->pending_up);
        discard connectionfisherclientForwardToChild(t, child_l, buf);
    }
    bool alive = lineIsAlive(main_l) && lineIsAlive(child_l) && main_ls->selected_child == child_l;
    if (alive)
    {
        main_ls->pumping_up = false;
        if (bufferqueueGetEntryCount(&main_ls->pending_up) == 0)
            bufferqueueDestroy(&main_ls->pending_up);
        alive = connectionfisherclientSyncMainSource(t, main_l) && lineIsAlive(child_l);
    }
    lineUnref(child_l);
    lineUnref(main_l);
    return alive;
}

static void connectionfisherclientCloseMainLineInternal(tunnel_t *t, line_t *main_l, bool send_downstream_finish,
                                                        line_t *failed_child)
{
    if (! lineIsAlive(main_l))
    {
        return;
    }

    lineRef(main_l);

    connectionfisherclient_lstate_t *main_ls = lineGetState(main_l, t);
    if (main_ls->role != kConnectionFisherClientRoleMain)
    {
        lineUnref(main_l);
        return;
    }

    line_t **children    = main_ls->child_lines;
    uint32_t child_count = main_ls->child_count;
    line_t  *winner      = NULL;
    if (! send_downstream_finish && main_ls->selected_child != NULL)
    {
        connectionfisherclient_lstate_t *child_ls = lineGetState(main_ls->selected_child, t);
        if (child_ls->child_handshake_complete)
        {
            winner = main_ls->selected_child;
            lineRef(winner);
            children[child_ls->child_slot] = NULL;
            child_ls->main_line            = NULL;
            lineUnref(main_l); // The winning child's persistent reference.
            child_ls->pending_up = main_ls->pending_up;
            bufferqueueInitEmpty(&main_ls->pending_up);
            bufferstreamDestroy(&child_ls->read_stream);
            child_ls->read_stream               = (buffer_stream_t) {0};
            child_ls->drain_tunnel              = t;
            child_ls->drain_line                = winner;
            connectionfisherclient_tstate_t *ts = tunnelGetState(t);
            ++child_ls->handoff_depth; // Block Resume reentry until all candidates are retired.
            closeDrainBegin(&child_ls->close_drain, &ts->drains[lineGetWID(winner)], closeDrainExpired);
        }
    }

    /* A shared next-side tunnel can deliver data or Finish on another child
     * during retirement. Detach every backlink before calling out and retain
     * the children until their own notification or independent Finish. */
    for (uint32_t i = 0; children != NULL && i < child_count; ++i)
    {
        if (children[i] != NULL)
        {
            lineRef(children[i]);
            connectionfisherclient_lstate_t *child_ls = lineGetState(children[i], t);
            assert(child_ls->main_line == main_l);
            child_ls->main_line = NULL;
            lineUnref(main_l);
        }
    }

    main_ls->child_lines      = NULL;
    main_ls->child_count      = 0;
    main_ls->open_child_count = 0;
    main_ls->selected_child   = NULL;

    connectionfisherclientLinestateDestroyMain(main_ls);

    if (failed_child != NULL)
    {
        /* Retire the child that triggered the failure first, after publishing
         * the rest of the group's retirement. */
        connectionfisherclient_lstate_t *child_ls = lineGetState(failed_child, t);
        assert(children[child_ls->child_slot] == failed_child);
        children[child_ls->child_slot] = NULL;
        connectionfisherclientCloseChildLine(t, failed_child, false);
        lineUnref(failed_child);
    }

    if (children != NULL)
    {
        for (uint32_t i = 0; i < child_count; ++i)
        {
            if (children[i] == NULL)
            {
                continue;
            }

            connectionfisherclientCloseChildLine(t, children[i], false);
            lineUnref(children[i]);
        }

        memoryFree(children);
    }

    if (winner != NULL)
    {
        if (lineIsAlive(winner))
        {
            connectionfisherclient_lstate_t *child_ls = lineGetState(winner, t);
            if (child_ls->reply_paused && bufferqueueGetEntryCount(&child_ls->pending_up) != 0)
                connectionfisherclientSetReplyPaused(t, winner, false);
            if (lineIsAlive(winner))
            {
                --child_ls->handoff_depth;
                connectionfisherclientPumpClose(t, winner);
            }
        }
        lineUnref(winner);
    }

    if (send_downstream_finish && lineIsAlive(main_l))
    {
        tunnelPrevDownStreamFinish(t, main_l);
    }

    lineUnref(main_l);
}

void connectionfisherclientCloseMainLine(tunnel_t *t, line_t *main_l)
{
    connectionfisherclientCloseMainLineInternal(t, main_l, true, NULL);
}

void connectionfisherclientCloseMainLineFromUpstream(tunnel_t *t, line_t *main_l)
{
    connectionfisherclientCloseMainLineInternal(t, main_l, false, NULL);
}

static void connectionfisherclientCloseChildLineInternal(tunnel_t *t, line_t *child_l, bool force_close_main,
                                                         bool send_upstream_finish)
{
    if (! lineIsAlive(child_l))
    {
        return;
    }

    lineRef(child_l);

    connectionfisherclient_lstate_t *child_ls = lineGetState(child_l, t);
    assert(child_ls->role == kConnectionFisherClientRoleChild);

    line_t  *main_l            = child_ls->main_line;
    uint32_t child_slot        = child_ls->child_slot;
    bool     should_close_main = force_close_main;

    if (main_l != NULL && lineIsAlive(main_l))
    {
        connectionfisherclient_lstate_t *main_ls = lineGetState(main_l, t);

        if (main_ls->role == kConnectionFisherClientRoleMain)
        {
            assert(child_slot < main_ls->child_count && main_ls->child_lines[child_slot] == child_l);
            assert(main_ls->open_child_count != 0);
            should_close_main = should_close_main || main_ls->selected_child == child_l ||
                                (main_ls->selected_child == NULL && main_ls->open_child_count == 1);

            if (send_upstream_finish && should_close_main)
            {
                /* The next side may deliver data on other candidates during
                 * the failed child's Finish. Retire their mapping first. */
                connectionfisherclientCloseMainLineInternal(t, main_l, true, child_l);
                lineUnref(child_l);
                return;
            }

            main_ls->child_lines[child_slot] = NULL;
            main_ls->open_child_count -= 1;
            if (main_ls->selected_child == child_l)
            {
                main_ls->selected_child = NULL;
            }
        }
    }

    connectionfisherclientLinestateDestroyChild(child_ls);
    if (send_upstream_finish)
    {
        tunnelNextUpStreamFinish(t, child_l);
    }
    if (lineIsAlive(child_l))
    {
        lineDestroy(child_l);
    }
    lineUnref(child_l);

    if (should_close_main && main_l != NULL)
    {
        connectionfisherclientCloseMainLine(t, main_l);
    }

    if (main_l != NULL)
    {
        lineUnref(main_l);
    }
}

void connectionfisherclientCloseChildLine(tunnel_t *t, line_t *child_l, bool force_close_main)
{
    connectionfisherclientCloseChildLineInternal(t, child_l, force_close_main, true);
}

void connectionfisherclientCloseChildLineFromDownstream(tunnel_t *t, line_t *child_l, bool force_close_main)
{
    connectionfisherclientCloseChildLineInternal(t, child_l, force_close_main, false);
}

bool connectionfisherclientSelectChild(tunnel_t *t, line_t *child_l)
{
    bool     selected    = false;
    bool     main_locked = false;
    line_t **losers      = NULL;
    uint32_t loser_count = 0;
    line_t  *main_l      = NULL;

    /* Selection invokes callbacks on the main line and on sibling children.
     * Any of them may synchronously close a different line in this set.  The
     * creator references do not protect a line after such a close, so retain
     * the selected child and its main explicitly for the complete operation. */
    lineRef(child_l);

    connectionfisherclient_lstate_t *child_ls = lineGetState(child_l, t);
    main_l                                    = child_ls->main_line;

    if (main_l == NULL || ! lineIsAlive(main_l))
    {
        connectionfisherclientCloseChildLine(t, child_l, false);
        goto cleanup;
    }
    lineRef(main_l);
    main_locked = true;

    connectionfisherclient_lstate_t *main_ls = lineGetState(main_l, t);
    if (main_ls->role != kConnectionFisherClientRoleMain)
    {
        connectionfisherclientCloseChildLine(t, child_l, false);
        goto cleanup;
    }

    if (main_ls->selected_child != NULL && main_ls->selected_child != child_l)
    {
        connectionfisherclientCloseChildLine(t, child_l, false);
        goto cleanup;
    }

    if (main_ls->selected_child == NULL)
    {
        if (main_ls->child_count > 1)
        {
            const size_t loser_capacity = (size_t) main_ls->child_count - 1U;
            /* Main initialization already allocated the larger child array. */
            assert(loser_capacity <= SIZE_MAX / sizeof(*losers));

            losers = memoryAllocate(sizeof(*losers) * loser_capacity);
        }

        main_ls->selecting_child = true;
        main_ls->selected_child  = child_l;

        for (uint32_t i = 0; i < main_ls->child_count; ++i)
        {
            line_t *candidate = main_ls->child_lines[i];

            if (candidate == NULL || candidate == child_l)
            {
                continue;
            }

            lineRef(candidate);
            losers[loser_count++]   = candidate;
            main_ls->child_lines[i] = NULL;
            connectionfisherclient_lstate_t *candidate_ls = lineGetState(candidate, t);
            assert(candidate_ls->main_line == main_l);
            candidate_ls->main_line = NULL;
            lineUnref(main_l);
        }

        main_ls->open_child_count = 1;

        if (lineIsEstablished(child_l))
        {
            connectionfisherclientTunnelDownStreamEst(t, child_l);
            if (! lineIsAlive(main_l) || ! lineIsAlive(child_l) || child_ls->main_line != main_l)
                goto cleanup;
        }
        if (child_ls->next_paused)
        {
            connectionfisherclientTunnelDownStreamPause(t, child_l);
            if (! lineIsAlive(main_l) || ! lineIsAlive(child_l) || child_ls->main_line != main_l)
                goto cleanup;
        }
        if (main_ls->prev_paused)
        {
            connectionfisherclientSetReplyPaused(t, child_l, true);
            if (! lineIsAlive(main_l) || ! lineIsAlive(child_l) || child_ls->main_line != main_l)
                goto cleanup;
        }
    }

    for (uint32_t i = 0; i < loser_count; ++i)
    {
        connectionfisherclientCloseChildLine(t, losers[i], false);
        if (! lineIsAlive(main_l))
            goto cleanup;
    }

    if (! lineIsAlive(main_l) || ! lineIsAlive(child_l) || child_ls->main_line != main_l)
    {
        goto cleanup;
    }

    while (! bufferstreamIsEmpty(&child_ls->read_stream))
    {
        sbuf_t *extra = bufferstreamFullRead(&child_ls->read_stream);

        if (! lineCallWithRefWithBuf(main_l, tunnelPrevDownStreamPayload, t, extra))
        {
            goto cleanup;
        }
        if (! lineIsAlive(child_l) || child_ls->main_line != main_l)
            goto cleanup;
    }
    if (child_ls->child_handshake_complete)
        connectionfisherclientRetireReadStream(child_ls);
    main_ls->selecting_child = false;
    selected                 = connectionfisherclientFlushPendingToSelected(t, main_l, child_l);

cleanup:
    for (uint32_t i = 0; i < loser_count; ++i)
    {
        /* A callback for an earlier loser can close the selected child and
         * main. These losers were already detached from the main registry, so
         * the main close cannot find them; finish any survivor before dropping
         * the snapshot reference. */
        connectionfisherclientCloseChildLine(t, losers[i], false);
        lineUnref(losers[i]);
    }
    memoryFree(losers);
    if (main_locked)
    {
        lineUnref(main_l);
    }
    lineUnref(child_l);
    return selected;
}

void connectionfisherclientTimeoutTask(tunnel_t *t, line_t *main_l)
{
    connectionfisherclient_lstate_t *main_ls = lineGetState(main_l, t);

    if (main_ls->role != kConnectionFisherClientRoleMain)
    {
        return;
    }

    if (main_ls->selected_child != NULL)
    {
        return;
    }

    LOGW("ConnectionFisherClient: timed out waiting for a valid child line after %u ms",
         (unsigned int) kConnectionFisherTimeoutMs);
    connectionfisherclientCloseMainLine(t, main_l);
}

void connectionfisherclientHandleChildHandshakePayload(tunnel_t *t, line_t *child_l, sbuf_t *buf)
{
    connectionfisherclient_lstate_t *child_ls = lineGetState(child_l, t);

    if (sbufGetLength(buf) == 0)
    {
        lineReuseBuffer(child_l, buf);
        return;
    }
    const size_t limit = kConnectionFisherHandshakeLength + kConnectionFisherMaxPendingUpBytes;
    if (sbufGetLength(buf) > limit - bufferstreamGetLength(&child_ls->read_stream))
    {
        LOGW("ConnectionFisherClient: closing child connection: reply and coalesced application data exceeded "
             "the pending limit (retained_bytes=%zu, incoming_bytes=%zu, limit_bytes=%zu)",
             bufferstreamGetLength(&child_ls->read_stream),
             sbufGetLength(buf),
             limit);
        lineReuseBuffer(child_l, buf);
        connectionfisherclientCloseChildLine(t, child_l, true);
        return;
    }

    buf = sbufEnsureOrdinary(lineGetBufferPool(child_l), buf);
    bufferstreamPush(&child_ls->read_stream, buf);

    if (bufferstreamGetLength(&child_ls->read_stream) < kConnectionFisherHandshakeLength)
    {
        return;
    }

    sbuf_t *reply = bufferstreamReadExact(&child_ls->read_stream, kConnectionFisherHandshakeLength);
    bool    valid =
        memoryCompare(sbufGetRawPtr(reply), kConnectionFisherClientReply, kConnectionFisherHandshakeLength) == 0;

    lineReuseBuffer(child_l, reply);

    if (! valid)
    {
        LOGW("ConnectionFisherClient: child line received bytes that do not match the ConnectionFisher reply");
        connectionfisherclientCloseChildLine(t, child_l, true);
        return;
    }

    child_ls->child_handshake_complete = true;

    discard connectionfisherclientSelectChild(t, child_l);
}
