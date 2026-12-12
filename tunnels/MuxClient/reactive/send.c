#include "structure.h"

#include "MuxCommon/reactive/encode.h"
#include "loggers/network_logger.h"

static void muxclientSubmitChildPayload(tunnel_t *t, line_t *child_l, muxclient_lstate_t *child_ls, sbuf_t *buf)
{
    const bool send_open = ! child_ls->open_frame_submitted;

    const uint32_t payload_length = sbufGetLength(buf);
    if (sbufIsSplice(buf) && payload_length > kMuxMaxDataFrameLength)
    {
        muxclientSendSpliceBatch(t, child_ls->parent->l, buf, child_ls);
        return;
    }
    sbuf_t             *encoded = NULL;
    mux_encode_result_t encode_result =
        muxEncodeChildPayload(lineGetBufferPool(child_l), buf, child_ls->connection_id, send_open, &encoded);
    if (UNLIKELY(encode_result != kMuxEncodeSuccess))
    {
        // buf is already recycled; close only this child and leave the parent and its siblings running
        LOGE("MuxClient: cid %u payload of %u bytes cannot be encoded into MUX frames, closing this child",
             child_ls->connection_id,
             payload_length);
        muxclient_lstate_t *parent_ls = child_ls->parent;
        muxclientCloseChildKeepParent(t, tunnelGetState(t), parent_ls->l, parent_ls, child_ls, true);
        return;
    }

    discard muxclientSendParentOutput(t, child_ls->parent->l, encoded, child_ls, kMuxFlagData);
}

void muxclientReactiveSend(tunnel_t *t, line_t *child_l, muxclient_lstate_t *child_ls, sbuf_t *buf)
{
    const bool opening  = ! child_ls->open_frame_submitted;
    line_t    *parent_l = child_ls->parent->l;
    if (opening)
    {
        lineRef(parent_l);
        lineRef(child_l);
    }

    muxclientSubmitChildPayload(t, child_l, child_ls, buf);

    if (! opening)
        return;

    /* A Pause before Open could not be sent to the peer. Reconcile after the
     * complete first payload is admitted, including a large splice batch.
     * Submission may synchronously resume, detach, or destroy either line. */
    if (lineIsAlive(parent_l) && lineIsAlive(child_l))
    {
        muxclient_tstate_t *ts        = tunnelGetState(t);
        muxclient_lstate_t *parent_ls = lineGetState(parent_l, t);
        child_ls                      = lineGetState(child_l, t);
        if (! parent_ls->parent_finishing &&
            ! muxclientAdmissionClosedOnWorker(&ts->worker_states[lineGetWID(parent_l)]) &&
            child_ls->parent == parent_ls && child_ls->close_state == kMuxClientChildCloseOpen && child_ls->paused)
            discard muxclientReactiveSendPause(t, parent_l, parent_ls, child_l, child_ls);
    }
    lineUnref(child_l);
    lineUnref(parent_l);
}

bool muxclientSendControlFrame(tunnel_t *t, line_t *parent_l, muxclient_lstate_t *parent_ls, line_t *child_l,
                               mux_cid_t cid, uint8_t flag)
{
    if (parent_ls->parent_finishing)
        return false;
    muxclient_lstate_t *child       = lineGetState(child_l, t);
    buffer_pool_t      *pool        = lineGetBufferPool(parent_l);
    sbuf_t             *control_buf = muxParentOutputControlBuffer(pool);
    muxMakeMuxFrame(control_buf, cid, flag);
    lineRef(child_l);
    const bool parent_alive = muxclientSendParentOutput(t, parent_l, control_buf, child, flag);
    const bool child_alive =
        lineIsAlive(child_l) && child->parent == parent_ls && child->close_state == kMuxClientChildCloseOpen;
    lineUnref(child_l);
    return parent_alive && child_alive;
}

bool muxclientReactiveSendPause(tunnel_t *t, line_t *parent_l, muxclient_lstate_t *parent_ls, line_t *child_l,
                                muxclient_lstate_t *child_ls)
{
    if (parent_ls->parent_finishing || child_ls->close_state != kMuxClientChildCloseOpen || child_ls->flow_paused_sent)
    {
        return true;
    }

    if (child_ls->pressure)
        muxPressureRequest(
            &parent_ls->parent_state->pressure, &child_ls->pressure->child, child_ls->pressure->decoded, true);
    return muxclientSendControlFrame(t, parent_l, parent_ls, child_l, child_ls->connection_id, kMuxFlagFlowPause);
}

bool muxclientReactiveSendClose(tunnel_t *t, line_t *parent_l, mux_cid_t cid, bool open_submitted)
{
    sbuf_t *buf = muxParentOutputControlBuffer(lineGetBufferPool(parent_l));
    if (open_submitted)
        muxMakeMuxFrame(buf, cid, kMuxFlagClose);
    else
        muxMakeMuxOpenCloseFrames(buf, cid);
    return muxclientSendParentOutput(t, parent_l, buf, NULL, kMuxFlagClose);
}
