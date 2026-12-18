#include "structure.h"

#include "MuxCommon/reactive/encode.h"
#include "loggers/network_logger.h"

void muxserverReactiveSend(tunnel_t *t, line_t *child_l, muxserver_lstate_t *child_ls, sbuf_t *buf)
{
    const uint32_t payload_length = sbufGetLength(buf);
    if (sbufIsSplice(buf) && payload_length > kMuxMaxDataFrameLength)
    {
        muxserverSendSpliceBatch(t, child_ls->parent->l, buf, child_ls);
        return;
    }
    sbuf_t             *encoded = NULL;
    mux_encode_result_t encode_result =
        muxEncodeChildPayload(lineGetBufferPool(child_l), buf, child_ls->connection_id, false, &encoded);
    if (UNLIKELY(encode_result != kMuxEncodeSuccess))
    {
        // buf is already recycled; close only this child and leave the parent and its siblings running
        LOGE("MuxServer: cid %u payload of %u bytes cannot be encoded into MUX frames, closing this child",
             child_ls->connection_id,
             payload_length);
        muxserver_lstate_t *parent_ls = child_ls->parent;
        muxserverCloseChildKeepParent(t, parent_ls->l, parent_ls, child_ls, true);
        return;
    }

    discard muxserverSendParentOutput(t, child_ls->parent->l, encoded, child_ls, kMuxFlagData);
}

bool muxserverReactiveSendClose(tunnel_t *t, line_t *parent_l, mux_cid_t cid)
{
    sbuf_t *close_frame = muxParentOutputControlBuffer(lineGetBufferPool(parent_l));
    muxMakeMuxFrame(close_frame, cid, kMuxFlagClose);
    return muxserverSendParentOutput(t, parent_l, close_frame, NULL, kMuxFlagClose);
}

bool muxserverSendControlFrame(tunnel_t *t, line_t *parent_l, muxserver_lstate_t *parent_ls, line_t *child_l,
                               mux_cid_t cid, uint8_t flag)
{
    if (parent_ls->parent_finishing)
        return false;
    muxserver_lstate_t *child       = lineGetState(child_l, t);
    buffer_pool_t      *pool        = lineGetBufferPool(parent_l);
    sbuf_t             *control_buf = muxParentOutputControlBuffer(pool);
    muxMakeMuxFrame(control_buf, cid, flag);
    lineRef(child_l);
    const bool parent_alive = muxserverSendParentOutput(t, parent_l, control_buf, child, flag);
    const bool child_open =
        lineCanStartWork(child_l, t) && child->parent == parent_ls && child->close_state == kMuxServerChildCloseOpen;
    lineUnref(child_l);
    return parent_alive && child_open;
}

bool muxserverReactiveSendPause(tunnel_t *t, line_t *parent_l, muxserver_lstate_t *parent_ls, line_t *child_l,
                                muxserver_lstate_t *child_ls)
{
    if (parent_ls->parent_finishing || child_ls->close_state != kMuxServerChildCloseOpen || child_ls->flow_paused_sent)
    {
        return true;
    }

    if (child_ls->pressure)
        muxPressureRequest(
            &parent_ls->parent_state->pressure, &child_ls->pressure->child, child_ls->pressure->decoded, true);
    return muxserverSendControlFrame(t, parent_l, parent_ls, child_l, child_ls->connection_id, kMuxFlagFlowPause);
}
