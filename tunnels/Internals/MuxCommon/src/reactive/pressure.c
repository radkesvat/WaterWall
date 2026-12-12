#include "MuxCommon/reactive/pressure.h"

void muxPressureReactiveAdmit(mux_pressure_t *p, mux_pressure_reactive_t *reactive, mux_cid_t cid, uint8_t flag,
                              bool direct, const buffer_queue_t *queue, size_t wire_bytes, bool opening)
{
    if (! direct)
    {
        muxPressureOutput(p);
        if (flag != kMuxFlagData)
            muxPressureFeedback(p, true);
    }
    if (flag == kMuxFlagData)
    {
        /* Ordinary aggregates have maximum-size DATA frames except the
         * final one. Compute the body sum without touching a splice body. */
        const size_t data    = wire_bytes - (opening ? kMuxFrameLength : 0);
        const size_t frames  = 1 + (data - 1) / kMuxMaxBufferedFrameLength;
        const size_t payload = data - frames * kMuxFrameLength;
        reactive->committed += payload;
        muxPressureCommit(p, payload);
    }
    else if (flag == kMuxFlagFlowPause || flag == kMuxFlagFlowResume)
    {
        muxPressureLocal(p, &reactive->child, cid, flag, reactive->decoded, queue, p->output);
        if (direct && flag == kMuxFlagFlowPause)
            muxPressureHandoff(p, cid);
    }
}

void muxPressureReactivePop(mux_pressure_t *p, const sbuf_t *buf)
{
    /* A queued Close can include a lazy Open in its own FIFO entry. */
    const sbuf_read_view_t view = sbufGetResidentView(buf);
    if (view.length < kMuxFrameLength)
        return;
    mux_frame_t frame;
    muxDecodeFrameHeader(view.data, &frame);
    if (frame.flags == kMuxFlagOpen && view.length >= 2 * kMuxFrameLength)
        muxDecodeFrameHeader(view.data + kMuxFrameLength, &frame);
    if (frame.flags != kMuxFlagData)
        muxPressureFeedback(p, false);
    if (frame.flags == kMuxFlagFlowPause)
        muxPressureHandoff(p, frame.cid);
}
