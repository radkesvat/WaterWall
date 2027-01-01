#include "MuxCommon/mux_line.h"

input_result_t muxParentPayload(tunnel_t *t, line_t *line, input_t *input)
{
    mux_line_t *parent = lineGetState(line, t);
    assert(! parent->is_child);
    if (UNLIKELY(parent->parent_finishing))
    {
        while (inputHasItem(input))
            inputDrop(input);
        return kInputReady;
    }

    stream_input_t *stream = inputStream(input);
    streamDiscardEmpty(stream);
    if (parent->parent_state->credit)
        return muxCreditReceive(parent->parent_state->credit, stream);
    return muxReactiveReceive(parent, stream);
}

/* Received Finish can still owe ordered input to existing children.
 * WW invokes parent cleanup once that input has settled. */
void muxParentFinish(tunnel_t *t, line_t *line)
{
    mux_line_t *parent = lineGetState(line, t);
    assert(! parent->is_child);
    parent->parent_finishing = true;
    if (parent->parent_state->credit)
        muxCreditFinishInput(parent->parent_state->credit);
    else
        muxReactiveFinishInput(parent);
}

input_result_t muxChildPayload(tunnel_t *t, line_t *line, input_t *input)
{
    mux_line_t *ls = lineGetState(line, t);
    // Reactive Mux also stages encoded frames at its own slot on the carrier.
    if (! ls->is_child)
    {
        muxReactiveDeliver(ls, inputTake(input));
        return kInputReady;
    }

    assert(ls->close_state != kMuxChildCloseOpen || ls->parent);
    if (UNLIKELY(ls->close_state != kMuxChildCloseOpen || ! muxParentActive(t, ls->parent->l)))
    {
        inputDrop(input);
        return kInputReady;
    }

    mux_credit_parent_t *credit = ls->parent->parent_state->credit;
    if (! credit)
        return muxReactiveWrite(ls, input);

    sbuf_t *buf = inputTake(input);
    if (ls->role->activity && sbufGetLength(buf))
        ls->role->activity(t, line);
    muxCreditSend(credit, ls->connection_id, buf);
    return kInputReady;
}

void muxChildFinish(tunnel_t *t, line_t *line)
{
    mux_line_t *child = lineGetState(line, t);
    assert(child->is_child);
    if (child->binding)
        muxReactiveFinishChild(child);
}
