#include "structure.h"

halfduplexclient_pair_t *halfduplexclientCreatePair(tunnel_t *t, line_t *main)
{
    halfduplexclient_pair_t *pair = memoryAllocate(sizeof(*pair));
    *pair                         = (halfduplexclient_pair_t) {.tunnel = t, .main = main, .refs = 1};
    halfduplexclient_tstate_t *ts = tunnelGetState(t);
    pair->link                    = &ts->pairs[lineGetWID(main)];
    pair->next                    = *pair->link;
    if (pair->next != NULL)
        pair->next->link = &pair->next;
    *pair->link = pair;
    bufferqueueInitEmpty(&pair->pending);
    bufferbudgetInit(&pair->budget,
                     (buffer_budget_cost_t) {kHalfDuplexClientMaxPendingBytes, kHalfDuplexClientMaxPendingCharge});
    bufferqueueAttachBudget(&pair->pending, &pair->budget);
    halfduplexclientSetPair(t, main, pair);
    return pair;
}

// One reference per attached slot and one for the worker inventory.
void halfduplexclientCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    halfduplexclient_lstate_t *ls   = lineGetState(line, t);
    halfduplexclient_pair_t   *pair = ls->pair;
    if (pair == NULL)
        return; // Transport offer refused before creating a pair.
    if (! pair->ending && reason == kLineCleanupAbort &&
        (line == pair->main || line == pair->upload || line == pair->download))
    {
        if (line == pair->main)
            pair->main = NULL;
        else if (line == pair->upload)
            pair->upload = NULL;
        else
            pair->download = NULL;
        halfduplexclientEndPair(pair, "required transport failed");
    }
    lineZeroState(ls, sizeof(*ls));
    halfduplexclientReleasePair(pair);
}

void halfduplexclientReleasePair(halfduplexclient_pair_t *pair)
{
    assert(pair->refs != 0);
    if (--pair->refs == 0)
    {
        assert(pair->ending && pair->main == NULL && pair->upload == NULL && pair->download == NULL);
        memoryFree(pair);
    }
}

void halfduplexclientDiscardUpload(halfduplexclient_pair_t *pair)
{
    bufferqueueDestroy(&pair->pending);
    bufferbudgetAssertEmpty(&pair->budget);
}
