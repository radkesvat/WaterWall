#include "structure.h"

void reverseserverEnterWaiting(reverseserver_waitlist_t *list, reverseserver_lstate_t *half)
{
    assert(half->phase == kReverseHalfOpening);
    assert((half->user_line == NULL) != (half->reverse_line == NULL));

    line_t *line                 = half->user_line != NULL ? half->user_line : half->reverse_line;
    line->watch_eof_while_paused = true;

    /* Match from the head of each list. The oldest user gets the freshest link. */
    half->phase = kReverseHalfWaiting;
    if (list->head == NULL)
    {
        list->head = list->tail = half;
    }
    else if (half->user_line != NULL)
    {
        half->prev       = list->tail;
        list->tail->next = half;
        list->tail       = half;
    }
    else
    {
        half->next       = list->head;
        list->head->prev = half;
        list->head       = half;
    }
    if (! half->migrated)
        atomicInc(&list->count);
}

void reverseserverLeaveWaiting(reverseserver_waitlist_t *list, reverseserver_lstate_t *half, reverseserver_phase_t next)
{
    assert(half->phase == kReverseHalfWaiting && (half->prev != NULL || list->head == half));
    line_t *line                 = half->user_line != NULL ? half->user_line : half->reverse_line;
    line->watch_eof_while_paused = false;
    if (half->prev != NULL)
        half->prev->next = half->next;
    else
        list->head = half->next;
    if (half->next != NULL)
        half->next->prev = half->prev;
    else
        list->tail = half->prev;
    half->prev = half->next = NULL;
    half->phase             = next;
    if (! half->migrated)
        atomicDec(&list->count);
}
