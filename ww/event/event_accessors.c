#include "wevent.h"

static inline void weventRequireAttached(const wevent_t *ev)
{
    if (ev->event_type == WEVENT_TYPE_IO)
        wioRequireAttached((const wio_t *) ev);
}

static inline const wevent_t *weventMetadata(const wevent_t *ev)
{
    assert(ev->event_type != WEVENT_TYPE_IO || ! ((const wio_t *) ev)->detached);
    return ev;
}

void weventSetID(void *event, uint64_t id)
{
    weventRequireAttached(event);
    ((wevent_t *) event)->event_id = id;
}

void weventSetCallBack(void *event, wevent_cb callback)
{
    wevent_t *ev = event;
    weventRequireAttached(ev);
    if (callback != NULL && ev->event_type == WEVENT_TYPE_IO && ((wio_t *) ev)->closed)
        return;
    ev->cb = callback;
}

void weventSetPriority(void *event, int priority)
{
    weventRequireAttached(event);
    assert(priority >= WEVENT_LOWEST_PRIORITY && priority <= WEVENT_HIGHEST_PRIORITY);
    ((wevent_t *) event)->priority = priority;
}

void weventSetUserData(void *event, void *userdata)
{
    wevent_t *ev = event;
    weventRequireAttached(ev);
    // The close callback may clear its context but cannot install a new owner.
    if (userdata != NULL && ev->event_type == WEVENT_TYPE_IO && ((wio_t *) ev)->closed)
        return;
    ev->userdata = userdata;
}

wloop_t *weventGetLoop(const void *event)
{
    weventRequireAttached(event);
    return ((const wevent_t *) event)->loop;
}

wevent_type_e weventGetEventType(const void *event)
{
    return weventMetadata(event)->event_type;
}

uint64_t weventGetId(const void *event)
{
    return weventMetadata(event)->event_id;
}

wevent_cb weventGetCallBack(const void *event)
{
    weventRequireAttached(event);
    return ((const wevent_t *) event)->cb;
}

int weventGetPriority(const void *event)
{
    return weventMetadata(event)->priority;
}

void *weventGetUserdata(const void *event)
{
    weventRequireAttached(event);
    return ((const wevent_t *) event)->userdata;
}
