#include "structure.h"

/* Publish the pair before Est. A callback can retire the association even
 * while the application line is still alive in its owner's close frame. */
bool preconnectclientHandoff(preconnectclient_spare_t *spare, line_t *application)
{
    tunnel_t                  *t  = spare->t;
    preconnectclient_lstate_t *ls = lineGetState(application, t);
    spare->phase                  = kPreConnectClientSpareActive;
    spare->application            = application;
    spare->handing_off            = true;
    preconnectclientLinestateInitialize(ls, spare);

    if (! lineCallWithRef(application, tunnelPrevDownStreamEst, t) || ls->spare != spare)
    {
        return false;
    }
    if (spare->pending_pause)
    {
        spare->pending_pause = false;
        if (! lineCallWithRef(application, tunnelPrevDownStreamPause, t) || ls->spare != spare)
        {
            return false;
        }
    }

    /* Keep nested payloads behind the bytes already waiting for delivery. */
    sbuf_t *buf;
    while ((buf = bufferqueuePopFront(&spare->pending_payloads)) != NULL)
    {
        if (! lineCallWithRefWithBuf(application, tunnelPrevDownStreamPayload, t, buf) || ls->spare != spare)
        {
            return false;
        }
    }
    spare->handing_off = false;
    return true;
}
