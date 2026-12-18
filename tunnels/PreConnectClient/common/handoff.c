#include "structure.h"

/* During application Init all downstream replies and all callbacks on the
 * carrier queue. The pair stays attached until this batch is submitted. */
void preconnectclientHandoff(preconnectclient_spare_t *spare, line_t *application)
{
    tunnel_t *t        = spare->t;
    spare->phase       = kPreConnectClientSpareActive;
    spare->application = application;
    preconnectclientLinestateInitialize(lineGetState(application, t), spare);

    tunnelPrevDownStreamEst(t, application);
    if (spare->pending_pause)
    {
        spare->pending_pause = false;
        tunnelPrevDownStreamPause(t, application);
    }

    sbuf_t *buf;
    while ((buf = bufferqueuePopFront(&spare->pending_payloads)) != NULL)
    {
        tunnelPrevDownStreamPayload(t, application, buf);
    }
    bufferqueueDestroy(&spare->pending_payloads);
    bufferbudgetAssertEmpty(&spare->pending_budget);
}
