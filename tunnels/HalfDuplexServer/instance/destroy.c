#include "structure.h"

#include "loggers/network_logger.h"

void halfduplexserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard                    context;
    halfduplexserver_tstate_t *ts = tunnelGetState(t);

    if (ts->pending_mutex_initialized)
    {
        if (UNLIKELY(! hmap_cons_t_is_empty(&ts->pending)))
        {
            LOGF("HalfDuplexServer: destroyed with %zu pending halves", (size_t) hmap_cons_t_size(&ts->pending));
            abortProgramNow(1);
        }
        hmap_cons_t_drop(&ts->pending);
        mutexDestroy(&ts->pending_mutex);
    }
    tunnelDestroy(t);
}
