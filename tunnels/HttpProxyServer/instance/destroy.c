#include "UserController/interface.h"
#include "internal.h"

void httpproxyserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard       context;
    hps_tstate_t *ts = tunnelGetState(t);
    usercontrollerDestroyChild(&ts->user_controller);
    if (ts->users)
    {
        memoryZero(ts->users, ts->user_count * sizeof(*ts->users));
        memoryFree(ts->users);
    }
    tunnelDestroy(t);
}
