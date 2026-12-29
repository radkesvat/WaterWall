#include "structure.h"

static void ptcUdpIdleTimerCallback(void *userdata)
{
    ptc_lstate_t *ls = userdata;
    tunnel_t *t = ls->tunnel;
    if (ptcNextGateEnter(t))
    {
        tunnelCloseFrom(t, ls->line);
        ptcNextGateLeave(t);
    }
    else
        ptcCloseLineForStop(t, ls->line);
}

bool ptcArmUdpIdleOnOwnerThread(ptc_lstate_t *ls)
{
    assert(ls->kind == kPtcLineKindUdp);
    const ptc_tstate_t *ts = tunnelGetState(ls->tunnel);
    if (tunnelWakePending(&ls->udp_idle_timer))
        return tunnelTimerReset(&ls->udp_idle_timer, ts->udp_idle_timeout_ms);
    return tunnelTimerArm(ls->tunnel,
                          ls->line,
                          &ls->udp_idle_timer,
                          ts->udp_idle_timeout_ms,
                          false,
                          kTunnelWakeOrdinary,
                          ptcUdpIdleTimerCallback,
                          ls);
}
