#include "structure.h"

bool kcpclientCanDrain(const kcpclient_session_t *session)
{
    const kcpclient_tstate_t *ts = tunnelGetState(session->tunnel);
    return session->transport && lineCanStartWork(session->transport, session->tunnel) &&
           ! ts->workers[session->wid].quiescing;
}
