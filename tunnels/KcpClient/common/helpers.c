#include "structure.h"

void kcpclientCheckApplication(kcpclient_session_t *session)
{
    tunnel_t            *t         = session->tunnel;
    line_t              *transport = session->transport;
    if (sessionOutputLevel(t, session->application, false))
    {
        session->output.release_reads  = false;
        session->application_read_hold = true;
        tunnelHoldPressure(t, transport, false);
    }
    else if (session->application_read_hold)
        sessionOutputAllowReads(&session->output, session->application);
}
