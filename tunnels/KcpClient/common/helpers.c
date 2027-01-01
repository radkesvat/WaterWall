#include "structure.h"

bool kcpclientCanDrain(const kcpclient_session_t *session)
{
    return session->transport && lineCanStartWork(session->transport, session->tunnel);
}
