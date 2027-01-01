#include "structure.h"

void ipmanipulatorOnQuiesceRequest(tunnel_t *t)
{
    tunnel_t *child = ipmanipulatorUnchainedTlsChild(t);
    child->onQuiesceRequest(child);
}

void ipmanipulatorOnWorkerQuiesce(tunnel_t *t, wid_t wid)
{
    tunnel_t *child = ipmanipulatorUnchainedTlsChild(t);
    child->onWorkerQuiesce(child, wid);
}

void ipmanipulatorOnQuiesceWait(tunnel_t *t)
{
    tunnel_t *child = ipmanipulatorUnchainedTlsChild(t);
    child->onQuiesceWait(child);
}

void ipmanipulatorOnWorkerStop(tunnel_t *t, wid_t wid)
{
    tunnel_t *child = ipmanipulatorUnchainedTlsChild(t);
    child->onWorkerStop(child, wid);
}

void ipmanipulatorOnStop(tunnel_t *t)
{
    tunnel_t *child = ipmanipulatorUnchainedTlsChild(t);
    child->onStop(child);
}
