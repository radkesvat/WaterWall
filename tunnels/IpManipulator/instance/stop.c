#include "structure.h"

void ipmanipulatorOnQuiesceRequest(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard context;
    tunnelOwnedChildQuiesceRequest(ipmanipulatorUnchainedTlsChild(t));
}

void ipmanipulatorOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    tunnelOwnedChildWorkerQuiesce(ipmanipulatorUnchainedTlsChild(t), wid);
}

void ipmanipulatorOnQuiesceWait(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard context;
    tunnelOwnedChildQuiesceWait(ipmanipulatorUnchainedTlsChild(t));
}

void ipmanipulatorOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    tunnelOwnedChildWorkerStop(ipmanipulatorUnchainedTlsChild(t), wid);
}

void ipmanipulatorOnStop(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard context;
    tunnelOwnedChildStop(ipmanipulatorUnchainedTlsChild(t));
}
