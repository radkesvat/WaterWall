#include "structure.h"

void ipmanipulatorOnPrepare(tunnel_t *t)
{
    tunnel_t *child = ipmanipulatorUnchainedTlsChild(t);
    child->onPrepare(child);
}
