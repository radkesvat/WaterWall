#include "structure.h"

void ipmanipulatorOnStart(tunnel_t *t)
{
    tunnel_t *child = ipmanipulatorUnchainedTlsChild(t);
    child->onStart(child);
}
