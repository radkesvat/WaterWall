#include "structure.h"

void bgp4serverLinestateInitialize(bgp4server_lstate_t *ls, line_t *l, bool splice_output)
{
    bgpStreamInitialize(ls, l, false, splice_output);
}
