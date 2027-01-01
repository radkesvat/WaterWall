#pragma once

#include "FakeTcpHeaderCommon/faketcpheader_wire.h"

/* Resolve the optional module through the registry. On success or refusal,
 * the owner calls faketcpheaderEncryptionDestroy to wipe and free the settings. */
WW_MUST_USE bool faketcpheaderEncryptionCreate(node_t *child, const node_t *owner, faketcpheader_wire_side_t side);
void             faketcpheaderEncryptionDestroy(node_t *child);
