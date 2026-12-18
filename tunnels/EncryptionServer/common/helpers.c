#include "structure.h"

void encryptionserverTunnelstateDestroy(encryptionserver_tstate_t *ts)
{
    wCryptoZero(ts->key, sizeof(ts->key));
    wCryptoZero(ts->packet_download_key, sizeof(ts->packet_download_key));
    memoryZeroAligned32(ts, tunnelGetCorrectAlignedStateSize(sizeof(*ts)));
}
