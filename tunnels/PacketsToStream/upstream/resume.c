#include "structure.h"

#include "loggers/network_logger.h"

void packetstostreamTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;

    LOGW("PacketsToStream: not supposed to receive upstream Resume");
}
