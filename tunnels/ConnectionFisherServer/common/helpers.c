#include "structure.h"

#include "loggers/network_logger.h"

static const uint8_t kConnectionFisherServerPing[kConnectionFisherServerHandshakeLength]  = {'F', 'I', 'S', 'H', '?'};
static const uint8_t kConnectionFisherServerReply[kConnectionFisherServerHandshakeLength] = {'F', 'I', 'S', 'H', '!'};

static sbuf_t *connectionfisherserverMakeReply(line_t *l)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(l));

    sbufSetLength(buf, kConnectionFisherServerHandshakeLength);
    memoryCopy(sbufGetMutablePtr(buf), kConnectionFisherServerReply, kConnectionFisherServerHandshakeLength);

    return buf;
}

bool connectionfisherserverReadProbe(tunnel_t *t, line_t *line, stream_input_t *stream)
{
    if (streamAvailable(stream) < kConnectionFisherServerHandshakeLength)
        return false;
    const uint8_t *probe = streamPeek(stream, kConnectionFisherServerHandshakeLength);
    if (! probe)
        return false;
    if (! memoryEqual(probe, kConnectionFisherServerPing, kConnectionFisherServerHandshakeLength))
    {
        LOGW("ConnectionFisherServer: received bytes that do not match the ConnectionFisher client probe");
        tunnelCloseFrom(t, line);
        return false;
    }
    streamConsume(stream, kConnectionFisherServerHandshakeLength);
    connectionfisherserver_lstate_t *ls = lineGetState(line, t);
    ls->probe_received = true;
    tunnelPrevDownstreamPayload(t, line, connectionfisherserverMakeReply(line));
    return true;
}
