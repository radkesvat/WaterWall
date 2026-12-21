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

sbuf_t *connectionfisherserverHandleHandshakePayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    connectionfisherserver_lstate_t *ls = lineGetState(l, t);

    buf = sbufEnsureOrdinary(lineGetBufferPool(l), buf);
    bufferstreamPush(&ls->in_stream, buf);

    if (bufferstreamGetLength(&ls->in_stream) < kConnectionFisherServerHandshakeLength)
    {
        return NULL;
    }

    sbuf_t    *ping = bufferstreamReadExact(&ls->in_stream, kConnectionFisherServerHandshakeLength);
    const bool valid =
        memoryCompare(sbufGetRawPtr(ping), kConnectionFisherServerPing, kConnectionFisherServerHandshakeLength) == 0;

    lineReuseBuffer(l, ping);

    if (! valid)
    {
        LOGW("ConnectionFisherServer: received bytes that do not match the ConnectionFisher client probe");
        tunnelCloseFrom(t, l, connectionfisherserverLinestateDestroy);
        return NULL;
    }

    sbuf_t *body = bufferstreamFullRead(&ls->in_stream);
    bufferstreamDestroy(&ls->in_stream);
    ls->in_stream      = (buffer_stream_t) {0};
    ls->probe_received = true;
    tunnelPrevDownstreamPayload(t, l, connectionfisherserverMakeReply(l));
    return body;
}
