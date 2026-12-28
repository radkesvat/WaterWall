/*
 * Covers: rawsocket ipv4 boundary.
 * CTest: waterwall.rawsocket_ipv4_boundary_unit
 */
#include "devices/capture/capture_private.h"
#include "devices/raw/raw_private.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"

#include "RawSocket/structure.h"

static unsigned g_echo;
static uint32_t g_raw_write_count;
static uint32_t g_capture_forward_count;
static uint16_t g_ingress_id;
static bool     g_written_checksum_requested;
static uint16_t g_written_header_checksum;
static uint16_t g_written_header_residual;

bool __wrap_rawdeviceWrite(raw_device_t *rdev, sbuf_t *buf);

bool __wrap_rawdeviceWrite(raw_device_t *rdev, sbuf_t *buf)
{
    discard rdev;
    twfRequire(g_echo != 1, "a return write reentered the raw reader callback");
    ++g_raw_write_count;
    g_written_checksum_requested = sbufGetRecalculateChecksum(buf);
    g_written_header_checksum    = GET_BE16((const uint8_t *) sbufGetRawPtr(buf) + 10);
    g_written_header_residual    = inet_chksum(sbufGetRawPtr(buf), IP_HLEN);

    /* Refuse ownership so the production boundary recycles through the ledger. */
    return false;
}

static input_result_t captureForward(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRequire(tunnelchainIsWorkerPacketLine(t->chain, line) && lineIsOnCurrentWorker(line),
               "native capture used another worker or a normal line");
    twfRequire(GET_BE16((const uint8_t *) sbufGetRawPtr(buf) + 4) == g_ingress_id,
               "raw capture lost the IPv4 identifier");
    ++g_capture_forward_count;
    if (g_echo != 0)
    {
        sbufSetRecalculateChecksum(buf, true);
        tunnelPrevDownstreamPayload(t, line, buf);
        g_echo = 2;
        return kInputReady;
    }
    lineReuseBuffer(line, buf);
    return kInputReady;
}

static sbuf_t *makeRawLength(buffer_pool_t *pool, uint32_t length)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(pool);
    twfRequire(buf != NULL && length <= sbufGetTotalCapacityNoPadding(buf), "failed to allocate a RawSocket packet");
    sbufSetLength(buf, length);
    if (length > 0)
    {
        memoryZero(sbufGetMutablePtr(buf), length);
    }
    return buf;
}

static sbuf_t *makeIpv4(buffer_pool_t *pool, uint32_t length)
{
    sbuf_t *buf = makeRawLength(pool, length);
    twfRequire(length >= IP_HLEN, "an IPv4 fixture is shorter than its base header");

    struct ip_hdr *ip = (struct ip_hdr *) (void *) sbufGetMutablePtr(buf);
    IPH_VHL_SET(ip, 4, IP_HLEN / 4);
    IPH_LEN_SET(ip, lwip_htons(length));
    IPH_ID_SET(ip, lwip_htons(0x1234));
    IPH_TTL_SET(ip, 64);
    IPH_PROTO_SET(ip, 253);
    ip->src.addr  = PP_HTONL(LWIP_MAKEU32(192, 0, 2, 10));
    ip->dest.addr = PP_HTONL(LWIP_MAKEU32(198, 51, 100, 20));
    return buf;
}

static void requireOutputDropped(tunnel_t *t, line_t *line, sbuf_t *buf, const char *message)
{
    twfBufferLedgerReset();
    g_raw_write_count = 0;
    tunnelPrevDownstreamPayload(t->next, line, buf);
    twfRequireEqualU32(g_raw_write_count, 0, message);
    twfRequireEqualU32(g_twf_buffers.total_recycled, 1, "RawSocket did not recycle invalid output exactly once");
}

static void requireOutputOffered(tunnel_t *t, line_t *line, sbuf_t *buf, const char *message)
{
    twfBufferLedgerReset();
    g_raw_write_count = 0;
    tunnelPrevDownstreamPayload(t->next, line, buf);
    twfRequireEqualU32(g_raw_write_count, 1, message);
    twfRequireEqualU32(g_twf_buffers.total_recycled, 1, "RawSocket did not recycle a refused valid output once");
}

static void requireIngressDropped(capture_device_t *capture, tunnel_t *t, buffer_pool_t *pool, sbuf_t *buf,
                                  const char *message)
{
    twfBufferLedgerReset();
    g_capture_forward_count = 0;
    rawsocketOnIPPacketReceived(capture, t, buf, 0);
    twfRequireEqualU32(g_capture_forward_count, 0, message);
    twfRequireEqualU32(g_twf_buffers.total_recycled, 1, "RawSocket did not recycle invalid ingress exactly once");
    discard pool;
}

static void requireIngressForwarded(capture_device_t *capture, tunnel_t *t, sbuf_t *buf, const char *message)
{
    twfBufferLedgerReset();
    g_capture_forward_count = 0;
    ++g_ingress_id;
    PUT_BE16(sbufGetMutablePtr(buf) + 4, g_ingress_id);
    rawsocketOnIPPacketReceived(capture, t, buf, 0);
    twfRequireEqualU32(g_capture_forward_count, 1, message);
    twfRequireEqualU32(g_twf_buffers.total_recycled, 1, "RawSocket forwarded ingress with wrong ownership");
}

int main(void)
{
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 4096, 0);

    tunnel_t *t          = packettunnelCreate(NULL, sizeof(rawsocket_tstate_t), 0);
    tunnel_t *forwarding = tunnelCreate(NULL, 0, 0);
    twfRequire(t != NULL && forwarding != NULL, "failed to create the RawSocket boundary fixture");

    raw_device_t        fake_raw = {0};
    rawsocket_tstate_t *state    = tunnelGetState(t);
    state->raw_device            = &fake_raw;

    forwarding->fnPayloadU = captureForward;
    tunnelBind(t, forwarding);
    tunnel_t       *path[] = {t, forwarding};
    tunnel_chain_t *chain  = twfChainCreate(path, ARRAY_SIZE(path), true);
    line_t         *line   = tunnelchainGetWorkerPacketLine(chain, 0);
    twfRequire(packettunnelConfigureLifecycleAnchor(
                   t, "RawSocket test", rawsocketWriteStreamPayload, kPacketLifecycleAnchorPublishUpstream),
               "failed to configure the RawSocket lifecycle anchor");
    twfRequire(packettunnelLifecycleAnchorBind(t), "failed to bind the RawSocket lifecycle anchor");

    capture_device_t capture        = {0};
    atomic_init(&capture.up, true);

    buffer_pool_t *pool = lineGetBufferPool(line);

    twfSetCase("RawSocket output validates IPv4 even without checksum work");
    requireOutputDropped(t, line, makeRawLength(pool, 0), "zero-length output reached the raw writer");
    requireOutputDropped(t, line, makeRawLength(pool, IP_HLEN - 1U), "short output reached the raw writer");

    sbuf_t *packet = makeIpv4(pool, IP_HLEN + 1U);
    IPH_LEN_SET((struct ip_hdr *) (void *) sbufGetMutablePtr(packet), lwip_htons(IP_HLEN));
    requireOutputDropped(t, line, packet, "output with trailing bytes reached the raw writer");

    packet                       = makeRawLength(pool, IP_HLEN);
    sbufGetMutablePtr(packet)[0] = 0x60;
    requireOutputDropped(t, line, packet, "IPv6 output reached the raw writer");

    packet = makeRawLength(pool, IP_HLEN + 1U);
    sbufShiftRight(packet, 1U);
    IPH_VHL_SET((struct ip_hdr *) (void *) sbufGetMutablePtr(packet), 4, IP_HLEN / 4);
    IPH_LEN_SET((struct ip_hdr *) (void *) sbufGetMutablePtr(packet), lwip_htons(IP_HLEN));
    requireOutputOffered(t, line, packet, "misaligned valid IPv4 output was rejected");

    twfSetCase("RawSocket repairs only the marked packet's checksums");
    packet = makeIpv4(pool, IP_HLEN);
    PUT_BE16(sbufGetMutablePtr(packet) + 10, 0x1234);
    sbufSetRecalculateChecksum(packet, true);
    requireOutputOffered(t, line, packet, "marked IPv4 output was rejected");
    twfRequire(! g_written_checksum_requested && g_written_header_residual == 0,
               "RawSocket did not finish the marked packet's checksum request");

    packet = makeIpv4(pool, IP_HLEN + 1U);
    IPH_LEN_SET((struct ip_hdr *) (void *) sbufGetMutablePtr(packet), lwip_htons(IP_HLEN));
    sbufSetRecalculateChecksum(packet, true);
    requireOutputDropped(t, line, packet, "marked output with trailing bytes reached the writer");
    packet = makeIpv4(pool, IP_HLEN);
    PUT_BE16(sbufGetMutablePtr(packet) + 10, 0x1234);
    requireOutputOffered(t, line, packet, "unmarked packet after a marked drop was rejected");
    twfRequire(! g_written_checksum_requested && g_written_header_checksum == 0x1234 && g_written_header_residual != 0,
               "a marked drop changed the next intentionally invalid unmarked checksum");

    twfSetCase("RawSocket ingress validates before dispatch");
    requireIngressDropped(&capture, t, pool, makeRawLength(pool, 1), "short ingress was dispatched");

    packet = makeIpv4(pool, IP_HLEN + 1U);
    IPH_LEN_SET((struct ip_hdr *) (void *) sbufGetMutablePtr(packet), lwip_htons(IP_HLEN));
    requireIngressDropped(&capture, t, pool, packet, "ingress with trailing bytes was dispatched");

    packet                       = makeRawLength(pool, IP_HLEN);
    sbufGetMutablePtr(packet)[0] = 0x60;
    requireIngressDropped(&capture, t, pool, packet, "IPv6 ingress was dispatched");

    packet = makeRawLength(pool, IP_HLEN + 4U);
    IPH_VHL_SET((struct ip_hdr *) (void *) sbufGetMutablePtr(packet), 4, (IP_HLEN + 4U) / 4U);
    IPH_LEN_SET((struct ip_hdr *) (void *) sbufGetMutablePtr(packet), lwip_htons(IP_HLEN + 4U));
    requireIngressForwarded(&capture, t, packet, "valid IPv4 options were not dispatched");

    packet = makeIpv4(pool, IP_HLEN + 8U);
    IPH_OFFSET_SET((struct ip_hdr *) (void *) sbufGetMutablePtr(packet), lwip_htons(1U));
    requireIngressForwarded(&capture, t, packet, "a valid later IPv4 fragment was not dispatched");

    twfSetCase("RawSocket reader and writer have independent dispatcher turns");
    g_echo            = 1;
    g_raw_write_count = 0;
    requireIngressForwarded(&capture, t, makeIpv4(pool, IP_HLEN), "raw return path was not reached");
    twfRequire(g_echo == 2 && g_raw_write_count == 1 && g_written_header_residual == 0,
               "raw reply lost checksum intent or order");
    atomicStore(&capture.up, false);
    requireIngressDropped(&capture, t, pool, makeIpv4(pool, IP_HLEN), "late capture crossed stop");
    twfRequire(lineIsAlive(line) && lineRunnableEventCount(line) == 0,
               "device stopped with a dead packet line or pending work");
    twfChainDestroy(chain);
    tunnelDestroy(forwarding);
    tunnelDestroy(t);
    twfWorkerEnvTeardown(&env);
    puts("RawSocket IPv4 boundary tests passed");
    return 0;
}
