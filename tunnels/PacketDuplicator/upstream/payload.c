#include "structure.h"

static bool prepareCopy(sbuf_t *buf, uint16_t header_length, const packetduplicator_branch_t *branch)
{
    uint8_t       *packet = sbufGetMutablePtr(buf);
    struct ip_hdr *ip     = (struct ip_hdr *) packet;
    if (branch->has_ttl)
        IPH_TTL_SET(ip, branch->ttl);

    if (branch->invalid_checksum)
    {
        // Complete any pending transport repair before making the header intentionally invalid.
        if (sbufGetRecalculateChecksum(buf) && ! packettunnelConsumeChecksumRequest(buf))
            return false;

        const uint16_t candidate = (uint16_t) fastRand32();
        IPH_CHKSUM_SET(ip, candidate);
        // Verify the whole header since both encodings of one's-complement zero can validate.
        if (calcGenericChecksum(packet, header_length, 0) == 0)
            IPH_CHKSUM_SET(ip, candidate ^ 1U);
    }
    else if (branch->has_ttl)
    {
        IPH_CHKSUM_SET(ip, 0);
        IPH_CHKSUM_SET(ip, calcGenericChecksum(packet, header_length, 0));
    }
    return true;
}

input_result_t packetduplicatorTunnelUpstreamPayload(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t            *original = inputTake(input);
    ipv4_packet_view_t view;
    if (! ipv4packetviewParseExact(sbufGetRawPtr(original), sbufGetLength(original), &view))
    {
        lineReuseBuffer(line, original);
        return kInputReady;
    }

    // Keep the original untouched as the copy source until the final destination.
    const packetduplicator_tstate_t *state = tunnelGetConstState(t);
    buffer_pool_t                   *pool  = lineGetBufferPool(line);
    for (size_t i = 0; i < state->count; ++i)
    {
        const packetduplicator_branch_t *branch = &state->branches[i];
        sbuf_t                          *copy = i + 1 == state->count ? original : sbufDuplicateByPool(pool, original);
        if (prepareCopy(copy, view.ip_header_length, branch))
            tunnelUpstreamPayload(branch->entry, line, copy);
        else
            bufferpoolReuseBuffer(pool, copy);
    }
    return kInputReady;
}
