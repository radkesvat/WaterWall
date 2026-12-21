/*
 * CTest waterwall.packetsplitstream_unit. Real split constructor, private
 * upload entry, preassembled download branch and pooled worker packet line.
 * Only name lookup, buffer ownership and fatal exits use link wrappers.
 */
#include "PacketSplitStream/structure.h"

#include "fixtures/failure/tunnel_orderly_shutdown_harness.h"
#include "fixtures/managed_lines.h"

static node_t    up_node     = {.type = (char *) "Upload"};
static node_t    down_node   = {.type = (char *) "Download"};
static node_t    helper_node = {.type = (char *) "Private"};
static tunnel_t *helper;

node_t *__wrap_nodemanagerGetConfigNodeByName(node_manager_config_t *cfg, const char *name);
node_t *__wrap_nodemanagerGetConfigNodeByName(node_manager_config_t *cfg, const char *name)
{
    discard cfg;
    if (strcmp(name, "upload") == 0)
        return &up_node;
    twfRequire(strcmp(name, "download") == 0, "unexpected branch lookup");
    return &down_node;
}

static void insertEntry(tunnel_t *target, tunnel_chain_t *chain)
{
    twfRequire(! startupFailurePending(), "started upload construction after branch failure");
    twfRequire(tunnelInsertBefore(target, helper, chain), "private entry insertion failed");
    tunnelchainInsert(chain, target);
}

static void failBranch(tunnel_t *target, tunnel_chain_t *chain)
{
    discard target;
    discard chain;
    startupFailureRecord(1);
}

static void recordInit(tunnel_t *t, line_t *packet)
{
    twfRecord(twfTrace(t), 'H');
    tunnelNextUpstreamInit(t, packet);
}

static void recordPayload(tunnel_t *t, line_t *packet, sbuf_t *buf)
{
    twfRecord(twfTrace(t), 'U');
    tunnelNextUpstreamPayload(t, packet, buf);
}

static void finishPacket(void *target)
{
    tunnel_t *endpoint = target;
    line_t   *line     = tunnelchainGetWorkerPacketLine(tunnelGetChain(endpoint), 0);
    if (endpoint == down_node.instance)
        tunnelPrevDownstreamFinish(endpoint, line);
    else
        tunnelNextUpstreamFinish(endpoint, line);
}

static void checkSplit(bool refuse)
{
    twfSetCase(refuse ? "split branch startup refusal" : "split private entry, pressure and return");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 8192, 0);
    twf_trace_t upload = {0}, download = {0}, input = {0};
    node_t      head_node     = {.type = (char *) "Head"};
    tunnel_t   *head          = twfCreatePrevTunnel(&input);
    head->node                = &head_node;
    helper                    = twfCreateNextTunnel(&upload);
    helper->node              = &helper_node;
    helper->fnInitU           = recordInit;
    helper->fnPayloadU        = recordPayload;
    up_node.instance          = twfCreateNextTunnel(&upload);
    up_node.instance->node    = &up_node;
    up_node.instance->onChain = insertEntry;
    down_node.instance        = twfCreateNextTunnel(&download);
    down_node.instance->node  = &down_node;
    node_t    node            = {.type               = (char *) "PacketSplitStream",
                                 .node_settings_json = cJSON_Parse("{\"up\":\"upload\",\"down\":\"download\"}")};
    tunnel_t *split           = packetsplitstreamTunnelCreate(&node);
    twfRequire(split != NULL, "split constructor failed");
    tunnelBind(head, split);
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    tunnel_chain_t *chain = tunnelchainCreate(1);
    tunnelchainInsert(chain, head);
    if (refuse)
        down_node.instance->onChain = failBranch;
    else
        tunnelchainInsert(tunnelchainCreate(1), down_node.instance);
    split->onChain(split, chain);
    chain = tunnelGetChain(split); // The merge can release the original chain.
    twfRequire(wwStartupSucceeded(wwStartupContextEnd(&startup)) == ! refuse, "wrong branch result");
    if (refuse)
    {
        twfRequire(up_node.instance->chain == NULL && helper->chain == NULL, "upload acquired a refused path");
        tunnelchainDestroy(chain);
    }
    else
    {
        uint32_t offset = 0;
        for (uint16_t i = 0; i < chain->tunnels.len; ++i)
            chain->tunnels.tuns[i]->onIndex(chain->tunnels.tuns[i], i, &offset);
        chain->contains_packet_node = true;
        tunnelchainFinalize(chain);
        twfRequire(chain->finalized && chain->tunnels.len == 5, "incomplete merged packet chain");
        split->onPrepare(split);
        split->onStart(split);
        line_t *packet = tunnelchainGetWorkerPacketLine(chain, 0);
        tunnelNextUpstreamInit(head, packet);
        for (unsigned i = 0; i < 2; ++i)
        {
            tunnelNextUpstreamPause(head, packet);
            tunnelPrevDownstreamResume(down_node.instance, packet);
            tunnelNextUpstreamPayload(head, packet, bufferpoolGetSmallBuffer(env.pool));
            tunnelPrevDownstreamPayload(down_node.instance, packet, bufferpoolGetSmallBuffer(env.pool));
        }
        twfRequireEqualText(upload.seq, "HIUPUP", "upload skipped its private entry or received control events");
        twfRequireEqualText(download.seq, "I", "download received unexpected upload data");
        twfRequireEqualText(input.seq, "pp", "return payload missed its previous participant");
        tosRequireChildExit("upstream packet Finish", finishPacket, head, kTosChildDirectAbort);
        tosRequireChildExit("downstream packet Finish", finishPacket, down_node.instance, kTosChildDirectAbort);
        twfRequire(lineIsAlive(packet) && twfLineRefCount(packet) == 1, "packet chain lifetime changed");
        twfChainDestroy(chain);
    }
    cJSON_Delete(node.node_settings_json);
    tunnelDestroy(split);
    tunnelDestroy(helper);
    tunnelDestroy(up_node.instance);
    tunnelDestroy(down_node.instance);
    tunnelDestroy(head);
    twfWorkerEnvTeardown(&env);
}

int main(void)
{
    checkSplit(false);
    checkSplit(true);
    return 0;
}
