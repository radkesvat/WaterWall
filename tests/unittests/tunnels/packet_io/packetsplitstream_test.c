/*
 * CTest waterwall.packetsplitstream_unit. Real split constructor, private
 * upload entry, download branch refusal and pooled worker packet line.
 * Only name lookup, buffer ownership and fatal exits use link wrappers.
 */
#include "PacketSplitStream/interface.h"
#include "PacketSplitStream/structure.h"

#include "fixtures/failure/tunnel_orderly_shutdown_harness.h"
#include "fixtures/managed_lines.h"

static node_t    up_node, down_node;
static node_t    helper_node = {.type                  = (char *) "Private",
                                .layer_group           = kNodeLayer3,
                                .layer_group_prev_node = kNodeLayer3,
                                .layer_group_next_node = kNodeLayer3,
                                .can_have_next         = true,
                                .can_have_prev         = true};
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

static bool insertEntry(tunnel_t *target, topology_t *graph)
{
    twfRequire(! startupFailurePending(), "started upload construction after branch failure");
    return topologyBefore(graph, target, helper);
}

static bool failBranch(tunnel_t *target, topology_t *graph)
{
    discard target;
    discard graph;
    return false;
}

static void recordInit(tunnel_t *t, line_t *packet)
{
    twfRecord(twfTrace(t), 'H');
    tunnelNextUpstreamInit(t, packet);
}

static input_result_t recordPayload(tunnel_t *t, line_t *packet, input_t *input)
{
    discard packet;
    twfRecord(twfTrace(t), 'U');
    inputForward(input);
    return kInputReady;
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
    node_t      head_node        = {.type                  = (char *) "Head",
                                    .hash_next             = 1,
                                    .flags                 = kNodeFlagChainHead,
                                    .layer_group           = kNodeLayer3,
                                    .layer_group_prev_node = kNodeLayerNone,
                                    .layer_group_next_node = kNodeLayer3,
                                    .can_have_next         = true};
    up_node                      = (node_t) {.type                  = (char *) "Upload",
                                             .hash_name             = 2,
                                             .flags                 = kNodeFlagChainEnd,
                                             .layer_group           = kNodeLayer3,
                                             .layer_group_prev_node = kNodeLayer3,
                                             .layer_group_next_node = kNodeLayerNone,
                                             .can_have_prev         = true};
    down_node                    = up_node;
    down_node.type               = (char *) "Download";
    down_node.hash_name          = 3;
    tunnel_t *head               = twfCreatePrevTunnel(&input);
    head->node                   = &head_node;
    helper                       = twfCreateNextTunnel(&upload);
    helper->node                 = &helper_node;
    helper->fnInitU              = recordInit;
    helper->fnPayloadU           = recordPayload;
    up_node.instance             = twfCreateNextTunnel(&upload);
    up_node.instance->node       = &up_node;
    up_node.instance->onDescribe = insertEntry;
    down_node.instance           = twfCreateNextTunnel(&download);
    down_node.instance->node     = &down_node;
    node_t node                  = nodePacketSplitStreamGet();
    node.hash_name               = head_node.hash_next;
    node.node_settings_json      = cJSON_Parse("{\"up\":\"upload\",\"down\":\"download\"}");
    tunnel_t *split              = node.createHandle(&node);
    twfRequire(split != NULL, "split constructor failed");
    node.instance      = split;
    head_node.instance = head;
    if (refuse)
        down_node.instance->onDescribe = failBranch;
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    tunnel_t       *roots[] = {split, down_node.instance, up_node.instance, head};
    tunnel_chain_t *chains[ARRAY_SIZE(roots)];
    size_t          count;
    const bool      built = topologyBuild(roots, ARRAY_SIZE(roots), 1, chains, &count);
    twfRequire(built == ! refuse, "wrong branch result");
    packetsplitstream_tstate_t *state = tunnelGetState(split);
    if (refuse)
    {
        twfRequire(! wwStartupSucceeded(wwStartupContextEnd(&startup)), "missing startup refusal");
        twfRequire(count == 0 && split->next == NULL && state->up_tunnel == NULL && up_node.instance->chain == NULL &&
                       helper->chain == NULL,
                   "published a refused path");
    }
    else
    {
        twfRequire(count == 1 && state->up_tunnel == helper && split->next == down_node.instance &&
                       down_node.instance->prev == split && helper->prev == split,
                   "incorrect branch entries");
        tunnel_chain_t *chain = chains[0];
        twfRequire(chain->contains_packet_node && chain->tunnels.len == 5 && tunnelchainFinalize(chain),
                   "incomplete packet chain");
        split->onPrepare(split);
        split->onStart(split);
        twfRequire(wwStartupSucceeded(wwStartupContextEnd(&startup)), "packet branch startup failed");
        line_t *packet = tunnelchainGetWorkerPacketLine(chain, 0);
        tunnelNextUpstreamInit(head, packet);
        tunnelPrevDownstreamInit(down_node.instance, packet);
        tunnelNextUpstreamEst(head, packet);
        tunnelPrevDownstreamEst(down_node.instance, packet);
        for (unsigned i = 0; i < 2; ++i)
        {
            tunnelPacketNextUpstreamPause(head, packet);
            tunnelPacketNextUpstreamResume(head, packet);
            tunnelPacketPrevDownstreamPause(down_node.instance, packet);
            tunnelPacketPrevDownstreamResume(down_node.instance, packet);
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
    memoryFree(node.type);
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
