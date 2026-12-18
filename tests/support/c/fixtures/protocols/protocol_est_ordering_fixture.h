/*
 * Covers: protocol est ordering fixture; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Setup: Opt-in fixture/header composition. The including suite owns setup, case publication, and cleanup;
 * this header has no independent CTest entry.
 * Cases: the explicit main/fixture operations and boundary vectors below
 * Checks: Exact return/byte/order and resource-count oracles in the explicit case bodies.
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network or
 * application-throughput behavior.
 * CTest: owning suite registration in tests/cmake/native/; this is a helper/conditional source, not a
 * separate selectable test
 */
#pragma once

#include "fixtures/buffer_ledger.h"
#include "fixtures/managed_lines.h"
#include "fixtures/process_guard.h"
#include "fixtures/worker_lines.h"

typedef struct est_fixture_s est_fixture_t;
typedef void (*est_inject_fn)(est_fixture_t *, line_t *);
struct est_fixture_s
{
    twf_worker_env_t env;
    tunnel_t        *prev;
    tunnel_t        *node;
    tunnel_t        *next;
    line_t          *line;
    tunnel_chain_t  *chain;
    est_inject_fn    on_init;
    est_inject_fn    on_est;
    est_inject_fn    on_up;
    est_inject_fn    on_down;
    uint8_t          up[512];
    uint8_t          down[512];
    size_t           up_len;
    size_t           down_len;
    unsigned         est_count;
    unsigned         init_count;
    unsigned         up_finish_count;
    unsigned         down_finish_count;
    unsigned         pause_count;
};

static est_fixture_t *estContext(tunnel_t *t)
{
    return *(est_fixture_t **) tunnelGetState(t);
}

static sbuf_t *estBytes(line_t *l, const void *bytes, size_t length)
{
    sbuf_t *buf = bufferpoolGetBestFit(lineGetBufferPool(l), (uint32_t) length, 16);
    sbufSetLength(buf, (uint32_t) length);
    memoryCopy(sbufGetMutablePtr(buf), bytes, length);
    return buf;
}

static void estInit(tunnel_t *t, line_t *l)
{
    est_fixture_t *f = estContext(t);
    ++f->init_count;
    if (f->on_init != NULL)
        f->on_init(f, l);
}

static void estEst(tunnel_t *t, line_t *l)
{
    est_fixture_t *f = estContext(t);
    ++f->est_count;
    if (f->on_est != NULL)
        f->on_est(f, l);
}

static void estPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    est_fixture_t *f        = estContext(t);
    bool           upstream = t == f->next;
    size_t        *length   = upstream ? &f->up_len : &f->down_len;
    uint8_t       *bytes    = upstream ? f->up : f->down;
    twfRequire(sbufGetLength(buf) <= sizeof(f->up) - *length, "Est fixture capture overflow");
    memoryCopy(bytes + *length, sbufGetRawPtr(buf), sbufGetLength(buf));
    *length += sbufGetLength(buf);
    lineReuseBuffer(l, buf);
    est_inject_fn inject = upstream ? f->on_up : f->on_down;
    if (inject != NULL)
        inject(f, l);
}

static void estFinish(tunnel_t *t, line_t *l)
{
    discard        l;
    est_fixture_t *f = estContext(t);
    if (t == f->next)
        ++f->up_finish_count;
    else
        ++f->down_finish_count;
}

static void estPause(tunnel_t *t, line_t *l)
{
    discard l;
    ++estContext(t)->pause_count;
}

static void estFlow(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
}

/* Constructors that depend on the worker run between Begin and BindNode.
 * Bind once so the real state layout and padding reach the pooled lines. */
static void estFixtureBegin(est_fixture_t *f)
{
    memoryZero(f, sizeof(*f));
    twfWorkerEnvSetup(&f->env, 65536, 16);
}

/* A caller-provided head leaves prev as a real middle relay, useful
 * for flushing final bytes from a received upstream Finish. */
static void estFixtureBindNodeFrom(est_fixture_t *f, tunnel_t *node, tunnel_t *head)
{
    f->prev = tunnelCreate(NULL, sizeof(est_fixture_t *), 0);
    f->node = node;
    f->next = tunnelCreate(NULL, sizeof(est_fixture_t *), 0);
    twfRequire(f->prev != NULL && f->node != NULL && f->next != NULL, "Est fixture tunnel allocation");
    tunnelBind(f->prev, f->node);
    tunnelBind(f->node, f->next);
    *(est_fixture_t **) tunnelGetState(f->prev) = f;
    *(est_fixture_t **) tunnelGetState(f->next) = f;
    f->next->fnInitU                            = estInit;
    f->prev->fnEstD                             = estEst;
    f->next->fnPayloadU                         = estPayload;
    f->prev->fnPayloadD                         = estPayload;
    f->next->fnFinU                             = estFinish;
    f->prev->fnFinD                             = estFinish;
    f->next->fnPauseU                           = estPause;
    f->next->fnResumeU                          = estFlow;
    f->prev->fnPauseD = f->prev->fnResumeD = estFlow;
    if (head)
        tunnelBind(head, f->prev);
    tunnel_t      *path[] = {head, f->prev, f->node, f->next};
    const uint16_t first  = head == NULL;
    f->chain              = twfChainCreate(path + first, ARRAY_SIZE(path) - first, false);
    f->line               = twfObservedLine(path[first]);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(f->line), IP_PROTO_TCP);
}

static void estFixtureBindNode(est_fixture_t *f, tunnel_t *node)
{
    estFixtureBindNodeFrom(f, node, NULL);
}

static void estFixtureSetup(est_fixture_t *f, size_t tstate, size_t lstate)
{
    estFixtureBegin(f);
    estFixtureBindNode(f, tunnelCreate(NULL, (uint32_t) tstate, (uint32_t) lstate));
}

/* Tests with a production constructor run the corresponding destructor
 * after returning all observed lines and before tearing down the worker. */
static void estFixtureReleaseLines(est_fixture_t *f)
{
    twfReleaseObservedLine(f->line);
    twfChainDestroy(f->chain);
}

static void estFixtureDestroy(est_fixture_t *f)
{
    estFixtureReleaseLines(f);
    tunnelDestroy(f->prev);
    tunnelDestroy(f->node);
    tunnelDestroy(f->next);
    twfWorkerEnvTeardown(&f->env);
}
