#pragma once

#include "fixtures/assertions.h"
#include "wwapi.h"

/* These fixtures intercept scheduler admission. Enter the same protected
 * slot as the real worker task when exercising its body independently. */
typedef struct
{
    tunnel_t         *owner;
    line_t           *line;
    LineTaskFnNoBuf   run;
    LineTaskFnWithBuf deliver;
    sbuf_t           *buf;
} bridge_task_t;

static inline void bridgeTask(void *userdata)
{
    const bridge_task_t *task = userdata;
    if (task->deliver)
        task->deliver(task->owner, task->line, task->buf);
    else
        task->run(task->owner, task->line);
}

static inline void runBridgeTask(tunnel_t *owner, line_t *line, LineTaskFnNoBuf run)
{
    bridge_task_t task = {.owner = owner, .line = line, .run = run};
    twfRequire(tunnelRunRoot(owner, line, bridgeTask, &task), "bridge task refused");
}

static inline void runBridgeDelivery(tunnel_t *owner, line_t *line, LineTaskFnWithBuf deliver, sbuf_t *buf)
{
    bridge_task_t task = {.owner = owner, .line = line, .deliver = deliver, .buf = buf};
    twfRequire(tunnelRunRoot(owner, line, bridgeTask, &task), "bridge delivery refused");
}
