#pragma once

#include "engine.h"

/* Owner-only protocol bookkeeping. Does not consume or return receive credit. */
uint32_t wwLwipTcpReceiveWindow(struct tcp_pcb *pcb);
void     wwLwipTcpPrepareReceiveWindow(struct tcp_pcb *pcb);
void     wwLwipEngineForgetReceive(struct tcp_pcb *pcb);
