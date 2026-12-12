#pragma once

#include "MuxCommon/mux_pressure.h"

/* Credit Mux tracks exact DATA offsets. Only Reactive Mux needs observers. */
typedef struct mux_pressure_reactive_s
{
    mux_pressure_child_t child;
    uint64_t             committed, decoded;
} mux_pressure_reactive_t;

void muxPressureReactiveAdmit(mux_pressure_t *p, mux_pressure_reactive_t *reactive, mux_cid_t cid, uint8_t flag,
                              bool direct, const buffer_queue_t *queue, size_t wire_bytes, bool opening);
void muxPressureReactivePop(mux_pressure_t *p, const sbuf_t *buf);
