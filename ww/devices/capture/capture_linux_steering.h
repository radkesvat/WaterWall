#pragma once

#include "devices/device_opaque_flow_mode.h"
#include <stdint.h>

enum
{
    kCaptureLinuxSteeringMaxInstructions = 64,
    kCaptureLinuxSteeringFilterSize      = kCaptureLinuxSteeringMaxInstructions * 32 + 8
};

/* Build an iptables bpf --bytecode predicate for (receive H32 % total_queue_count)
 * >= split. Require 0 < split < total_queue_count and resolved prefix/peer/spread.
 * Each tree level uses the total queue count, never its subtree width. Every
 * fragment uses address/protocol fallback, including fragment zero. Invalid or
 * unsupported input returns false at every split, reaching lane zero for reader
 * validation. Spread's complete opaque packets belong to the separate guarded
 * random class and return false here. Complete capture eligibility is enforced
 * by every entry into the private tree. Stateful consumers establish ownership
 * independently after preceding packet transformations. */
void captureLinuxBuildSteeringThresholdFilter(uint16_t total_queue_count, uint16_t split,
                                              device_opaque_flow_mode_t mode,
                                              char                      output[kCaptureLinuxSteeringFilterSize]);

/* Match complete non-TCP/UDP IPv4 for the independent statistic random cascade. */
void captureLinuxBuildOpaqueFilter(char output[kCaptureLinuxSteeringFilterSize]);
