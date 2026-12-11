#pragma once
#include "capture_linux_private.h"

bool     capturedeviceChooseQueueNumber(uint16_t *selected);
bool     capturedeviceChooseQueueRange(uint16_t count, uint16_t *selected);
uint32_t capturedevicePendingRangeCount(const capture_device_t *cdev);
bool     capturedeviceFirewallCleanupPending(const capture_device_t *cdev);
bool     capturedevicePrepareFirewallPlan(capture_device_t *cdev);
/* Release local records only after cleanup, or final unresolved-state reporting. */
void     capturedeviceReleaseFirewallPlan(capture_device_t *cdev);
bool     capturedeviceRemoveInstalledRules(capture_device_t *cdev);
char    *capturedeviceFormatCidrString(const ipmask_t *range);
void     capturedeviceFreeCidrs(char **cidrs, uint32_t count);
bool     capturedeviceInstallRules(capture_device_t *cdev);
