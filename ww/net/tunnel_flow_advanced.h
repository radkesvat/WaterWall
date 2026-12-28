#pragma once

#include "tunnel_flow.h"

/* While a protocol needs control input (e.g. handshake or credit), keep
 * its producer running despite inherited pressure. Its local hold and
 * its own view of the consumer remain independent. */
void tunnelRequireControlInput(tunnel_t *self, line_t *line, bool upstream, bool required);

/* Keep pressure but open the input gate for required input, such as a
 * partial header. ReleaseInput clears the combined local reason. */
void tunnelHoldPressure(tunnel_t *self, line_t *line, bool upstream);

/* Complete on a protected turn after replay settles.
 * Renewing the hold, losing the source or retirement cancels the completion. */
void tunnelReleaseInputThen(tunnel_t *self, line_t *line, bool upstream, TunnelProgressFn done);

/* Reserved for tunnel_startup.h. Consumer pressure also gates new arrivals
 * during replay. An empty input can finish while the consumer remains paused. */
void tunnelReleaseStartupInputThen(tunnel_t *self, line_t *line, TunnelProgressFn done);

/* For required output during ordered close. Promote a pending writer in
 * place. An ordinary retry cannot demote it. A pending producer conflicts. */
WW_MUST_USE tunnel_progress_t tunnelWriteDrain(tunnel_t *self, line_t *line, bool upstream);

/* TcpListener checks the next upload handoff like a writer. While it
 * waits, a new EOF watch request also warrants one recheck. */
WW_MUST_USE tunnel_progress_t tunnelCheckListenerRead(tunnel_t *self, line_t *line);

/* ConsumerPaused excludes this slot's hold. Held tests the explicit or callback
 * gate. AwaitingResume tests only the callback's outstanding operation. Gated also includes startup replay and
 * admission capacity. No snapshot grants permission to produce. */
bool tunnelConsumerPaused(tunnel_t *self, line_t *line, bool upstream);
bool tunnelInputHeld(tunnel_t *self, line_t *line, bool upstream);
bool tunnelInputAwaitingResume(tunnel_t *self, line_t *line, bool upstream);
bool tunnelInputGated(tunnel_t *self, line_t *line, bool upstream);
bool tunnelInputReleasing(tunnel_t *self, line_t *line, bool upstream);

/* Either role, parked or ready. Cleared before retry entry until the
 * owner rearms. This snapshot grants no permission to send. */
bool tunnelRetryPending(tunnel_t *self, line_t *line, bool upstream);
