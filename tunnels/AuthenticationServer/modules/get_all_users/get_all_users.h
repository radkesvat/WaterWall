#pragma once

#include "AuthenticationServer/structure.h"

sbuf_t *authenticationserverNextImagePage(tunnel_t *t, line_t *l, authenticationserver_session_t *session);
sbuf_t *authenticationserverGetAllUsersHandle(const uint8_t correlation_id[kAuthenticationServerCorrelationIdSize],
                                              tunnel_t *t, line_t *l, authenticationserver_session_t *session,
                                              const uint8_t *request_data, uint32_t request_data_len);
