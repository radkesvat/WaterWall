#pragma once

#include "EnetCommon/endpoint.h"
#include "EnetServer/interface.h"

line_t *enetserverCreateApplication(tunnel_t *t, line_t *carrier);
