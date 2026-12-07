#pragma once

#include "wwapi.h"

extern unsigned route_write_count;
extern uint16_t route_ports[8];
extern uint32_t route_addresses[8];
extern char     route_bytes[8];

tunnel_t *routeFixtureOpen(bool combined, void (*on_est)(tunnel_t *, line_t *), const char *settings);
line_t   *routeFixtureCreateLine(void);
void      routeFixtureClose(tunnel_t *source, line_t *line);
void      testMutableRouteDuringLookup(void);
