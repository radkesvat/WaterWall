#pragma once

#include "wwapi.h"

extern unsigned route_write_count;
extern wio_t   *route_output;
extern uint16_t route_ports[8];
extern uint32_t route_addresses[8];
extern char     route_bytes[8];

tunnel_t *routeFixtureOpen(bool combined, void (*on_est)(tunnel_t *, line_t *), const char *settings);
line_t   *routeFixtureCreateLine(tunnel_t *source);
void      routeFixtureClose(tunnel_t *source, line_t *line);
void      routeFixtureBeginLookup(tunnel_t *source, line_t *line);
void      routeFixtureSettleLookup(line_t *line);
void      testMutableRouteDuringLookup(void);
void      testPendingPacketAnswers(void);
