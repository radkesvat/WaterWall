#pragma once

#include "wwapi.h"

void resetLookups(void);
void expectLookup(line_t *line, const char *name);
void settleLookup(line_t *line, int status, uint32_t ip);
void expectLookupCount(unsigned count);
