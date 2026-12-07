/*
 * Covers: reality close lifecycle; the explicit inputs, callbacks and expected results below define this
 * suite.
 * Setup: Opt-in fixture/header composition. The including suite owns setup, case publication, and
 * cleanup; this header has no independent CTest entry.
 * CTest: Shared header; see the including suite for execution.
 */
#pragma once

#include "wwapi.h"

typedef struct reality_fixture_line_pool_s
{
    master_pool_t  *master;
    generic_pool_t *pools[1];
    uint32_t        available;
} reality_fixture_line_pool_t;

line_t *realityFixtureCreateLine(reality_fixture_line_pool_t *pool, uint32_t state_size);
void    realityFixtureReleaseLine(reality_fixture_line_pool_t *pool, line_t *line);
void realityTestClientCloseLifecycle(void);
void realityTestServerCloseLifecycle(void);
void realityTestClientRecordSizing(void);
void realityTestServerRecordSizing(void);
