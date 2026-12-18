/*
 * Covers: Managed normal-line retirement and protocol ordering for both
 * Reality endpoints. The client and server exercise genuine in-memory TLS
 * handshakes, fragmented and coalesced records, exact plaintext and buffer
 * accounting, interrupted output, pressure and startup refusal.
 * Setup: The driver initializes randomness and crypto. Each case constructs
 * a finalized chain on worker zero. Observation references allow checking
 * retirement, cleared slots and pool balance before teardown.
 * CTest: waterwall.reality_close_lifecycle_unit
 */
#include "reality_close_lifecycle_test.h"
#include "test_assert.h"

#include "wcrypto.h"

int main(void)
{
    if (! globalstateInitializeSecureRandom())
    {
        fprintf(stderr, "FAIL: secure random initialization failed\n");
        return 1;
    }
    if (! frandGlobalInit())
    {
        fprintf(stderr, "FAIL: fast random initialization failed\n");
        globalstateDestroySecureRandom();
        return 1;
    }
    frandInit();
    if (wCryptoGlobalInit() != kWCryptoOk)
    {
        fprintf(stderr, "FAIL: crypto global initialization failed\n");
        frandThreadCleanup();
        frandGlobalCleanup();
        globalstateDestroySecureRandom();
        return 1;
    }
    realityTestClientCloseLifecycle();
    realityTestServerCloseLifecycle();
    realityTestClientRecordSizing();
    realityTestServerRecordSizing();
    wCryptoGlobalCleanup();
    frandThreadCleanup();
    frandGlobalCleanup();
    globalstateDestroySecureRandom();
    return 0;
}
